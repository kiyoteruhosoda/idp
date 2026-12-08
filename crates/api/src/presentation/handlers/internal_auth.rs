//! Internal authentication API (`/internal/*`, ADR-0007 §3, §5).
//!
//! **Internal endpoints outside the OIDC standard** for separating the login screens (the future `web` crate) from
//! the authorization server (api). web only renders forms and redirects, forwarding credentials, the `auth_session_id` reference and
//! client connection info (IP from `X-Forwarded-For`, User-Agent) to this API. Credential verification, lockout
//! (design spec §4.3), IP rate limiting, SSO/code issuance and audit recording are all done by the api (the sole DB owner);
//! building cookies and localizing error messages are web's job.
//!
//! In P2 (ADR-0007) api and web are the same process, so the existing HTML login screen handlers
//! keep calling [`crate::application::login::LoginService`] directly. This module exposes the same use cases
//! **in a form callable through internal endpoints**, used from an HTTP client once web becomes a crate
//! in P3.
//!
//! Protection (§5): `/internal/*` is never exposed externally (blocked at the reverse proxy). As defense in depth,
//! web->api calls require the service auth token (a shared secret, `X-Internal-Auth-Token` header).
//! The token is injected via settings (through `config`).

use crate::application::account_language::{UpdateLanguageCommand, UpdateLanguageOutcome};
use crate::application::account_password::{AccountPasswordCommand, AccountPasswordOutcome};
use crate::application::account_profile::{ProfileOutcome, UpdateNameCommand, UpdateNameOutcome};
use crate::application::account_security::{
    ReissueTokensOutcome, RevokeConsentOutcome, RevokeSessionOutcome, SecurityOverviewOutcome,
};
use crate::application::account_tenants::ListTenantsOutcome;
use crate::application::account_theme::{UpdateThemeCommand, UpdateThemeOutcome};
use crate::application::admin_login::{
    AdminChangePasswordCommand, AdminLoginCommand, AdminLoginOutcome, AdminMfaCommand,
};
use crate::application::audit::RequestContext;
use crate::application::authenticator_management::AuthenticatorManagementError;
use crate::application::change_password::{ChangePasswordCommand, ChangePasswordOutcome};
use crate::application::external_login::{
    CallbackCommand, CallbackOutcome, SamlAcsCommand, StartOutcome, SuccessLocation,
};
use crate::application::login::{LoginCommand, LoginOutcome};
use crate::application::password_reset::{RequestResetOutcome, ResetPasswordOutcome};
use crate::application::portal_login::{
    PortalChangePasswordCommand, PortalChangePasswordOutcome, PortalLoginCommand,
    PortalLoginOutcome, PortalMfaCommand, PortalMfaOutcome,
};
use crate::application::step_up::{
    StepUpCheckOutcome, StepUpPasskeyVerifyCommand, StepUpVerifyCommand, StepUpVerifyOutcome,
};
use crate::domain::password_policy::PasswordRejection;
use crate::domain::step_up::SensitiveOperation;
use crate::domain::user_authenticator::AuthenticatorStatus;
use crate::presentation::correlation::CorrelationId;
use crate::presentation::state::AppState;
use crate::presentation::tenant::require_internal_tenant;
use assay_contracts::auth::{
    AccountConnectedAppSummary, AccountSessionSummary, AccountTenantSummary,
    InternalAccountChangePasswordRequest, InternalAccountChangePasswordResponse,
    InternalAccountProfileRequest, InternalAccountProfileResponse,
    InternalAccountReissueTokensRequest, InternalAccountReissueTokensResponse,
    InternalAccountRevokeConsentRequest, InternalAccountRevokeConsentResponse,
    InternalAccountRevokeSessionRequest, InternalAccountRevokeSessionResponse,
    InternalAccountSecurityRequest, InternalAccountSecurityResponse, InternalAccountTenantsRequest,
    InternalAccountTenantsResponse, InternalAccountUpdateLanguageRequest,
    InternalAccountUpdateLanguageResponse, InternalAccountUpdateNameRequest,
    InternalAccountUpdateNameResponse, InternalAccountUpdateThemeRequest,
    InternalAccountUpdateThemeResponse, InternalAdminAuthenticateRequest,
    InternalAdminAuthenticateResponse, InternalAdminChangePasswordRequest,
    InternalAdminChangePasswordResponse, InternalAdminMfaRequest, InternalAdminMfaResponse,
    InternalAuthenticateRequest, InternalAuthenticateResponse, InternalChangePasswordRequest,
    InternalChangePasswordResponse, InternalLogoutRequest, InternalPasswordResetCompleteRequest,
    InternalPasswordResetCompleteResponse, InternalPasswordResetRequestRequest,
    InternalPasswordResetRequestResponse, InternalPortalAuthenticateRequest,
    InternalPortalAuthenticateResponse, InternalPortalChangePasswordRequest,
    InternalPortalChangePasswordResponse, InternalPortalMfaRequest, InternalPortalMfaResponse,
    InternalStepUpCheckRequest, InternalStepUpCheckResponse, InternalStepUpPasskeyBeginRequest,
    InternalStepUpPasskeyBeginResponse, InternalStepUpPasskeyVerifyRequest,
    InternalStepUpPasskeyVerifyResponse, InternalStepUpVerifyRequest, InternalStepUpVerifyResponse,
    PasswordRejectionReason,
};
use assay_contracts::auth::{
    AuthenticatorSummaryResponse, InternalAuthenticatorStatusRequest,
    InternalAuthenticatorStatusResponse, InternalAuthenticatorsRequest,
    InternalAuthenticatorsResponse, InternalEmailOtpRequest, InternalEmailOtpResponse,
    InternalPhoneConfirmationRequest, InternalPhoneConfirmationResponse,
    InternalPhoneRegistrationRequest, InternalPhoneRegistrationResponse,
    InternalRecoveryCodesRequest, InternalRecoveryCodesResponse, InternalSmsOtpRequest,
    InternalSmsOtpResponse,
};
use assay_contracts::auth::{
    ExternalIdpButton, InternalExternalCallbackRequest, InternalExternalCallbackResponse,
    InternalExternalProvidersRequest, InternalExternalProvidersResponse,
    InternalExternalStartRequest, InternalExternalStartResponse,
};
use assay_contracts::utc::UtcInstant;
use axum::extract::{Extension, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;

use assay_contracts::internal_auth::{service_token_matches, SERVICE_TOKEN_HEADER};

mod account;
mod authenticators;
mod console;
mod external;
mod step_up;

pub use account::*;
pub use authenticators::*;
pub use console::*;
pub use external::*;
pub use step_up::*;

/// Middleware protecting `/internal/*` (ADR-0007 §5). Compares the configured service token with the header value
/// in constant time, blocking with 401 on mismatch.
pub async fn require_service_token(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get(SERVICE_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !service_token_matches(presented, state.config.internal_service_token()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

/// Authentication (OIDC login). Runs [`LoginService`](crate::application::login::LoginService) with the credentials,
/// `auth_session_id` and client connection info forwarded by web, returning the result as JSON.
pub async fn authenticate(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAuthenticateRequest>,
) -> Result<Json<InternalAuthenticateResponse>, Response> {
    // Client connection info is forwarded by web (the api is not directly behind the proxy, so it doesn't read X-Forwarded-For itself).
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .sign_in
        .login
        .login(
            tenant,
            LoginCommand {
                auth_session_id: req.auth_session_id,
                username: req.username,
                password: req.password,
                csrf_token: req.csrf_token,
            },
            &ctx,
        )
        .await;
    Ok(Json(login_response(outcome)))
}

/// Maps the outcome of the password sign-in to the response for web.
fn login_response(outcome: LoginOutcome) -> InternalAuthenticateResponse {
    match outcome {
        LoginOutcome::Success {
            location,
            form_post,
            sso_session_id,
            user_language,
            sso_absolute_ttl_secs,
        } => InternalAuthenticateResponse::Success {
            redirect_to: location,
            form_post,
            sso_session_id,
            sso_absolute_ttl_secs,
            user_language,
        },
        LoginOutcome::ConsentRequired {
            auth_session_id,
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalAuthenticateResponse::ConsentRequired {
            auth_session_id,
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        LoginOutcome::MfaRequired { auth_session_id } => {
            InternalAuthenticateResponse::MfaRequired { auth_session_id }
        }
        LoginOutcome::PasswordChangeRequired { auth_session_id } => {
            InternalAuthenticateResponse::PasswordChangeRequired { auth_session_id }
        }
        LoginOutcome::EmailVerificationRequired => {
            InternalAuthenticateResponse::EmailVerificationRequired
        }
        LoginOutcome::PolicyDenied => InternalAuthenticateResponse::PolicyDenied,
        LoginOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalAuthenticateResponse::DeviceEnrollmentRequired { ticket }
        }
        LoginOutcome::ApplicationNotPermitted {
            application_name,
            reason,
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalAuthenticateResponse::ApplicationNotPermitted {
            application_name,
            reason,
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        LoginOutcome::MfaEnrollmentRequired => InternalAuthenticateResponse::MfaEnrollmentRequired,
        LoginOutcome::SessionExpired => InternalAuthenticateResponse::SessionExpired,
        LoginOutcome::CsrfMismatch => InternalAuthenticateResponse::CsrfMismatch,
        LoginOutcome::RateLimited => InternalAuthenticateResponse::RateLimited,
        LoginOutcome::InvalidCredentials => InternalAuthenticateResponse::InvalidCredentials,
        LoginOutcome::Locked => InternalAuthenticateResponse::Locked,
        LoginOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal authenticate failed with internal error");
            InternalAuthenticateResponse::Internal
        }
    }
}

/// Password change (`POST /internal/change-password`, ADR-0009 §5). Following `must_change_password` detected by
/// `LoginService`, sets a new password with a password-verified `auth_session_id`.
/// Self-service password change (`POST /internal/account/change-password`, MT15). A signed-in
/// user, identified by the SSO session, re-verifies the current password and sets a new one.
pub async fn account_change_password(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAccountChangePasswordRequest>,
) -> Json<InternalAccountChangePasswordResponse> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let outcome = state
        .account
        .account_password
        .change(
            AccountPasswordCommand {
                sso_session_id: req.sso_session_id,
                current_password: req.current_password,
                new_password: req.new_password,
            },
            &ctx,
        )
        .await;
    Json(match outcome {
        AccountPasswordOutcome::Ok => InternalAccountChangePasswordResponse::Ok,
        AccountPasswordOutcome::SessionExpired => {
            InternalAccountChangePasswordResponse::SessionExpired
        }
        AccountPasswordOutcome::InvalidCurrentPassword => {
            InternalAccountChangePasswordResponse::InvalidCurrentPassword
        }
        AccountPasswordOutcome::WeakPassword(rejection) => {
            InternalAccountChangePasswordResponse::WeakPassword {
                reason: rejection_reason(&rejection),
            }
        }
        AccountPasswordOutcome::Internal(e) => {
            tracing::error!(error = %e, "account change-password failed with internal error");
            InternalAccountChangePasswordResponse::Internal
        }
    })
}

pub async fn change_password(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalChangePasswordRequest>,
) -> Result<Json<InternalChangePasswordResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .sign_in
        .change_password
        .change(
            tenant,
            ChangePasswordCommand {
                auth_session_id: req.auth_session_id,
                current_password: req.current_password,
                new_password: req.new_password,
                csrf_token: req.csrf_token,
            },
            &ctx,
        )
        .await;
    Ok(Json(change_password_response(outcome)))
}

/// Maps the outcome of the forced password change to the response for web.
fn change_password_response(outcome: ChangePasswordOutcome) -> InternalChangePasswordResponse {
    match outcome {
        ChangePasswordOutcome::Success {
            location,
            form_post,
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalChangePasswordResponse::Success {
            redirect_to: location,
            form_post,
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        ChangePasswordOutcome::ConsentRequired {
            auth_session_id,
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalChangePasswordResponse::ConsentRequired {
            auth_session_id,
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        ChangePasswordOutcome::MfaRequired { auth_session_id } => {
            InternalChangePasswordResponse::MfaRequired { auth_session_id }
        }
        ChangePasswordOutcome::PolicyDenied => InternalChangePasswordResponse::PolicyDenied,
        ChangePasswordOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalChangePasswordResponse::DeviceEnrollmentRequired { ticket }
        }
        ChangePasswordOutcome::ApplicationNotPermitted {
            application_name,
            reason,
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalChangePasswordResponse::ApplicationNotPermitted {
            application_name,
            reason,
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        ChangePasswordOutcome::MfaEnrollmentRequired => {
            InternalChangePasswordResponse::MfaEnrollmentRequired
        }
        ChangePasswordOutcome::SessionExpired => InternalChangePasswordResponse::SessionExpired,
        ChangePasswordOutcome::CsrfMismatch => InternalChangePasswordResponse::CsrfMismatch,
        ChangePasswordOutcome::InvalidCurrentPassword => {
            InternalChangePasswordResponse::InvalidCurrentPassword
        }
        ChangePasswordOutcome::Locked => InternalChangePasswordResponse::Locked,
        ChangePasswordOutcome::WeakPassword(rejection) => {
            InternalChangePasswordResponse::WeakPassword {
                reason: rejection_reason(&rejection),
            }
        }
        ChangePasswordOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal change-password failed with internal error");
            InternalChangePasswordResponse::Internal
        }
    }
}

/// Maps the domain's rejection reason to the contracts reason code (AP7).
///
/// web shows different wording per reason. A **reason code** is passed rather than the translation itself because
/// looking up translations is the displaying side's (web's) job, and the api does not decide the language.
fn rejection_reason(rejection: &PasswordRejection) -> PasswordRejectionReason {
    match rejection {
        PasswordRejection::Strength(_) => PasswordRejectionReason::Policy,
        PasswordRejection::Breached => PasswordRejectionReason::Breached,
        PasswordRejection::Reused => PasswordRejectionReason::Reused,
    }
}

/// Logout (`POST /internal/logout`). Called by web on admin console logout. Revokes the SSO session
/// in the DB and audits it (cookie removal is done by web). Unknown or invalid sessions are idempotently ignored.
pub async fn logout(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalLogoutRequest>,
) -> Result<StatusCode, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    state
        .sign_in
        .admin_login
        .logout(tenant, &req.sso_session_id, &ctx)
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Password reset request (`POST /internal/password-reset/request`, MT18). The response does not branch on
/// whether the account exists (preventing enumeration is the use case's responsibility).
pub async fn password_reset_request(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalPasswordResetRequestRequest>,
) -> Result<Json<InternalPasswordResetRequestResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .account
        .password_reset
        .request_reset(tenant, &req.email, &ctx)
        .await;
    Ok(Json(match outcome {
        RequestResetOutcome::Accepted => InternalPasswordResetRequestResponse::Accepted,
        RequestResetOutcome::Unavailable => InternalPasswordResetRequestResponse::Unavailable,
        RequestResetOutcome::RateLimited => InternalPasswordResetRequestResponse::RateLimited,
    }))
}

/// Password reset execution (`POST /internal/password-reset/complete`, MT18).
pub async fn password_reset_complete(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalPasswordResetCompleteRequest>,
) -> Result<Json<InternalPasswordResetCompleteResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .account
        .password_reset
        .reset_password(tenant, &req.token, &req.new_password, &ctx)
        .await;
    Ok(Json(match outcome {
        ResetPasswordOutcome::Ok => InternalPasswordResetCompleteResponse::Ok,
        ResetPasswordOutcome::InvalidOrExpired => {
            InternalPasswordResetCompleteResponse::InvalidOrExpired
        }
        ResetPasswordOutcome::WeakPassword(rejection) => {
            InternalPasswordResetCompleteResponse::WeakPassword {
                reason: rejection_reason(&rejection),
            }
        }
        ResetPasswordOutcome::Internal(e) => {
            tracing::error!(error = %e, "password reset failed with internal error");
            InternalPasswordResetCompleteResponse::Internal
        }
    }))
}

#[cfg(test)]
mod tests;
