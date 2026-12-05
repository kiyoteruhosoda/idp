//! Signing in to the admin console and the portal.

use super::*;

/// Admin console authentication. CSRF already verified by web (ADR-0007 §4). Returns the SSO session id on success.
pub async fn authenticate_admin(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAdminAuthenticateRequest>,
) -> Result<Json<InternalAdminAuthenticateResponse>, Response> {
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
        .admin_login
        .login(
            tenant,
            AdminLoginCommand {
                username: req.username,
                password: req.password,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        AdminLoginOutcome::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalAdminAuthenticateResponse::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        AdminLoginOutcome::RateLimited => InternalAdminAuthenticateResponse::RateLimited,
        AdminLoginOutcome::InvalidCredentials => {
            InternalAdminAuthenticateResponse::InvalidCredentials
        }
        AdminLoginOutcome::Locked => InternalAdminAuthenticateResponse::Locked,
        AdminLoginOutcome::Forbidden => InternalAdminAuthenticateResponse::Forbidden,
        AdminLoginOutcome::EmailVerificationRequired => {
            InternalAdminAuthenticateResponse::EmailVerificationRequired
        }
        AdminLoginOutcome::PasswordChangeRequired { username } => {
            InternalAdminAuthenticateResponse::PasswordChangeRequired { username }
        }
        AdminLoginOutcome::PolicyDenied => InternalAdminAuthenticateResponse::PolicyDenied,
        AdminLoginOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalAdminAuthenticateResponse::DeviceEnrollmentRequired { ticket }
        }
        AdminLoginOutcome::MfaEnrollmentRequired => {
            InternalAdminAuthenticateResponse::MfaEnrollmentRequired
        }
        AdminLoginOutcome::MfaRequired { mfa_ticket } => {
            InternalAdminAuthenticateResponse::MfaRequired { mfa_ticket }
        }
        AdminLoginOutcome::WeakPassword(_) => {
            tracing::error!("unexpected WeakPassword outcome from admin authenticate");
            InternalAdminAuthenticateResponse::Internal
        }
        // Outcomes that only occur on the passkey path (unreachable on the password path).
        AdminLoginOutcome::PasskeyChallengeNotFound => {
            tracing::error!(
                "unexpected PasskeyChallengeNotFound outcome from admin password login"
            );
            InternalAdminAuthenticateResponse::Internal
        }
        // Outcomes that only occur on the second step.
        AdminLoginOutcome::InvalidCode | AdminLoginOutcome::TicketExpired => {
            tracing::error!("unexpected second-step outcome from admin password login");
            InternalAdminAuthenticateResponse::Internal
        }
        AdminLoginOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal admin authenticate failed with internal error");
            InternalAdminAuthenticateResponse::Internal
        }
    }))
}

/// End-user portal authentication (`POST /internal/authenticate/portal`). CSRF already verified by web.
/// Returns the SSO session id on success (no code/redirect). Returns `mfa_ticket` if TOTP is configured.
pub async fn authenticate_portal(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalPortalAuthenticateRequest>,
) -> Result<Json<InternalPortalAuthenticateResponse>, Response> {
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
        .portal_login
        .login(
            tenant,
            PortalLoginCommand {
                username: req.username,
                password: req.password,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        PortalLoginOutcome::Success {
            sso_session_id,
            user_language,
            sso_absolute_ttl_secs,
        } => InternalPortalAuthenticateResponse::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
            user_language,
        },
        PortalLoginOutcome::MfaRequired { mfa_ticket } => {
            InternalPortalAuthenticateResponse::MfaRequired { mfa_ticket }
        }
        PortalLoginOutcome::EmailVerificationRequired => {
            InternalPortalAuthenticateResponse::EmailVerificationRequired
        }
        PortalLoginOutcome::PasswordChangeRequired { username } => {
            InternalPortalAuthenticateResponse::PasswordChangeRequired { username }
        }
        PortalLoginOutcome::PolicyDenied => InternalPortalAuthenticateResponse::PolicyDenied,
        PortalLoginOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalPortalAuthenticateResponse::DeviceEnrollmentRequired { ticket }
        }
        PortalLoginOutcome::MfaEnrollmentRequired => {
            InternalPortalAuthenticateResponse::MfaEnrollmentRequired
        }
        PortalLoginOutcome::RateLimited => InternalPortalAuthenticateResponse::RateLimited,
        PortalLoginOutcome::InvalidCredentials => {
            InternalPortalAuthenticateResponse::InvalidCredentials
        }
        PortalLoginOutcome::Locked => InternalPortalAuthenticateResponse::Locked,
        // Outcomes that only occur on the passkey path (unreachable on the password path).
        PortalLoginOutcome::PasskeyChallengeNotFound => {
            tracing::error!(
                "unexpected PasskeyChallengeNotFound outcome from portal password login"
            );
            InternalPortalAuthenticateResponse::Internal
        }
        PortalLoginOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal portal authenticate failed with internal error");
            InternalPortalAuthenticateResponse::Internal
        }
    }))
}

/// Portal TOTP verification (`POST /internal/authenticate/portal/mfa`). Verifies `mfa_ticket` + TOTP code
/// and returns the SSO session id on success.
pub async fn authenticate_portal_mfa(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalPortalMfaRequest>,
) -> Result<Json<InternalPortalMfaResponse>, Response> {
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
        .portal_login
        .verify_mfa(
            tenant,
            PortalMfaCommand {
                mfa_ticket: req.mfa_ticket,
                totp_code: req.totp_code,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        PortalMfaOutcome::Success {
            sso_session_id,
            user_language,
            sso_absolute_ttl_secs,
        } => InternalPortalMfaResponse::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
            user_language,
        },
        PortalMfaOutcome::InvalidCode => InternalPortalMfaResponse::InvalidCode,
        PortalMfaOutcome::Locked => InternalPortalMfaResponse::Locked,
        PortalMfaOutcome::TicketExpired => InternalPortalMfaResponse::TicketExpired,
        PortalMfaOutcome::PolicyDenied => InternalPortalMfaResponse::PolicyDenied,
        PortalMfaOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalPortalMfaResponse::DeviceEnrollmentRequired { ticket }
        }
        PortalMfaOutcome::RateLimited => InternalPortalMfaResponse::RateLimited,
        PortalMfaOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal portal mfa failed with internal error");
            InternalPortalMfaResponse::Internal
        }
    }))
}

/// Forced password change in the portal (`POST /internal/authenticate/portal/change-password`, ADR-0009 §5).
/// Portal login holds no temporary state, so everything including the current password is fully re-verified (no admin permission needed).
pub async fn authenticate_portal_change_password(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalPortalChangePasswordRequest>,
) -> Result<Json<InternalPortalChangePasswordResponse>, Response> {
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
        .portal_login
        .change_password(
            tenant,
            PortalChangePasswordCommand {
                username: req.username,
                current_password: req.current_password,
                new_password: req.new_password,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        PortalChangePasswordOutcome::Success {
            sso_session_id,
            user_language,
            sso_absolute_ttl_secs,
        } => InternalPortalChangePasswordResponse::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
            user_language,
        },
        PortalChangePasswordOutcome::MfaRequired { mfa_ticket } => {
            InternalPortalChangePasswordResponse::MfaRequired { mfa_ticket }
        }
        PortalChangePasswordOutcome::PolicyDenied => {
            InternalPortalChangePasswordResponse::PolicyDenied
        }
        PortalChangePasswordOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalPortalChangePasswordResponse::DeviceEnrollmentRequired { ticket }
        }
        PortalChangePasswordOutcome::MfaEnrollmentRequired => {
            InternalPortalChangePasswordResponse::MfaEnrollmentRequired
        }
        PortalChangePasswordOutcome::EmailVerificationRequired => {
            InternalPortalChangePasswordResponse::EmailVerificationRequired
        }
        PortalChangePasswordOutcome::RateLimited => {
            InternalPortalChangePasswordResponse::RateLimited
        }
        PortalChangePasswordOutcome::InvalidCredentials => {
            InternalPortalChangePasswordResponse::InvalidCredentials
        }
        PortalChangePasswordOutcome::Locked => InternalPortalChangePasswordResponse::Locked,
        PortalChangePasswordOutcome::WeakPassword(rejection) => {
            InternalPortalChangePasswordResponse::WeakPassword {
                reason: rejection_reason(&rejection),
            }
        }
        PortalChangePasswordOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal portal change-password failed with internal error");
            InternalPortalChangePasswordResponse::Internal
        }
    }))
}

/// Forced password change in the admin console (`POST /internal/authenticate/admin/change-password`,
/// ADR-0009 §5). Admin login holds no temporary state, so everything including the current password is fully re-verified.
pub async fn admin_change_password(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAdminChangePasswordRequest>,
) -> Result<Json<InternalAdminChangePasswordResponse>, Response> {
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
        .admin_login
        .change_password(
            tenant,
            AdminChangePasswordCommand {
                username: req.username,
                current_password: req.current_password,
                new_password: req.new_password,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        AdminLoginOutcome::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalAdminChangePasswordResponse::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        AdminLoginOutcome::RateLimited => InternalAdminChangePasswordResponse::RateLimited,
        AdminLoginOutcome::InvalidCredentials => {
            InternalAdminChangePasswordResponse::InvalidCredentials
        }
        AdminLoginOutcome::Locked => InternalAdminChangePasswordResponse::Locked,
        AdminLoginOutcome::Forbidden => InternalAdminChangePasswordResponse::Forbidden,
        AdminLoginOutcome::EmailVerificationRequired => {
            InternalAdminChangePasswordResponse::EmailVerificationRequired
        }
        AdminLoginOutcome::WeakPassword(rejection) => {
            InternalAdminChangePasswordResponse::WeakPassword {
                reason: rejection_reason(&rejection),
            }
        }
        AdminLoginOutcome::PolicyDenied => InternalAdminChangePasswordResponse::PolicyDenied,
        AdminLoginOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalAdminChangePasswordResponse::DeviceEnrollmentRequired { ticket }
        }
        AdminLoginOutcome::MfaEnrollmentRequired => {
            InternalAdminChangePasswordResponse::MfaEnrollmentRequired
        }
        AdminLoginOutcome::MfaRequired { mfa_ticket } => {
            InternalAdminChangePasswordResponse::MfaRequired { mfa_ticket }
        }
        AdminLoginOutcome::PasswordChangeRequired { .. } => {
            tracing::error!("unexpected PasswordChangeRequired outcome from admin change-password");
            InternalAdminChangePasswordResponse::Internal
        }
        // Outcomes that only occur on the passkey path (unreachable on the password path).
        AdminLoginOutcome::PasskeyChallengeNotFound => {
            tracing::error!(
                "unexpected PasskeyChallengeNotFound outcome from admin change-password"
            );
            InternalAdminChangePasswordResponse::Internal
        }
        // Outcomes that only occur on the second step.
        AdminLoginOutcome::InvalidCode | AdminLoginOutcome::TicketExpired => {
            tracing::error!("unexpected second-step outcome from admin change-password");
            InternalAdminChangePasswordResponse::Internal
        }
        AdminLoginOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal admin change-password failed with internal error");
            InternalAdminChangePasswordResponse::Internal
        }
    }))
}

/// The admin console's second step (`POST /internal/authenticate/admin/mfa`, task #1184). Verifies the
/// `mfa_ticket` and the code, and returns the SSO session id on success.
pub async fn authenticate_admin_mfa(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAdminMfaRequest>,
) -> Result<Json<InternalAdminMfaResponse>, Response> {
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
        .admin_login
        .verify_mfa(
            tenant,
            AdminMfaCommand {
                mfa_ticket: req.mfa_ticket,
                totp_code: req.totp_code,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        AdminLoginOutcome::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
        } => InternalAdminMfaResponse::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
        },
        AdminLoginOutcome::InvalidCode => InternalAdminMfaResponse::InvalidCode,
        AdminLoginOutcome::Locked => InternalAdminMfaResponse::Locked,
        AdminLoginOutcome::Forbidden => InternalAdminMfaResponse::Forbidden,
        AdminLoginOutcome::TicketExpired => InternalAdminMfaResponse::TicketExpired,
        AdminLoginOutcome::PolicyDenied => InternalAdminMfaResponse::PolicyDenied,
        AdminLoginOutcome::RateLimited => InternalAdminMfaResponse::RateLimited,
        AdminLoginOutcome::DeviceEnrollmentRequired { ticket } => {
            InternalAdminMfaResponse::DeviceEnrollmentRequired { ticket }
        }
        AdminLoginOutcome::Internal(e) => {
            tracing::error!(error = %e, "internal admin mfa failed with internal error");
            InternalAdminMfaResponse::Internal
        }
        // Outcomes of the password step only (unreachable on the second step).
        other => {
            tracing::error!(
                outcome = crate::presentation::handlers::passkey::admin_outcome_label(&other),
                "unexpected outcome from admin mfa"
            );
            InternalAdminMfaResponse::Internal
        }
    }))
}
