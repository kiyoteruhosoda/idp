//! Authenticators of an account: OTP by SMS and email, phone registration, recovery codes.

use super::*;

/// Lists registered authenticators (`POST /internal/account/authenticators`, AP9).
pub async fn account_authenticators(
    State(state): State<AppState>,
    Json(req): Json<InternalAuthenticatorsRequest>,
) -> Result<Json<InternalAuthenticatorsResponse>, Response> {
    let _tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Some(user_id) = state
        .people_admin
        .admin_access
        .authenticated_user(Some(&req.sso_session_id))
        .await
    else {
        return Ok(Json(InternalAuthenticatorsResponse::SessionExpired));
    };

    let authenticators = match state.account.authenticators.list(user_id).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!(error = %e, "authenticator list failed");
            return Ok(Json(InternalAuthenticatorsResponse::Internal));
        }
    };
    let recovery_codes_remaining = match state
        .account
        .authenticators
        .usable_recovery_code_count(user_id)
        .await
    {
        Ok(n) => n,
        Err(e) => {
            tracing::error!(error = %e, "recovery code count failed");
            return Ok(Json(InternalAuthenticatorsResponse::Internal));
        }
    };

    Ok(Json(InternalAuthenticatorsResponse::Ok {
        authenticators: authenticators
            .into_iter()
            .map(|a| AuthenticatorSummaryResponse {
                id: a.id.to_string(),
                authenticator_type: a.authenticator_type.as_str().to_string(),
                status: a.status.as_str().to_string(),
                label: a.label,
                created_at: a.created_at.to_rfc3339(),
                last_used_at: a.last_used_at.map(|t| t.to_rfc3339()),
            })
            .collect(),
        recovery_codes_remaining,
        phone_registered: state
            .account
            .authenticators
            .has_confirmed_phone(user_id)
            .await
            .unwrap_or(false),
        // Without a configured gateway, don't offer registration (don't show a screen that can register but cannot send).
        sms_available: state
            .platform
            .system_settings
            .sms_gateway()
            .await
            .ok()
            .flatten()
            .is_some_and(|g| g.is_usable()),
    }))
}

/// Sends an SMS OTP (`POST /internal/account/sms-otp`, AP13).
///
/// Like email OTP, sent **only to users awaiting MFA** (unauthenticated requests can't fire SMS.
/// Each SMS costs money, so this restriction is also a cost defense).
pub async fn account_sms_otp(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalSmsOtpRequest>,
) -> Result<Json<InternalSmsOtpResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;

    let user_id = match (req.auth_session_id.as_deref(), req.mfa_ticket.as_deref()) {
        (Some(auth_session_id), _) if !auth_session_id.is_empty() => {
            state
                .sign_in
                .mfa_login
                .pending_mfa_user(tenant, auth_session_id)
                .await
        }
        (_, Some(ticket)) if !ticket.is_empty() => {
            state.sign_in.portal_login.pending_mfa_user(tenant, ticket)
        }
        _ => None,
    };
    let Some(user_id) = user_id else {
        return Ok(Json(InternalSmsOtpResponse::SessionExpired));
    };

    Ok(Json(
        match state
            .account
            .authenticators
            .send_sms_otp(tenant.tenant_id(), user_id, &ctx)
            .await
        {
            Ok(()) => InternalSmsOtpResponse::Sent,
            Err(AuthenticatorManagementError::SmsUnavailable) => {
                InternalSmsOtpResponse::Unavailable
            }
            Err(AuthenticatorManagementError::PhoneNotRegistered) => {
                InternalSmsOtpResponse::NotRegistered
            }
            Err(AuthenticatorManagementError::OtpRateLimited) => {
                InternalSmsOtpResponse::RateLimited
            }
            Err(e) => {
                tracing::error!(error = %e, "sms otp send failed");
                InternalSmsOtpResponse::Internal
            }
        },
    ))
}

/// Starts phone number registration (`POST /internal/account/phone/register`, AP13).
/// A self-service operation for signed-in users, so the target is resolved from the SSO session.
pub async fn account_phone_register(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalPhoneRegistrationRequest>,
) -> Result<Json<InternalPhoneRegistrationResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Some(user_id) = state
        .people_admin
        .admin_access
        .authenticated_user(Some(&req.sso_session_id))
        .await
    else {
        return Ok(Json(InternalPhoneRegistrationResponse::Unauthenticated));
    };

    Ok(Json(
        match state
            .account
            .authenticators
            .start_phone_registration(tenant.tenant_id(), user_id, &req.phone_number, &ctx)
            .await
        {
            Ok(()) => InternalPhoneRegistrationResponse::Sent,
            Err(AuthenticatorManagementError::InvalidPhoneNumber) => {
                InternalPhoneRegistrationResponse::InvalidPhoneNumber
            }
            Err(AuthenticatorManagementError::SmsUnavailable) => {
                InternalPhoneRegistrationResponse::Unavailable
            }
            Err(e) => {
                // Phone numbers are PII, so they are not put in failure logs either (nor contained in the error).
                tracing::error!(error = %e, "phone registration failed");
                InternalPhoneRegistrationResponse::Internal
            }
        },
    ))
}

/// Confirms phone number registration (`POST /internal/account/phone/confirm`, AP13).
pub async fn account_phone_confirm(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalPhoneConfirmationRequest>,
) -> Result<Json<InternalPhoneConfirmationResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Some(user_id) = state
        .people_admin
        .admin_access
        .authenticated_user(Some(&req.sso_session_id))
        .await
    else {
        return Ok(Json(InternalPhoneConfirmationResponse::Unauthenticated));
    };

    Ok(Json(
        match state
            .account
            .authenticators
            .confirm_phone_registration(tenant.tenant_id(), user_id, &req.code, &ctx)
            .await
        {
            Ok(true) => InternalPhoneConfirmationResponse::Confirmed,
            Ok(false) => InternalPhoneConfirmationResponse::InvalidCode,
            Err(e) => {
                tracing::error!(error = %e, "phone confirmation failed");
                InternalPhoneConfirmationResponse::Internal
            }
        },
    ))
}

/// Changes an authenticator's status (`POST /internal/account/authenticators/status`, AP9).
pub async fn account_authenticator_status(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAuthenticatorStatusRequest>,
) -> Result<Json<InternalAuthenticatorStatusResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Ok(status) = AuthenticatorStatus::parse(&req.status) else {
        return Ok(Json(InternalAuthenticatorStatusResponse::UnknownStatus));
    };
    let Ok(authenticator_id) = uuid::Uuid::parse_str(&req.authenticator_id) else {
        return Ok(Json(InternalAuthenticatorStatusResponse::NotFound));
    };
    let Some(user_id) = state
        .people_admin
        .admin_access
        .authenticated_user(Some(&req.sso_session_id))
        .await
    else {
        return Ok(Json(InternalAuthenticatorStatusResponse::SessionExpired));
    };

    Ok(Json(
        match state
            .account
            .authenticators
            .set_status(tenant.tenant_id(), user_id, authenticator_id, status, &ctx)
            .await
        {
            Ok(()) => InternalAuthenticatorStatusResponse::Ok,
            Err(AuthenticatorManagementError::NotFound) => {
                InternalAuthenticatorStatusResponse::NotFound
            }
            Err(AuthenticatorManagementError::InvalidTransition) => {
                InternalAuthenticatorStatusResponse::InvalidTransition
            }
            Err(e) => {
                tracing::error!(error = %e, "authenticator status change failed");
                InternalAuthenticatorStatusResponse::Internal
            }
        },
    ))
}

/// Issues recovery codes (`POST /internal/account/recovery-codes`, AP9).
///
/// The plaintext is returned only in this response. web shows it once and does not store it.
pub async fn account_recovery_codes(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalRecoveryCodesRequest>,
) -> Result<Json<InternalRecoveryCodesResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Some(user_id) = state
        .people_admin
        .admin_access
        .authenticated_user(Some(&req.sso_session_id))
        .await
    else {
        return Ok(Json(InternalRecoveryCodesResponse::SessionExpired));
    };

    Ok(Json(
        match state
            .account
            .authenticators
            .issue_recovery_codes(tenant.tenant_id(), user_id, &ctx)
            .await
        {
            Ok(issued) => InternalRecoveryCodesResponse::Ok {
                codes: issued.codes,
            },
            Err(e) => {
                tracing::error!(error = %e, "recovery code issuance failed");
                InternalRecoveryCodesResponse::Internal
            }
        },
    ))
}

/// Sends an email OTP (`POST /internal/account/email-otp`, AP9).
///
/// Sent **only to users awaiting MFA**. So that unauthenticated requests can't trigger mail sending,
/// only when the user can be resolved from a password-verified `auth_session_id` (OIDC)
/// or a signed `mfa_ticket` (portal).
pub async fn account_email_otp(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalEmailOtpRequest>,
) -> Result<Json<InternalEmailOtpResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;

    let user_id = match (req.auth_session_id.as_deref(), req.mfa_ticket.as_deref()) {
        (Some(auth_session_id), _) if !auth_session_id.is_empty() => {
            state
                .sign_in
                .mfa_login
                .pending_mfa_user(tenant, auth_session_id)
                .await
        }
        (_, Some(ticket)) if !ticket.is_empty() => {
            state.sign_in.portal_login.pending_mfa_user(tenant, ticket)
        }
        _ => None,
    };
    let Some(user_id) = user_id else {
        return Ok(Json(InternalEmailOtpResponse::SessionExpired));
    };

    Ok(Json(
        match state
            .account
            .authenticators
            .send_email_otp(tenant.tenant_id(), user_id, &ctx)
            .await
        {
            Ok(()) => InternalEmailOtpResponse::Sent,
            Err(AuthenticatorManagementError::MailUnavailable) => {
                InternalEmailOtpResponse::Unavailable
            }
            Err(AuthenticatorManagementError::OtpRateLimited) => {
                InternalEmailOtpResponse::RateLimited
            }
            Err(e) => {
                tracing::error!(error = %e, "email otp delivery failed");
                InternalEmailOtpResponse::Internal
            }
        },
    ))
}
