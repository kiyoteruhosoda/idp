//! User self-service security screen (web. `/{tenant_id}/settings/security`. G10).
//!
//! Provides listing/revoking signed-in sessions, checking/revoking linked apps (consent), and reissuing issued
//! tokens (ADR-0047).
//! Decisions and persistence are delegated to the api (`/internal/account/security*`); web only handles CSRF verification,
//! screen rendering and redirects (same split of duties as the settings screen `user_settings`).
//!
//! Destructive operations (session revocation, unlinking) are POSTs protected by the post-login form synchronizer token
//! (`console_csrf_token`, derived from the SSO session id).

use super::{api_internal_error, internal_call_status};
use crate::client_ip::ClientIp;
use crate::cookies;
use crate::correlation::CorrelationId;
use crate::csrf::{console_csrf_token, console_csrf_valid};
use crate::device_observation::DEVICE_COOKIE;
use crate::handlers::{forwarded_context, found, locale, see_other, step_up};
use crate::i18n::Messages;
use crate::state::WebState;
use crate::templates::{
    browser_summary, duration_label, render, AppTokensView, BelongingView, ConnectedAppView,
    PolicyView, SecurityApproverKeyView, SecurityDeviceView, SecuritySessionView,
    SecuritySshKeyView, SecurityStatusView, SessionStatusView, SignInAppView, SignInRefreshView,
    SignInView, UserSecurity, WarningView,
};
use crate::tenant::WebTenant;
use assay_contracts::auth::{
    AccountAppTokens, AccountBelonging, AccountOccurrences, AccountSessionStatus,
    AccountSignInEntry, InternalAccountDevicesRequest, InternalAccountDevicesResponse,
    InternalAccountRegisterDeviceRequest, InternalAccountRegisterDeviceResponse,
    InternalAccountRegisterSshKeyRequest, InternalAccountRegisterSshKeyResponse,
    InternalAccountReissueTokensRequest, InternalAccountReissueTokensResponse,
    InternalAccountRevokeConsentRequest, InternalAccountRevokeConsentResponse,
    InternalAccountRevokeDeviceRequest, InternalAccountRevokeDeviceResponse,
    InternalAccountRevokeSessionRequest, InternalAccountRevokeSessionResponse,
    InternalAccountRevokeSshKeyRequest, InternalAccountRevokeSshKeyResponse,
    InternalAccountSecurityRequest, InternalAccountSecurityResponse,
    InternalAccountSecurityStatusRequest, InternalAccountSecurityStatusResponse,
    InternalAccountSignInHistoryRequest, InternalAccountSignInHistoryResponse,
    InternalAccountSshKeysRequest, InternalAccountSshKeysResponse,
};
use assay_contracts::utc::UtcInstant;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Form;
use serde::Deserialize;

mod devices;
mod views;

pub use devices::*;
use views::*;

/// Query used for the banner after PRG.
#[derive(Debug, Deserialize)]
pub struct SecurityQuery {
    #[serde(default)]
    pub saved: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// Shows login history rows older than this (task #879).
    #[serde(default)]
    pub history_before: Option<i64>,
    /// Device name attached to the return destination when device registration detoured to passkey re-authentication (task #916).
    #[serde(default)]
    pub resume_device: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeSessionForm {
    pub session_id: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeConsentForm {
    pub client_id: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterDeviceForm {
    pub name: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterSshKeyForm {
    pub public_key: String,
    pub name: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeSshKeyForm {
    pub key_id: String,
    pub csrf_token: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeDeviceForm {
    pub device_id: String,
    pub csrf_token: String,
}

/// Token reissue does not select a target (drops all of the user's own), so only the CSRF token is received.
#[derive(Debug, Deserialize)]
pub struct ReissueTokensForm {
    pub csrf_token: String,
}

/// Security screen (`GET /{tenant_id}/settings/security`).
#[expect(clippy::too_many_lines, clippy::too_many_arguments, reason = "legacy")]
pub async fn page(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Query(query): Query<SecurityQuery>,
) -> Response {
    let locale = locale(&headers);
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    let csrf = console_csrf_token(&sso, state.config.csrf_secret());

    let request = InternalAccountSecurityRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
    };
    let outcome = match state.api.account_security(&correlation.0, &request).await {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(error = %e, "account security fetch call to api failed");
            return internal_call_status(&e).into_response();
        }
    };

    let (sessions, connected_apps) = match outcome {
        InternalAccountSecurityResponse::Ok {
            sessions,
            connected_apps,
        } => (sessions, connected_apps),
        InternalAccountSecurityResponse::SessionExpired => {
            return found(&format!("{}/login", tenant.prefix()));
        }
        InternalAccountSecurityResponse::Internal => {
            return api_internal_error("account_security");
        }
    };

    // The "devices" section (task #872). Attach the current browser's device mark and let the api decide whether it is registered.
    let device_request = InternalAccountDevicesRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: request.sso_session_id.clone(),
        device_token: cookies::get(&headers, DEVICE_COOKIE),
    };
    let devices = match state
        .api
        .account_devices(&correlation.0, &device_request)
        .await
    {
        Ok(InternalAccountDevicesResponse::Ok {
            devices,
            current_registered,
            current_identified,
            passkey_fresh,
            alerts_enabled,
        }) => DevicesSection {
            devices: devices
                .into_iter()
                .map(|d| SecurityDeviceView {
                    id: d.id,
                    name: d.name,
                    current: d.current,
                    user_agent: d.user_agent.unwrap_or_default(),
                    last_used_at: d.last_used_at,
                    last_country: d.last_country.unwrap_or_default(),
                    expires_at: d.expires_at,
                })
                .collect(),
            current_registered,
            current_identified,
            passkey_fresh,
            alerts_enabled,
        },
        Ok(InternalAccountDevicesResponse::SessionExpired) => {
            return found(&format!("{}/login", tenant.prefix()));
        }
        Ok(InternalAccountDevicesResponse::Internal) => {
            return api_internal_error("account_devices");
        }
        Err(e) => {
            tracing::error!(error = %e, "account devices fetch call to api failed");
            return internal_call_status(&e).into_response();
        }
    };

    // The "login history" section (task #879). Only the user's own (the api looks up by the SSO session's owner).
    let history_request = InternalAccountSignInHistoryRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: request.sso_session_id.clone(),
        before: query.history_before,
        limit: Some(SIGN_IN_HISTORY_PAGE_SIZE),
    };
    let (sign_ins, sign_ins_older) = match state
        .api
        .account_sign_in_history(&correlation.0, &history_request)
        .await
    {
        Ok(InternalAccountSignInHistoryResponse::Ok {
            entries,
            next_before,
        }) => (
            entries.into_iter().map(sign_in_view).collect::<Vec<_>>(),
            next_before,
        ),
        Ok(InternalAccountSignInHistoryResponse::SessionExpired) => {
            return found(&format!("{}/login", tenant.prefix()));
        }
        Ok(InternalAccountSignInHistoryResponse::Internal) => {
            return api_internal_error("account_sign_in_history");
        }
        Err(e) => {
            tracing::error!(error = %e, "account sign-in history call to api failed");
            return internal_call_status(&e).into_response();
        }
    };

    // The "SSH keys" section (task #885). If the organization does not use it, the whole section is hidden.
    let ssh_request = InternalAccountSshKeysRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: request.sso_session_id.clone(),
    };
    let ssh_keys = match state
        .api
        .account_ssh_keys(&correlation.0, &ssh_request)
        .await
    {
        Ok(InternalAccountSshKeysResponse::Ok {
            enabled,
            passkey_fresh,
            keys,
        }) => SshKeysSection {
            enabled,
            passkey_fresh,
            keys: keys
                .into_iter()
                .map(|k| SecuritySshKeyView {
                    id: k.id,
                    name: k.name,
                    key_type: k.key_type,
                    fingerprint: k.fingerprint,
                    created_at: k.created_at,
                })
                .collect(),
        },
        Ok(InternalAccountSshKeysResponse::SessionExpired) => {
            return found(&format!("{}/login", tenant.prefix()));
        }
        Ok(InternalAccountSshKeysResponse::Internal) => {
            return api_internal_error("account_ssh_keys");
        }
        Err(e) => {
            tracing::error!(error = %e, "account ssh keys fetch call to api failed");
            return internal_call_status(&e).into_response();
        }
    };

    // The "authenticator app" row (task #892). Hidden if the authenticator app endpoint is closed. The screen is shown even if unreadable.
    let approver_keys: Vec<SecurityApproverKeyView> = match state
        .api
        .account_approver_keys(
            &correlation.0,
            &assay_contracts::auth::InternalAccountApproverKeysRequest {
                tenant_id: Some(tenant.0.clone()),
                sso_session_id: request.sso_session_id.clone(),
            },
        )
        .await
    {
        Ok(assay_contracts::auth::InternalAccountApproverKeysResponse::Listed { keys, .. }) => keys
            .into_iter()
            .map(|k| SecurityApproverKeyView {
                id: k.id,
                device_name: k.device_name,
                level_key: match k.security_level.as_str() {
                    "strongbox" => "app-approver-level-strongbox",
                    "tee" => "app-approver-level-tee",
                    _ => "app-approver-level-software",
                },
                registered_at: k.registered_at,
                last_used_at: k.last_used_at.unwrap_or_default(),
            })
            .collect(),
        Ok(_) => Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "approver keys could not be listed");
            Vec::new()
        }
    };

    // "Status" (task #896). The lists below are shown even if unreadable (guidance is shown instead of the section).
    let status = match state
        .api
        .account_security_status(
            &correlation.0,
            &InternalAccountSecurityStatusRequest {
                tenant_id: Some(tenant.0.clone()),
                sso_session_id: request.sso_session_id.clone(),
            },
        )
        .await
    {
        Ok(InternalAccountSecurityStatusResponse::Ok {
            sessions,
            belongings,
            apps,
            policy,
            warnings,
        }) => Some((sessions, belongings, apps, policy, warnings)),
        Ok(InternalAccountSecurityStatusResponse::SessionExpired) => {
            return found(&format!("{}/login", tenant.prefix()));
        }
        Ok(InternalAccountSecurityStatusResponse::Internal) => {
            tracing::warn!("security status could not be built");
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "security status call to api failed");
            None
        }
    };
    let bound_cookie_expires_at =
        crate::session_key::bound_cookie_expiry(&state, &headers, &request.sso_session_id)
            .and_then(assay_contracts::utc::from_unix_seconds)
            .map(|t| t.to_rfc3339())
            .unwrap_or_default();
    let request_user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();

    // Messages (FluentBundle) is !Send, so create it after the api awaits, right before rendering.
    let messages = Messages::new(locale);
    // Per-signed-in-state status is also attached to rows of the "signed-in states" table below (looked up by the same id).
    let mut session_statuses: std::collections::HashMap<String, SessionStatusView> =
        std::collections::HashMap::new();
    let status: Option<SecurityStatusView> =
        status.map(|(sessions, belongings, apps, policy, warnings)| {
            let warnings = *warnings;
            for s in sessions.into_iter().map(session_status_view) {
                session_statuses.insert(s.id.clone(), s);
            }
            SecurityStatusView {
                current: session_statuses.values().find(|s| s.current).cloned(),
                browser: browser_summary(&request_user_agent),
                user_agent: request_user_agent.clone(),
                ip_address: client_ip.0.clone().unwrap_or_default(),
                country: crate::client_country::current().unwrap_or_default(),
                bound_cookie_expires_at: bound_cookie_expires_at.clone(),
                belongings: belongings.into_iter().map(belonging_view).collect(),
                apps: apps.into_iter().map(app_tokens_view).collect(),
                policy: PolicyView {
                    unregistered_device_alerts: policy.unregistered_device_alerts,
                    ssh_keys_enabled: policy.ssh_keys_enabled,
                    bound_ttl: length_label(&messages, policy.bound_ttl_secs),
                    absolute_ttl: length_label(&messages, policy.absolute_ttl_secs),
                    idle_ttl: length_label(&messages, policy.idle_ttl_secs),
                    device_expiry_days: policy.device_expiry_days,
                },
                warnings: [
                    (
                        "user-security-status-warning-reuse",
                        &warnings.refresh_reuse,
                    ),
                    (
                        "user-security-status-warning-session-key",
                        &warnings.session_key_mismatch,
                    ),
                    (
                        "user-security-status-warning-dpop-key",
                        &warnings.dpop_key_mismatch,
                    ),
                    (
                        "user-security-status-warning-unregistered",
                        &warnings.unregistered_sign_ins,
                    ),
                ]
                .into_iter()
                .filter(|(_, o)| o.count > 0)
                .map(
                    |(key, o): (&'static str, &AccountOccurrences)| WarningView {
                        key,
                        count: o.count,
                        last_at: o.last_at.clone().unwrap_or_default(),
                    },
                )
                .collect(),
                failure_days: warnings
                    .failure_days
                    .into_iter()
                    .map(|d| (d.day, d.count))
                    .collect(),
                warning_window_days: warnings.window_days,
            }
        });

    let sessions: Vec<SecuritySessionView> = sessions
        .into_iter()
        .map(|s| SecuritySessionView {
            status: session_statuses.remove(&s.id),
            id: s.id,
            current: s.current,
            multi_factor: s.multi_factor,
            auth_time: s.auth_time,
            user_agent: s.user_agent.unwrap_or_default(),
            ip_address: s.ip_address.unwrap_or_default(),
            absolute_expires_at: s.absolute_expires_at,
        })
        .collect();
    let connected_apps: Vec<ConnectedAppView> = connected_apps
        .into_iter()
        .map(|a| ConnectedAppView {
            client_id: a.client_id,
            app_name: a.app_name,
            scopes: a.scopes.join(" "),
            granted_at: a.granted_at,
        })
        .collect();

    Html(render(&UserSecurity {
        messages: &messages,
        tenant: &tenant.prefix(),
        csrf: &csrf,
        sessions: &sessions,
        connected_apps: &connected_apps,
        devices: &devices.devices,
        current_device_registered: devices.current_registered,
        current_device_identified: devices.current_identified,
        passkey_fresh: devices.passkey_fresh,
        resume_device_name: query
            .resume_device
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty() && n.chars().count() <= 100),
        devices_alerts_enabled: devices.alerts_enabled,
        approver_keys: &approver_keys,
        sign_ins: &sign_ins,
        sign_ins_older,
        sign_ins_paged: query.history_before.is_some(),
        ssh_keys_enabled: ssh_keys.enabled,
        ssh_keys: &ssh_keys.keys,
        ssh_keys_passkey_fresh: ssh_keys.passkey_fresh,
        status: status.as_ref(),
        saved_key: query.saved.as_deref().and_then(saved_key_for),
        error_key: query.error.as_deref().and_then(error_key_for),
    }))
    .into_response()
}

/// Revokes a session (`POST /{tenant_id}/settings/security/revoke-session`).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn revoke_session(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<RevokeSessionForm>,
) -> Response {
    let base = format!("{}/settings/security", tenant.prefix());
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    if !console_csrf_valid(&sso, &form.csrf_token, state.config.csrf_secret()) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "security session revocation rejected: csrf token mismatch"
        );
        return see_other(&format!("{base}?error=csrf"));
    }
    // Locking out other devices is subject to step-up (AP5). Prevents a session thief from cutting the owner's
    // device first and locking them out (= delaying notice and recovery).
    if let Err(response) = step_up::require_step_up(
        &state,
        &correlation,
        &tenant,
        &headers,
        step_up::REVOKE_SESSION,
        &base,
    )
    .await
    {
        return response;
    }

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let request = InternalAccountRevokeSessionRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
        session_id: form.session_id,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    match state
        .api
        .account_revoke_session(&ctx.correlation_id, &request)
        .await
    {
        Ok(InternalAccountRevokeSessionResponse::Ok) => {
            see_other(&format!("{base}?saved=session-revoked"))
        }
        Ok(InternalAccountRevokeSessionResponse::NotFound) => {
            see_other(&format!("{base}?error=session-not-found"))
        }
        Ok(InternalAccountRevokeSessionResponse::CurrentSession) => {
            see_other(&format!("{base}?error=current-session"))
        }
        Ok(InternalAccountRevokeSessionResponse::SessionExpired) => {
            found(&format!("{}/login", tenant.prefix()))
        }
        Ok(InternalAccountRevokeSessionResponse::Internal) => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "account session revoke call to api failed");
            internal_call_status(&e).into_response()
        }
    }
}

/// Unlinks a linked app (`POST /{tenant_id}/settings/security/revoke-consent`).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn revoke_consent(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<RevokeConsentForm>,
) -> Response {
    let base = format!("{}/settings/security", tenant.prefix());
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    if !console_csrf_valid(&sso, &form.csrf_token, state.config.csrf_secret()) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "security consent revocation rejected: csrf token mismatch"
        );
        return see_other(&format!("{base}?error=csrf"));
    }

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let request = InternalAccountRevokeConsentRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
        client_id: form.client_id,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    match state
        .api
        .account_revoke_consent(&ctx.correlation_id, &request)
        .await
    {
        Ok(InternalAccountRevokeConsentResponse::Ok) => {
            see_other(&format!("{base}?saved=consent-revoked"))
        }
        Ok(InternalAccountRevokeConsentResponse::SessionExpired) => {
            found(&format!("{}/login", tenant.prefix()))
        }
        Ok(InternalAccountRevokeConsentResponse::Internal) => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "account consent revoke call to api failed");
            internal_call_status(&e).into_response()
        }
    }
}

/// Reissues issued tokens (`POST /{tenant_id}/settings/security/reissue-tokens`. ADR-0047).
///
/// **No step-up required.** Session revocation requires re-authentication because a session thief could cut
/// the owner's device first and lock them out, but this operation cuts no devices (nobody is locked out, and
/// apps silently re-acquire). Putting a re-authentication wall on an operation meant to err on the safe side would make
/// it hardest to press for the users who suspect something.
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn reissue_tokens(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<ReissueTokensForm>,
) -> Response {
    let base = format!("{}/settings/security", tenant.prefix());
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    if !console_csrf_valid(&sso, &form.csrf_token, state.config.csrf_secret()) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "security token reissue rejected: csrf token mismatch"
        );
        return see_other(&format!("{base}?error=csrf"));
    }

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let request = InternalAccountReissueTokensRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    match state
        .api
        .account_reissue_tokens(&ctx.correlation_id, &request)
        .await
    {
        // Zero is also success, but tell the user the difference (returning the same "done" would leave it unclear
        // whether it did nothing or there was nothing to begin with; same as MFA removal in the admin console).
        Ok(InternalAccountReissueTokensResponse::Ok { revoked: 0 }) => {
            see_other(&format!("{base}?saved=tokens-none"))
        }
        Ok(InternalAccountReissueTokensResponse::Ok { .. }) => {
            see_other(&format!("{base}?saved=tokens-reissued"))
        }
        Ok(InternalAccountReissueTokensResponse::SessionExpired) => {
            found(&format!("{}/login", tenant.prefix()))
        }
        Ok(InternalAccountReissueTokensResponse::Internal) => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "account token reissue call to api failed");
            internal_call_status(&e).into_response()
        }
    }
}

#[cfg(test)]
mod tests;
