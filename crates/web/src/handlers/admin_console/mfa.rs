//! The admin console's second step (`/{tenant_id}/admin/login/mfa`, task #1184): after the password, a user
//! who has TOTP set up enters a TOTP, recovery or one-time code. Same screen and the same rules as the
//! portal's second step; the api decides (`POST /internal/authenticate/admin/mfa`).

use super::*;
use crate::dto::PortalTotpForm;
use crate::templates::PortalMfa;
use assay_contracts::auth::{InternalAdminMfaRequest, InternalAdminMfaResponse};

/// Lifetime (seconds) of the ticket cookie. Matches the api-side ticket validity (5 minutes).
const ADMIN_MFA_TTL_SECS: u64 = 300;

/// Places the ticket from the password step and goes to the second step.
pub(super) fn to_second_step(state: &WebState, tenant: &WebTenant, mfa_ticket: &str) -> Response {
    let set_cookies = state.set_cookies().set_local(
        &state.origin_bound_cookie(cookies::ADMIN_MFA_COOKIE),
        mfa_ticket,
        ADMIN_MFA_TTL_SECS,
    );
    (
        set_cookies.into_headers(),
        found(&format!("{}/admin/login/mfa", tenant.prefix())),
    )
        .into_response()
}

/// Second-step input page (`GET /{tenant_id}/admin/login/mfa`). Without the ticket cookie, back to login.
pub async fn mfa_page(
    State(state): State<WebState>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
) -> Response {
    if cookies::get(
        &headers,
        &state.origin_bound_cookie(cookies::ADMIN_MFA_COOKIE),
    )
    .is_none()
    {
        return found(&format!("{}/admin/login", tenant.prefix()));
    }
    let messages = Messages::new(locale(&headers));
    let csrf_id = cookies::get(
        &headers,
        &state.origin_bound_cookie(cookies::ADMIN_CSRF_COOKIE),
    )
    .unwrap_or_default();
    let csrf = admin_csrf_token(&csrf_id, state.config.csrf_secret());
    Html(render_mfa_form(&messages, &tenant.prefix(), &csrf, None)).into_response()
}

/// Second-step verification (`POST /{tenant_id}/admin/login/mfa`). CSRF is verified in web; the ticket and the
/// code are delegated to the api.
pub async fn mfa_submit(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Extension(client_ip): Extension<ClientIp>,
    Form(form): Form<PortalTotpForm>,
) -> Response {
    let csrf_id = cookies::get(
        &headers,
        &state.origin_bound_cookie(cookies::ADMIN_CSRF_COOKIE),
    );
    if !admin_csrf_valid(
        csrf_id.as_deref(),
        &form.csrf_token,
        state.config.csrf_secret(),
    ) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "admin mfa failed: csrf token mismatch or seed cookie expired; redirecting to fresh login form"
        );
        return see_other(&format!("{}/admin/login?error=csrf", tenant.prefix()));
    }
    let csrf = admin_csrf_token(&csrf_id.unwrap_or_default(), state.config.csrf_secret());
    let Some(mfa_ticket) = cookies::get(
        &headers,
        &state.origin_bound_cookie(cookies::ADMIN_MFA_COOKIE),
    ) else {
        return found(&format!("{}/admin/login", tenant.prefix()));
    };

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let request = InternalAdminMfaRequest {
        tenant_id: Some(tenant.0.clone()),
        mfa_ticket,
        totp_code: form.totp_code,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    let outcome = match state
        .api
        .authenticate_second_step(&ctx.correlation_id, &request)
        .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(error = %e, "admin mfa call to api failed");
            return internal_call_status(&e).into_response();
        }
    };
    answer(&state, &tenant, &headers, &csrf, outcome)
}

/// The screen for each outcome of the second step.
fn answer(
    state: &WebState,
    tenant: &WebTenant,
    headers: &HeaderMap,
    csrf: &str,
    outcome: InternalAdminMfaResponse,
) -> Response {
    let messages = Messages::new(locale(headers));
    let prefix = tenant.prefix();
    // Once the ticket is of no further use, expire it and show the login form with the reason.
    let back_to_login = |status: StatusCode, key: &str| {
        let set_cookies = state
            .set_cookies()
            .expire_local(&state.origin_bound_cookie(cookies::ADMIN_MFA_COOKIE));
        (
            set_cookies.into_headers(),
            reshow_login(&messages, &prefix, status, csrf, key),
        )
            .into_response()
    };
    match outcome {
        InternalAdminMfaResponse::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
        } => signed_in(state, tenant, &sso_session_id, sso_absolute_ttl_secs),
        InternalAdminMfaResponse::InvalidCode => (
            StatusCode::UNAUTHORIZED,
            Html(render_mfa_form(
                &messages,
                &prefix,
                csrf,
                Some("mfa-error-invalid-code"),
            )),
        )
            .into_response(),
        InternalAdminMfaResponse::Locked => {
            back_to_login(StatusCode::FORBIDDEN, "login-error-locked")
        }
        InternalAdminMfaResponse::Forbidden => {
            back_to_login(StatusCode::FORBIDDEN, "admin-login-error-forbidden")
        }
        InternalAdminMfaResponse::PolicyDenied => {
            back_to_login(StatusCode::FORBIDDEN, "login-error-policy-denied")
        }
        InternalAdminMfaResponse::RateLimited => {
            back_to_login(StatusCode::TOO_MANY_REQUESTS, "login-error-rate-limited")
        }
        // Expired or invalid ticket: start over from the password.
        InternalAdminMfaResponse::TicketExpired => {
            let set_cookies = state
                .set_cookies()
                .expire_local(&state.origin_bound_cookie(cookies::ADMIN_MFA_COOKIE));
            (
                set_cookies.into_headers(),
                found(&format!("{prefix}/admin/login")),
            )
                .into_response()
        }
        // Organization limited to registered devices, and this device is not registered (task #916).
        InternalAdminMfaResponse::DeviceEnrollmentRequired { ticket } => {
            crate::handlers::device_enrollment::redirect(
                state,
                tenant,
                &ticket,
                &admin_home_path(tenant),
            )
        }
        InternalAdminMfaResponse::Internal => api_internal_error("admin_mfa"),
    }
}

/// The sign-in is complete: issue the SSO cookie, drop the sign-in's own cookies and go to the console.
fn signed_in(
    state: &WebState,
    tenant: &WebTenant,
    sso_session_id: &str,
    sso_absolute_ttl_secs: u64,
) -> Response {
    let set_cookies = state
        .set_cookies()
        .set_session(
            cookies::SSO_SESSION_COOKIE,
            sso_session_id,
            sso_absolute_ttl_secs,
        )
        .expire_local(&state.origin_bound_cookie(cookies::ADMIN_CSRF_COOKIE))
        .expire_local(&state.origin_bound_cookie(cookies::ADMIN_MFA_COOKIE));
    (set_cookies.into_headers(), found(&admin_home_path(tenant))).into_response()
}

/// Renders the second-step form (the portal's screen, posting to the admin console's path).
fn render_mfa_form(
    messages: &Messages,
    tenant_prefix: &str,
    csrf: &str,
    error_key: Option<&str>,
) -> String {
    render(&PortalMfa {
        messages,
        action: &format!("{tenant_prefix}/admin/login/mfa"),
        csrf,
        error_key,
    })
}
