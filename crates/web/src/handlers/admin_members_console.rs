//! Tenant member (HOME/GUEST) management screen (web. ADR-0009 §3, §6, MT13).
//!
//! The hub screen where member management starts. Calls the api's JSON admin APIs by forwarding the admin's SSO cookie.
//! Guests can only have their membership removed (the api returns 403 for HOME); users whose home is this tenant
//! get disable, enable, password reissue and deletion (the api returns 404 when the target's home is not this tenant).
//!
//! **Filtering and paging of the list are done by the api (DB)** (MT22). web carries over the search term and page position
//! in the query and only builds the pager's prev/next links from the response's `total`, never receiving all rows.

use super::locale;
use crate::api_client::AdminApiError;
use crate::cookies;
use crate::correlation::CorrelationId;
use crate::csrf::{console_csrf_from, console_csrf_valid_in};
use crate::dto::{MemberActionForm, MemberNoteForm, MemberStatusForm};
use crate::handlers::admin_accounts_console::{self, AccountTarget};
use crate::handlers::admin_console::{
    forbidden_response, redirect_to_login, resolve_admin, AdminContext, AdminResolution,
};
use crate::handlers::found;
use crate::i18n::Messages;
use crate::state::WebState;
use crate::templates::{render, ConsoleNotice, MemberDetail, PasswordResetResult};
use crate::tenant::WebTenant;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Form;
use serde::Deserialize;

/// The list (the account list filtered to people. ADR-0065). Where to return after an operation.
const MEMBERS_LIST: &str = "/admin/accounts?kind=user";

#[derive(Debug, Default, Deserialize)]
pub struct ViewQuery {
    #[serde(default)]
    pub error: Option<String>,
    /// Completion notice (conveys the operation result via Post/Redirect/Get; e.g. MFA removal in MT21).
    #[serde(default)]
    pub notice: Option<String>,
    /// Filter term for the member list (substring match on email address and name, case-insensitive).
    /// Filtering is done by the api (DB).
    #[serde(default)]
    pub q: Option<String>,
    /// Number of items the pager skips. Unspecified is 0.
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Screen for one member (`GET /{tenant_id}/admin/members/{user_id}`).
///
/// ⚠ **Keep the list as the place to find and this as the place to operate.** Back when 7 buttons sat in one list cell,
/// they were stacked 7 high in the 168px operations column, and wide ones were cut off at the right edge.
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn detail(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    // ⚠ **The path has two parameters, `{tenant_id}` and `{user_id}`.** Receiving only one gets rejected with
    //   `WrongNumberOfParameters`, a 500 before entering the handler
    //   (the other handlers in this file also receive two).
    Path((_, user_id)): Path<(String, String)>,
    Query(query): Query<ViewQuery>,
) -> Response {
    let admin = match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(uid) => uid,
        AdminResolution::Reject(resp) => return resp,
    };
    // ⚠ `Messages` is not `Send`, so do not hold it across an `await` (create it after the api calls).
    let sso = sso(&headers);
    let result = state
        .api
        .get_member(&correlation.0, &tenant.0, &sso, &user_id)
        .await;
    // Available apps need `idp.applications:read`. Admins without it are not refused the whole member screen;
    // only the apps section is hidden (notes and recovery operations are unrelated to app permissions).
    let applications = match &result {
        Ok(_) => state
            .api
            .list_member_applications(&correlation.0, &tenant.0, &sso, &user_id)
            .await
            .ok(),
        Err(_) => None,
    };
    // Number of currently valid tokens (task #83). Shows whether there is anything before pressing reissue. Only users
    // whose home is this tenant can be counted (the api returns 404 for users of other tenants), so guests are
    // not asked. If it cannot be fetched, the section is hidden and the screen itself is not refused (the operation works
    // without knowing the count. ADR-0047).
    let active_tokens = match &result {
        Ok(member) if member.membership_type == "HOME" => state
            .api
            .count_user_active_tokens(&correlation.0, &tenant.0, &sso, &user_id)
            .await
            .ok(),
        _ => None,
    };
    let messages = Messages::new(locale(&headers));
    match result {
        Ok(member) => Html(render(&MemberDetail {
            messages: &messages,
            tenant: &tenant.prefix(),
            admin: Some(admin.chrome()),
            member: &member,
            applications: applications.as_ref(),
            active_tokens: active_tokens.as_ref(),
            csrf: &console_csrf_from(&headers, state.config.csrf_secret()),
            error_key: query.error.as_deref().and_then(error_key_for),
            notice_key: query.notice.as_deref().and_then(notice_key_for),
        }))
        .into_response(),
        Err(AdminApiError::Unauthorized) => redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => forbidden_response(&headers),
        // So as not to reveal the existence of other tenants' members, nonexistence also stays a 404 and returns to the list.
        Err(AdminApiError::NotFound) => {
            found(&format!("{}{MEMBERS_LIST}&error=notfound", tenant.prefix()))
        }
        Err(_) => internal_error(&messages, &tenant, &admin),
    }
}

/// Writes an admin note (`POST /{tenant_id}/admin/members/{user_id}/note`. ADR-0063).
///
/// Written the same way as for service accounts ([`admin_accounts_console::write_note`]. ADR-0065).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn update_note(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberNoteForm>,
) -> Response {
    admin_accounts_console::write_note(
        &state,
        &correlation,
        &tenant,
        &headers,
        AccountTarget::User(&user_id),
        &form,
    )
    .await
}

/// Assigns this member to an app
/// (`POST /{tenant_id}/admin/members/{user_id}/applications/{application_id}/assign`).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn assign_application(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id, application_id)): Path<(String, String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    admin_accounts_console::change_assignment(
        &state,
        &correlation,
        &tenant,
        &headers,
        AccountTarget::User(&user_id),
        &application_id,
        &form,
        true,
    )
    .await
}

/// Removes this member's assignment
/// (`POST /{tenant_id}/admin/members/{user_id}/applications/{application_id}/unassign`).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn unassign_application(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id, application_id)): Path<(String, String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    admin_accounts_console::change_assignment(
        &state,
        &correlation,
        &tenant,
        &headers,
        AccountTarget::User(&user_id),
        &application_id,
        &form,
        false,
    )
    .await
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub csrf_token: String,
}

/// Removes a guest membership (`POST /{tenant_id}/admin/members/{user_id}/revoke`).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn revoke(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<RevokeForm>,
) -> Response {
    match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    let result = state
        .api
        .revoke_member(&correlation.0, &tenant.0, &sso(&headers), &user_id)
        .await;
    match result {
        Ok(()) => found(&base),
        Err(AdminApiError::Unauthorized) => redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => found(&format!("{base}&error=forbidden")),
        Err(AdminApiError::NotFound) => found(&format!("{base}&error=notfound")),
        Err(_) => found(&format!("{base}&error=internal")),
    }
}

/// Disables/enables a user (`POST /{tenant_id}/admin/members/{user_id}/status`).
/// Only users whose home (HOME) is this tenant. One cannot change oneself (the api returns 403).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn set_status(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberStatusForm>,
) -> Response {
    match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    let result = state
        .api
        .update_user_status(
            &correlation.0,
            &tenant.0,
            &sso(&headers),
            &user_id,
            form.status.trim(),
        )
        .await;
    match result {
        Ok(_) => found(&base),
        Err(AdminApiError::Unauthorized) => redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => found(&format!("{base}&error=self")),
        Err(AdminApiError::NotFound) => found(&format!("{base}&error=user-notfound")),
        Err(AdminApiError::Validation(_)) => found(&format!("{base}&error=internal")),
        Err(_) => found(&format!("{base}&error=internal")),
    }
}

/// Reissues a user's password (`POST /{tenant_id}/admin/members/{user_id}/reset-password`).
/// On success the generated password is shown only once.
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn reset_password(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    let admin = match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(uid) => uid,
        AdminResolution::Reject(resp) => return resp,
    };
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    let reset = match state
        .api
        .reset_user_password(&correlation.0, &tenant.0, &sso(&headers), &user_id)
        .await
    {
        Ok(v) => v,
        Err(AdminApiError::Unauthorized) => return redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => return found(&format!("{base}&error=self")),
        Err(AdminApiError::NotFound) => return found(&format!("{base}&error=user-notfound")),
        Err(_) => return found(&format!("{base}&error=internal")),
    };
    let messages = Messages::new(locale(&headers));
    let subject = if form.email.trim().is_empty() {
        user_id.clone()
    } else {
        form.email.trim().to_string()
    };
    Html(render(&PasswordResetResult {
        messages: &messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        subject: &subject,
        setup_url: &reset.setup_url,
        setup_expires_at: &reset.setup_expires_at,
        back_href: &base,
        back_label_key: "admin-members-back",
    }))
    .into_response()
}

/// Suspends a guest membership (`POST /{tenant_id}/admin/members/{user_id}/suspend`. MT24).
/// Unlike removal (deletion), it stops only access while keeping the membership and permissions.
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn suspend(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    set_member_status(
        &state,
        &correlation,
        &tenant,
        &headers,
        &user_id,
        &form,
        "SUSPENDED",
    )
    .await
}

/// Resumes a suspended guest membership (`POST /{tenant_id}/admin/members/{user_id}/resume`. MT24).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn resume(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    set_member_status(
        &state,
        &correlation,
        &tenant,
        &headers,
        &user_id,
        &form,
        "ACTIVE",
    )
    .await
}

#[expect(clippy::too_many_arguments, reason = "legacy")]
async fn set_member_status(
    state: &WebState,
    correlation: &CorrelationId,
    tenant: &WebTenant,
    headers: &HeaderMap,
    user_id: &str,
    form: &MemberActionForm,
    status: &str,
) -> Response {
    match resolve_admin(state, correlation, tenant, headers).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    let notice = if status == "SUSPENDED" {
        "member-suspended"
    } else {
        "member-resumed"
    };
    match state
        .api
        .update_member_status(&correlation.0, &tenant.0, &sso(headers), user_id, status)
        .await
    {
        Ok(()) => found(&format!("{base}&notice={notice}")),
        Err(AdminApiError::Unauthorized) => redirect_to_login(tenant),
        // HOME or states that cannot transition (already suspended etc.) get a 403 from the api.
        Err(AdminApiError::Forbidden) => found(&format!("{base}&error=forbidden")),
        Err(AdminApiError::NotFound) => found(&format!("{base}&error=notfound")),
        Err(_) => found(&format!("{base}&error=internal")),
    }
}

/// Removes a user's MFA (`POST /{tenant_id}/admin/members/{user_id}/reset-mfa`. MT21).
/// Recovery for users who lost their device and cannot remove it themselves. Removes TOTP and passkeys together.
/// No secrets are involved, so no result screen; return to the list with a completion notice (Post/Redirect/Get).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn reset_mfa(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    match state
        .api
        .reset_user_mfa(&correlation.0, &tenant.0, &sso(&headers), &user_id)
        .await
    {
        // Nothing configured is also success, but tell the admin the difference (prevents repeating the operation
        // thinking "it did not work").
        Ok(reset) if !reset.totp_removed && reset.passkeys_removed == 0 => {
            found(&format!("{base}&notice=mfa-none"))
        }
        Ok(_) => found(&format!("{base}&notice=mfa-reset")),
        Err(AdminApiError::Unauthorized) => redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => found(&format!("{base}&error=self")),
        Err(AdminApiError::NotFound) => found(&format!("{base}&error=user-notfound")),
        Err(_) => found(&format!("{base}&error=internal")),
    }
}

/// Reissues a user's tokens (`POST /{tenant_id}/admin/members/{user_id}/reissue-tokens`. ADR-0047).
///
/// Revokes all issued refresh tokens and makes apps re-acquire them. Only tokens are dropped — one step that avoids going as far as
/// disabling (stops their work) or password reissue (forces the user to reset).
/// No secrets are involved, so no result screen; return to the list with a completion notice (Post/Redirect/Get).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn reissue_tokens(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    match state
        .api
        .reissue_user_tokens(&correlation.0, &tenant.0, &sso(&headers), &user_id)
        .await
    {
        // Nothing to drop is also success, but tell the admin the difference (prevents repeating the operation
        // thinking "it did not work"; same as MFA removal and unlock).
        Ok(result) if result.revoked == 0 => found(&format!("{base}&notice=tokens-none")),
        Ok(_) => found(&format!("{base}&notice=tokens-reissued")),
        Err(AdminApiError::Unauthorized) => redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => found(&format!("{base}&error=forbidden")),
        Err(AdminApiError::NotFound) => found(&format!("{base}&error=user-notfound")),
        Err(_) => found(&format!("{base}&error=internal")),
    }
}

/// Unlocks an account (`POST /{tenant_id}/admin/members/{user_id}/unlock`. AP6).
/// Restores a user whose lock time grew under progressive locking, without waiting for expiry. No secrets are involved,
/// so return to the list with a completion notice (Post/Redirect/Get).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn unlock(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    match state
        .api
        .unlock_user(&correlation.0, &tenant.0, &sso(&headers), &user_id)
        .await
    {
        // Not locked in the first place is also success, but tell the admin the difference
        //(prevents repeating the operation thinking "it did not work"; same as MFA removal).
        Ok(result) if !result.was_locked => found(&format!("{base}&notice=unlock-none")),
        Ok(_) => found(&format!("{base}&notice=unlocked")),
        Err(AdminApiError::Unauthorized) => redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => found(&format!("{base}&error=forbidden")),
        Err(AdminApiError::NotFound) => found(&format!("{base}&error=user-notfound")),
        Err(_) => found(&format!("{base}&error=internal")),
    }
}

/// Deletes a user (`POST /{tenant_id}/admin/members/{user_id}/delete`).
/// Only users whose home (HOME) is this tenant. One cannot delete oneself.
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn delete(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, user_id)): Path<(String, String)>,
    Form(form): Form<MemberActionForm>,
) -> Response {
    match resolve_admin(&state, &correlation, &tenant, &headers).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{MEMBERS_LIST}", tenant.prefix());
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}&error=csrf"));
    }
    let result = state
        .api
        .delete_user(&correlation.0, &tenant.0, &sso(&headers), &user_id)
        .await;
    match result {
        Ok(()) => found(&base),
        Err(AdminApiError::Unauthorized) => redirect_to_login(&tenant),
        Err(AdminApiError::Forbidden) => found(&format!("{base}&error=self")),
        Err(AdminApiError::NotFound) => found(&format!("{base}&error=user-notfound")),
        Err(_) => found(&format!("{base}&error=internal")),
    }
}

/// Translation key of the completion notice shown when returning via Post/Redirect/Get.
pub(crate) fn notice_key_for(notice: &str) -> Option<&'static str> {
    match notice {
        "mfa-reset" => Some("admin-members-mfa-reset-done"),
        "mfa-none" => Some("admin-members-mfa-reset-none"),
        "tokens-reissued" => Some("admin-members-token-reissue-done"),
        "tokens-none" => Some("admin-members-token-reissue-none"),
        "unlocked" => Some("admin-members-unlock-done"),
        "unlock-none" => Some("admin-members-unlock-none"),
        "member-suspended" => Some("admin-members-suspend-done"),
        "member-resumed" => Some("admin-members-resume-done"),
        "note-saved" => Some("admin-member-note-saved"),
        "note-cleared" => Some("admin-member-note-cleared"),
        "application-assigned" => Some("admin-member-applications-assigned"),
        "application-unassigned" => Some("admin-member-applications-unassigned"),
        _ => None,
    }
}

pub(crate) fn error_key_for(error: &str) -> Option<&'static str> {
    match error {
        "csrf" => Some("admin-error-csrf"),
        "forbidden" => Some("admin-members-error-home"),
        "notfound" => Some("admin-members-error-notfound"),
        "self" => Some("admin-members-error-self"),
        "user-notfound" => Some("admin-members-error-user-notfound"),
        "forbidden-write" => Some("admin-member-error-forbidden-write"),
        "note-too-long" => Some("admin-member-note-too-long"),
        "application-notfound" => Some("admin-member-applications-error-notfound"),
        "internal" => Some("admin-error-internal"),
        _ => None,
    }
}

fn sso(headers: &HeaderMap) -> String {
    cookies::get(headers, cookies::SSO_SESSION_COOKIE).unwrap_or_default()
}

fn internal_error(messages: &Messages, tenant: &WebTenant, admin: &AdminContext) -> Response {
    let body = render(&ConsoleNotice {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        heading: None,
        message: &messages.get("admin-error-internal"),
        is_error: true,
        back_href: None,
        back_label: "",
    });
    (StatusCode::INTERNAL_SERVER_ERROR, Html(body)).into_response()
}

#[cfg(test)]
mod tests;
