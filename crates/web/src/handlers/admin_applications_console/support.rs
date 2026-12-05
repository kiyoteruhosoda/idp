//! Helpers of the applications console: finishing a POST, rendering the detail page, redirects and error mapping.

use super::*;
use crate::api_client::AdminCall;

// ── Helpers ─────────────────────────────────────────────────────────────────

#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) async fn finish(
    state: &WebState,
    correlation: &CorrelationId,
    tenant: &WebTenant,
    admin: &AdminContext,
    headers: &HeaderMap,
    application_id: &str,
    result: Result<(), AdminApiError>,
) -> Response {
    match result {
        // PRG. The details are re-fetched for rendering, so a reload does not repeat the operation.
        Ok(()) => redirect_detail(tenant, application_id),
        Err(AdminApiError::NotFound) => {
            let messages = Messages::new(locale(headers));
            not_found(&messages, tenant, admin)
        }
        // Input errors (400 / 409) show the api's message as is. Copying the checks into web would
        // split the rules into two places and one would go stale.
        Err(AdminApiError::Validation(m) | AdminApiError::Conflict(m)) => {
            render_detail(
                state,
                correlation,
                tenant,
                admin,
                headers,
                application_id,
                Some(&m),
            )
            .await
        }
        Err(e) => {
            let messages = Messages::new(locale(headers));
            map_error(&messages, tenant, admin, headers, e)
        }
    }
}

/// Re-fetches the details and renders (with an error if needed).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) async fn render_detail(
    state: &WebState,
    correlation: &CorrelationId,
    tenant: &WebTenant,
    admin: &AdminContext,
    headers: &HeaderMap,
    application_id: &str,
    error: Option<&str>,
) -> Response {
    render_detail_with(
        state,
        correlation,
        tenant,
        admin,
        headers,
        application_id,
        error,
        None,
    )
    .await
}

/// Re-fetches the details and renders. If there is a `pending_move`, attaches the "move from X" confirmation (ADR-0067).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) async fn render_detail_with(
    state: &WebState,
    correlation: &CorrelationId,
    tenant: &WebTenant,
    admin: &AdminContext,
    headers: &HeaderMap,
    application_id: &str,
    error: Option<&str>,
    pending_move: Option<ApplicationBindingCandidateView>,
) -> Response {
    let sso = sso(headers);
    let detail = match state
        .api
        .get_application(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            application_id,
        )
        .await
    {
        Ok(detail) => detail,
        Err(AdminApiError::NotFound) => {
            let messages = Messages::new(locale(headers));
            return not_found(&messages, tenant, admin);
        }
        Err(e) => {
            let messages = Messages::new(locale(headers));
            return map_error(&messages, tenant, admin, headers, e);
        }
    };
    // Only for "everyone", fetch the people currently in (the copy source. Decision 3 of ADR-0054).
    // ⚠ Even if this fails, show the screen — being unable to fix the settings would be worse.
    let current = if detail.application.is_individual() {
        None
    } else {
        state
            .api
            .application_current_users(
                AdminCall::new(&correlation.0, &tenant.0, &sso),
                application_id,
            )
            .await
            .ok()
    };
    // Binding candidates (ADR-0067). ⚠ Even if this fails, show the screen (the screen says the candidates could not be read).
    let candidates = state
        .api
        .application_binding_candidates(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            application_id,
        )
        .await
        .ok();
    let candidates_unavailable = candidates.is_none();
    let candidate_groups =
        group_binding_candidates(candidates.map(|c| c.candidates).unwrap_or_default());
    // Build Messages after the await (it is non-Send, so it must not live across an await).
    let messages = Messages::new(locale(headers));
    let csrf = console_csrf_from(headers, state.config.csrf_secret());
    let delete_summary = delete_summary(&messages, &detail);
    // "Individual" apps need no copy source, so render it empty (the screen decides what to show).
    let no_users: Vec<ApplicationCurrentUserView> = Vec::new();
    let body = render(&ApplicationDetail {
        messages: &messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        application: &detail.application,
        assigned: &detail.assigned,
        assigned_service_accounts: &detail.assigned_service_accounts,
        current_users: current
            .as_ref()
            .map(|c| c.users.as_slice())
            .unwrap_or(&no_users),
        current_users_truncated: current.as_ref().map(|c| c.truncated).unwrap_or(false),
        current_users_total: current.as_ref().map(|c| c.total).unwrap_or(0),
        candidate_groups: &candidate_groups,
        candidates_unavailable,
        pending_move: pending_move.as_ref(),
        delete_summary: &delete_summary,
        record_only: detail.is_record_only(),
        csrf: &csrf,
        error,
    });
    match error {
        Some(_) => (StatusCode::BAD_REQUEST, Html(body)).into_response(),
        None => Html(body).into_response(),
    }
}

/// Summary of what "delete this app" removes. ⚠ The api's deletion (`delete_application`) **removes bindings and
/// principals and deletes** (does not refuse), so the counts are phrased as "things to remove".
pub(super) fn delete_summary(messages: &Messages, detail: &ApplicationDetailView) -> String {
    let bindings = detail.application.bindings.len();
    let principals = detail.assigned.len() + detail.assigned_service_accounts.len();
    if bindings == 0 && principals == 0 {
        return messages.get("admin-applications-delete-empty");
    }
    messages.get_args(
        "admin-applications-delete-summary",
        &[
            ("bindings", &bindings.to_string()),
            ("principals", &principals.to_string()),
        ],
    )
}

/// Re-fetches the list and re-renders with an error (not PRG, so the reason can be shown).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) async fn reload_list_with_error(
    state: &WebState,
    correlation: &CorrelationId,
    tenant: &WebTenant,
    admin: &AdminContext,
    headers: &HeaderMap,
    sso: &str,
    error: &str,
) -> Response {
    let list = state
        .api
        .list_applications(AdminCall::new(&correlation.0, &tenant.0, sso))
        .await;
    let (applications, record_only) = match list {
        Ok(list) => {
            let record_only = list.is_record_only();
            (list.applications, record_only)
        }
        Err(_) => (Vec::new(), true),
    };
    let messages = Messages::new(locale(headers));
    let csrf = console_csrf_from(headers, state.config.csrf_secret());
    (
        StatusCode::BAD_REQUEST,
        Html(render(&ApplicationsList {
            messages: &messages,
            tenant: &tenant.prefix(),
            admin: Some(admin.chrome()),
            applications: &applications,
            record_only,
            csrf: &csrf,
            error: Some(error),
        })),
    )
        .into_response()
}

pub(super) fn redirect_detail(tenant: &WebTenant, application_id: &str) -> Response {
    axum::response::Redirect::to(&format!(
        "{}{APPLICATIONS_SEGMENT}/{application_id}",
        tenant.prefix()
    ))
    .into_response()
}

pub(super) fn sso(headers: &HeaderMap) -> String {
    cookies::get(headers, cookies::SSO_SESSION_COOKIE).unwrap_or_default()
}

pub(super) fn not_found(messages: &Messages, tenant: &WebTenant, admin: &AdminContext) -> Response {
    (
        StatusCode::NOT_FOUND,
        Html(render(&ConsoleNotice {
            messages,
            tenant: &tenant.prefix(),
            admin: Some(admin.chrome()),
            heading: None,
            message: "api-application-not-found",
            is_error: true,
            back_href: Some(&format!("{}{APPLICATIONS_SEGMENT}", tenant.prefix())),
            back_label: "admin-applications-back",
        })),
    )
        .into_response()
}

pub(super) fn map_error(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    headers: &HeaderMap,
    e: AdminApiError,
) -> Response {
    match e {
        AdminApiError::Unauthorized => redirect_to_login(tenant),
        AdminApiError::Forbidden => forbidden_response(headers),
        _ => internal_error(messages, tenant, admin),
    }
}

pub(super) fn internal_error(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Html(render(&ConsoleNotice {
            messages,
            tenant: &tenant.prefix(),
            admin: Some(admin.chrome()),
            heading: None,
            message: "admin-error-internal",
            is_error: true,
            back_href: Some(&format!("{}{APPLICATIONS_SEGMENT}", tenant.prefix())),
            back_label: "admin-applications-back",
        })),
    )
        .into_response()
}
