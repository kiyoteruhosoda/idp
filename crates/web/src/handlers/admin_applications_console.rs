//! Admin console screen for apps (`/{tenant_id}/admin/applications`. ADR-0054).
//!
//! Provides list, registration, settings changes, deletion, attaching/detaching and moving bindings, and assigning
//! the principals that use it (people, service accounts). Binding targets are picked from a candidate list, not typed IDs (ADR-0067).
//! The actual operations are delegated to the api's `/admin/applications/*` by forwarding the SSO cookie (web does not touch sqlx. ADR-0007).
//!
//! ⚠ **This screen is the recovery path for lockouts** (step 4 of decision 4 in ADR-0054). Before switching, confirm that
//! adding an assignment takes seconds — open one from the list, paste the user ID and submit.

use super::locale;
use crate::admin_dto::{
    group_binding_candidates, parse_binding_choice, ApplicationBindingCandidateView,
    ApplicationCurrentUserView, ApplicationDetailView,
};
use crate::api_client::AdminApiError;
use crate::api_client::AdminCall;
use crate::cookies;
use crate::correlation::CorrelationId;
use crate::csrf::{console_csrf_from, console_csrf_valid_in};
use crate::handler_context::{HandlerContext, HandlerRef};
use crate::handlers::admin_console::AdminPage;
use crate::handlers::admin_console::{
    forbidden_response, redirect_to_login, resolve_admin, AdminContext, AdminResolution,
};
use crate::i18n::Messages;
use crate::state::WebState;
use crate::templates::{render, ApplicationDetail, ApplicationsList, ConsoleNotice};
use crate::tenant::WebTenant;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Form;
use serde::Deserialize;

mod support;

use support::*;

const APPLICATIONS_SEGMENT: &str = "/admin/applications";

macro_rules! admin_or_return {
    ($state:expr, $correlation:expr, $tenant:expr, $headers:expr) => {
        match resolve_admin($crate::handler_context::HandlerRef::new(
            $state,
            $correlation,
            $tenant,
            $headers,
        ))
        .await
        {
            AdminResolution::Ok(uid) => uid,
            AdminResolution::Reject(resp) => return resp,
        }
    };
}

/// App list (`GET /{tenant_id}/admin/applications`).
pub async fn list(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    let result = state
        .api
        .list_applications(AdminCall::new(&correlation.0, &tenant.0, &sso))
        .await;
    let messages = Messages::new(locale(&headers));
    let csrf = console_csrf_from(&headers, state.config.csrf_secret());
    match result {
        Ok(list) => Html(render(&ApplicationsList {
            messages: &messages,
            tenant: &tenant.prefix(),
            admin: Some(admin.chrome()),
            applications: &list.applications,
            record_only: list.is_record_only(),
            csrf: &csrf,
            error: None,
        }))
        .into_response(),
        Err(e) => map_error(AdminPage::new(&messages, &tenant, &admin), &headers, e),
    }
}

/// Screen for one app (`GET /{tenant_id}/admin/applications/{application_id}`).
pub async fn detail(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_tenant_id, application_id)): Path<(String, String)>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    render_detail(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &admin,
        &application_id,
        None,
    )
    .await
}

#[derive(Deserialize)]
pub struct CreateApplicationForm {
    pub display_name: String,
    pub assignment_mode: String,
    /// A checkbox is sent **only when checked**. Unspecified = do not assign.
    #[serde(default)]
    pub assign_creator: Option<String>,
    pub csrf_token: String,
}

/// Registers an app (`POST /{tenant_id}/admin/applications/create`).
pub async fn create(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<CreateApplicationForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return reload_list_with_error(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &sso,
            "admin-error-csrf",
        )
        .await;
    }
    let result = state
        .api
        .for_locale(locale(&headers))
        .create_application(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            form.display_name.trim(),
            form.assignment_mode.trim(),
            form.assign_creator.is_some(),
        )
        .await;
    match result {
        // Go to the screen of the newly created app. ⚠ **Do not return to the list** — right after creating as "individual",
        // both the roster and authentication methods are empty and must be configured next.
        Ok(application) => redirect_detail(&tenant, &application.id),
        Err(AdminApiError::Validation(m) | AdminApiError::Conflict(m)) => {
            reload_list_with_error(
                HandlerRef::new(&state, &correlation, &tenant, &headers),
                &admin,
                &sso,
                &m,
            )
            .await
        }
        Err(e) => {
            let messages = Messages::new(locale(&headers));
            map_error(AdminPage::new(&messages, &tenant, &admin), &headers, e)
        }
    }
}

#[derive(Deserialize)]
pub struct UpdateApplicationForm {
    pub display_name: String,
    pub status: String,
    pub assignment_mode: String,
    pub csrf_token: String,
}

/// Changes an app's settings (`POST /{tenant_id}/admin/applications/{id}/update`).
pub async fn update(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Form(form): Form<UpdateApplicationForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-error-csrf"),
        )
        .await;
    }
    let result = state
        .api
        .for_locale(locale(&headers))
        .update_application(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            &application_id,
            form.display_name.trim(),
            form.status.trim(),
            form.assignment_mode.trim(),
        )
        .await;
    finish(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &admin,
        &application_id,
        result.map(|_| ()),
    )
    .await
}

#[derive(Deserialize)]
pub struct RegisteredDeviceForm {
    /// `true` turns the rule on, anything else turns it off (the screen sends one fixed value per button).
    pub required: String,
    pub csrf_token: String,
}

/// Turns "only from registered devices" on or off
/// (`POST /{tenant_id}/admin/applications/{id}/registered-device`. ADR-0083).
pub async fn set_registered_device(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Form(form): Form<RegisteredDeviceForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-error-csrf"),
        )
        .await;
    }
    let result = crate::api_client::set_application_registered_device_required(
        &state.api.for_locale(locale(&headers)),
        AdminCall::new(&correlation.0, &tenant.0, &sso),
        &application_id,
        form.required.trim() == "true",
    )
    .await;
    finish(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &admin,
        &application_id,
        result.map(|_| ()),
    )
    .await
}

#[derive(Deserialize)]
pub struct BindForm {
    /// The target chosen from the candidate list (`<kind>:<target>`. [`ApplicationBindingCandidateView::choice_value`]).
    #[serde(default)]
    pub candidate: String,
    /// The current owner's app ID, attached only when "move from X" was confirmed (ADR-0067).
    #[serde(default)]
    pub move_from: Option<String>,
    pub csrf_token: String,
}

/// Adds a binding (`POST /{tenant_id}/admin/applications/{id}/bind`. ADR-0059 / ADR-0067).
///
/// If the chosen target is another app's binding, it is not sent right away; a "move from X" confirmation is shown. Only when
/// resent from the confirmation (with `move_from`) is the api asked to move it — the api does detach + bind in one go.
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn bind(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Form(form): Form<BindForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-error-csrf"),
        )
        .await;
    }
    let Some((kind, reference)) = parse_binding_choice(&form.candidate) else {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-applications-bind-invalid"),
        )
        .await;
    };
    let move_from = form
        .move_from
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if move_from.is_none() {
        // Re-fetch the chosen target's current owner (do not trust the value from when the screen was shown). If it is another
        // app's binding, show the confirmation. ⚠ If candidates could not be read, skip the confirmation and send — if there is an
        // owner, the api returns 409 with that app's name, so nothing is silently taken.
        let candidates = state
            .api
            .application_binding_candidates(
                AdminCall::new(&correlation.0, &tenant.0, &sso),
                &application_id,
            )
            .await
            .map(|list| list.candidates)
            .unwrap_or_default();
        if let Some(owned) = candidates.into_iter().find(|c| {
            c.kind == kind
                && c.reference == reference
                && c.application_id
                    .as_deref()
                    .is_some_and(|a| a != application_id)
        }) {
            return render_detail_with(
                HandlerRef::new(&state, &correlation, &tenant, &headers),
                &admin,
                &application_id,
                None,
                Some(owned),
            )
            .await;
        }
    }
    // The kind is validated by the api (copying it here would put the rule in two places).
    let result = state
        .api
        .for_locale(locale(&headers))
        .add_application_binding(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            &application_id,
            kind,
            reference,
            move_from,
        )
        .await;
    finish(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &admin,
        &application_id,
        result.map(|_| ()),
    )
    .await
}

#[derive(Deserialize)]
pub struct DeleteApplicationForm {
    pub csrf_token: String,
}

/// Deletes an app (`POST /{tenant_id}/admin/applications/{id}/delete`).
///
/// Like the api's deletion, removes bindings and principals and deletes (the targets' registrations remain). The screen shows
/// what will be removed first, with a confirmation before sending. After deletion return to the list (the deleted app's screen is 404).
pub async fn delete(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Form(form): Form<DeleteApplicationForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-error-csrf"),
        )
        .await;
    }
    let result = state
        .api
        .for_locale(locale(&headers))
        .delete_application(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            &application_id,
        )
        .await;
    match result {
        Ok(()) => {
            axum::response::Redirect::to(&format!("{}{APPLICATIONS_SEGMENT}", tenant.prefix()))
                .into_response()
        }
        Err(e) => {
            finish(
                HandlerRef::new(&state, &correlation, &tenant, &headers),
                &admin,
                &application_id,
                Err(e),
            )
            .await
        }
    }
}

#[derive(Deserialize)]
pub struct BindingIdForm {
    pub binding_id: String,
    pub csrf_token: String,
}

/// Removes a binding (`POST /{tenant_id}/admin/applications/{id}/unbind`).
pub async fn unbind(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Form(form): Form<BindingIdForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-error-csrf"),
        )
        .await;
    }
    let result = state
        .api
        .for_locale(locale(&headers))
        .remove_application_binding(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            &application_id,
            form.binding_id.trim(),
        )
        .await;
    finish(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &admin,
        &application_id,
        result,
    )
    .await
}

#[derive(Deserialize)]
pub struct AssignForm {
    /// `user` / `service_account`. When copying from "people currently in", `user` is sent.
    #[serde(default = "user_kind")]
    pub kind: String,
    /// User ID for a person, client ID for a service account.
    pub target: String,
    pub csrf_token: String,
}

fn user_kind() -> String {
    "user".to_string()
}

/// Adds a principal (`POST /{tenant_id}/admin/applications/{id}/assign`. ADR-0059).
///
/// One entry point; "person / service account" is chosen after pressing it. The kind is validated by the api.
pub async fn assign(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Form(form): Form<AssignForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-error-csrf"),
        )
        .await;
    }
    let result = state
        .api
        .for_locale(locale(&headers))
        .assign_application_principal(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            &application_id,
            form.kind.trim(),
            form.target.trim(),
        )
        .await;
    finish(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &admin,
        &application_id,
        result.map(|_| ()),
    )
    .await
}

#[derive(Deserialize)]
pub struct UnassignForm {
    /// `user` / `service_account` (each row has a fixed kind).
    pub kind: String,
    /// User ID for a person, client ID for a service account.
    pub target: String,
    pub csrf_token: String,
}

/// Removes a principal (`POST /{tenant_id}/admin/applications/{id}/unassign`). Sent to the api matching the row's kind.
pub async fn unassign(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Form(form): Form<UnassignForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        return render_detail(
            HandlerRef::new(&state, &correlation, &tenant, &headers),
            &admin,
            &application_id,
            Some("admin-error-csrf"),
        )
        .await;
    }
    let api = state.api.for_locale(locale(&headers));
    let result = match form.kind.trim() {
        "service_account" => {
            api.unassign_application_service_account(
                AdminCall::new(&correlation.0, &tenant.0, &sso),
                &application_id,
                form.target.trim(),
            )
            .await
        }
        _ => {
            api.unassign_application_user(
                AdminCall::new(&correlation.0, &tenant.0, &sso),
                &application_id,
                form.target.trim(),
            )
            .await
        }
    };
    finish(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &admin,
        &application_id,
        result,
    )
    .await
}

#[cfg(test)]
mod tests;
