//! Server-rendered screens for client (RP) management (web. ADR-0007 §4).
//!
//! Calls the api's JSON admin APIs (`/admin/clients*`, `RequirePerms<IdpAdmin>`) by forwarding the admin's SSO cookie and
//! renders the results as HTML. Authorization, data operations and auditing are on the api side; web only has screens and CSRF (`console_csrf_token`).
//! HTML is rendered with Askama templates (`templates/console/`), and user input is auto-escaped.
//! `client_secret` is shown in plaintext only on the screen at creation/reissue.

use super::locale;
use crate::admin_dto::{ClientCreatedView, ClientListView, ClientView};
use crate::api_client::AdminApiError;
use crate::api_client::AdminCall;
use crate::cookies;
use crate::correlation::CorrelationId;
use crate::csrf::{console_csrf_from, console_csrf_valid_in};
use crate::handler_context::HandlerContext;
use crate::handler_context::HandlerRef;
use crate::handlers::admin_console::{
    forbidden_response, redirect_to_login, resolve_admin, AdminContext, AdminResolution,
};
use crate::handlers::found;
use crate::i18n::Messages;
use crate::state::WebState;
use crate::templates::{
    client_usage, render, ClientDetail, ClientForm, ClientFormValues, ClientSecret, ClientsList,
    ConsoleNotice,
};
use crate::tenant::WebTenant;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Form;
use serde::Deserialize;
use serde_json::json;

mod support;

use support::*;

const CLIENTS_SEGMENT: &str = "/admin/clients";

/// Registration lineage (ADR-0038). **Rows of the same `clients` table are routed to two screens by purpose.**
///
/// Integrations go in the `/admin/clients` list and single-item screen; service accounts go in the account list
/// (`/admin/accounts?kind=service_account`) and the `/admin/service-accounts/{client_id}` screen
/// (ADR-0065). Edit, secret reissue, delete and permission paths share `/admin/clients/{client_id}/*`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientKind {
    /// Integration (OIDC RP). Has `authorization_code`.
    RelyingParty,
    /// Service account (a machine principal). Has `client_credentials`.
    ServiceAccount,
}

impl ClientKind {
    fn usage(self) -> &'static str {
        match self {
            Self::RelyingParty => client_usage::USER_LOGIN,
            Self::ServiceAccount => client_usage::SYSTEM,
        }
    }

    fn new_key(self) -> &'static str {
        match self {
            Self::RelyingParty => "admin-clients-new",
            Self::ServiceAccount => "admin-service-accounts-new",
        }
    }

    /// Which lineage a registered client belongs to. The presence of `client_credentials` alone decides it.
    fn of(client: &ClientView) -> Self {
        if is_system_client(client) {
            Self::ServiceAccount
        } else {
            Self::RelyingParty
        }
    }

    /// Reverse lookup from the purpose string (the form's hidden value). Unknown values fall back to integration.
    fn from_usage(usage: &str) -> Self {
        if usage == client_usage::SYSTEM {
            Self::ServiceAccount
        } else {
            Self::RelyingParty
        }
    }

    /// The new registration screen (also the form's submit target).
    fn new_href(self, tenant: &WebTenant) -> String {
        match self {
            Self::RelyingParty => format!("{}{CLIENTS_SEGMENT}/new", tenant.prefix()),
            Self::ServiceAccount => format!("{}/admin/service-accounts/new", tenant.prefix()),
        }
    }

    /// The list to return to. Service accounts are listed in the account list (ADR-0065).
    fn list_href(self, tenant: &WebTenant) -> String {
        match self {
            Self::RelyingParty => format!("{}{CLIENTS_SEGMENT}", tenant.prefix()),
            Self::ServiceAccount => {
                format!("{}/admin/accounts?kind=service_account", tenant.prefix())
            }
        }
    }
}

/// Common preprocessing at the start of each handler: resolves the admin and returns the user_id or a redirect Response.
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

// ── List ──────────────────────────────────────────────────────────────────────

/// List of integrations (OIDC RPs) (`GET /{tenant_id}/admin/clients`).
///
/// Paging is done on the api (DB) side (G7). web carries over the page position in the query and only builds the pager's
/// prev/next links from the response's `total`, never receiving all rows. Service accounts are not listed here
/// (they are in the account list. ADR-0065). **Filtering is passed to the api** — receiving one page and thinning it
/// in web would make the total and pager disagree with the actual counts (ADR-0038).
pub async fn list(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let offset = query.offset.unwrap_or(0).max(0);
    let mut page_query = crate::pagination::page_query(offset);
    // Both together cannot be created (ADR-0032 Revised), so a single grant splits them exclusively.
    page_query.push(("grant_type", "authorization_code".to_string()));
    let result = state
        .api
        .list_clients(
            AdminCall::new(&correlation.0, &tenant.0, &sso(&headers)),
            &page_query,
        )
        .await;
    let messages = Messages::new(locale(&headers));
    match result {
        Ok(page) => Html(render_list(&messages, &tenant, &admin, &page, offset)).into_response(),
        Err(e) => map_data_error(&messages, &tenant, &admin, &headers, e),
    }
}

/// Query of the client list. Only the page position is carried over (no filtering).
#[derive(Debug, Default, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub offset: Option<i64>,
}

// ── New registration form ──────────────────────────────────────────────────────────

/// New registration form for integrations (`/admin/clients/new`).
pub async fn new_form(
    state: State<WebState>,
    correlation: Extension<CorrelationId>,
    tenant: Extension<WebTenant>,
    headers: HeaderMap,
) -> Response {
    new_form_of_kind(
        ClientKind::RelyingParty,
        state,
        correlation,
        tenant,
        headers,
    )
    .await
}

/// New registration form for service accounts (`/admin/service-accounts/new`).
pub async fn new_service_account_form(
    state: State<WebState>,
    correlation: Extension<CorrelationId>,
    tenant: Extension<WebTenant>,
    headers: HeaderMap,
) -> Response {
    new_form_of_kind(
        ClientKind::ServiceAccount,
        state,
        correlation,
        tenant,
        headers,
    )
    .await
}

/// **The entry point decides the purpose** (ADR-0038). The form offers no choice and carries it in a hidden field.
async fn new_form_of_kind(
    kind: ClientKind,
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let messages = Messages::new(locale(&headers));
    let csrf = console_csrf_from(&headers, state.config.csrf_secret());
    let mut values = ClientFormValues::default_new();
    values.usage = kind.usage().to_string();
    Html(render_new_form(
        &messages, &tenant, &admin, &csrf, &values, None,
    ))
    .into_response()
}

// ── Executing new registration ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct NewClientForm {
    pub app_name: String,
    /// Client type. The field is hidden for system use, so it must be accepted even when not sent
    /// (`client_type_for` leans toward confidential. ADR-0032).
    #[serde(default)]
    pub client_type: String,
    pub redirect_uris: String,
    /// Scopes are received as checkboxes (accepted values are limited to the 4 OIDC ones).
    /// A check is "sent only when checked", so it is received as `Option`. `openid` is required, so it
    /// has no field and `selected_scopes` always adds it.
    #[serde(default)]
    pub scope_profile: Option<String>,
    #[serde(default)]
    pub scope_email: Option<String>,
    #[serde(default)]
    pub scope_offline_access: Option<String>,
    /// Client purpose (`client_usage`. ADR-0032). The api does not hold this value, so web
    /// translates it into the presence of `redirect_uris` and `allow_client_credentials`.
    pub usage: String,
    /// Client authentication method (G3). The select is rendered only for confidential, so it is optional.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Verification key for `private_key_jwt` (JWK Set JSON. ADR-0030). Likewise rendered only for confidential.
    #[serde(default)]
    pub jwks: Option<String>,
    /// Admin note (ADR-0065). A field drawn only for new service account registrations, so it is optional.
    #[serde(default)]
    pub note: String,
    pub csrf_token: String,
}

pub async fn create(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<NewClientForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let values = ClientFormValues {
        app_name: form.app_name.clone(),
        client_type: form.client_type.clone(),
        redirect_uris: form.redirect_uris.clone(),
        scopes: selected_scopes(
            &form.scope_profile,
            &form.scope_email,
            &form.scope_offline_access,
        )
        .join(" "),
        client_status: "ACTIVE".to_string(),
        usage: form.usage.clone(),
        token_endpoint_auth_method: auth_method_or_default(&form.token_endpoint_auth_method),
        jwks: form.jwks.clone().unwrap_or_default(),
        note: form.note.clone(),
    };

    // Messages (FluentBundle) is not Send, so it is not held across the api await (same reason as login.rs).
    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        let messages = Messages::new(locale(&headers));
        let csrf = console_csrf_from(&headers, state.config.csrf_secret());
        return bad_request_form(render_new_form(
            &messages,
            &tenant,
            &admin,
            &csrf,
            &values,
            Some("admin-error-csrf"),
        ));
    }

    // For system use the client_type select is not rendered, so send confidential even if no value arrives
    // (with public, neither `client_credentials` nor `private_key_jwt` can work).
    let client_type = client_type_for(&form.usage, &form.client_type);
    let body = json!({
        "app_name": form.app_name,
        "client_type": client_type,
        "redirect_uris": redirect_uris_for(&form.usage, &form.redirect_uris),
        "scopes": selected_scopes(
            &form.scope_profile,
            &form.scope_email,
            &form.scope_offline_access,
        ),
        "allow_client_credentials": allows_client_credentials(&form.usage),
        // The new form keeps the method/verification key fields in the DOM while public is selected (just hidden).
        // Hidden fields are still submitted, so for public drop the verification key before passing to the api — sending a key
        // with public is rejected as "cannot register with this method". The method itself is not read by the api for
        // public (always `none`), so it can be passed as is.
        "token_endpoint_auth_method": form.token_endpoint_auth_method,
        "jwks": jwks_for_new_client(&client_type, &form.token_endpoint_auth_method, &form.jwks),
        // The note is sent only for service accounts (sending it for an integration makes the api refuse with 400. ADR-0065). Empty is not sent.
        "note": note_for_new_client(&form.usage, &form.note),
    });
    // Carry over the resolved language so the api's validation/conflict messages show on this screen (MT20).
    let result = state
        .api
        .for_locale(locale(&headers))
        .create_client(
            AdminCall::new(&correlation.0, &tenant.0, &sso(&headers)),
            body,
        )
        .await;
    let messages = Messages::new(locale(&headers));
    let csrf = console_csrf_from(&headers, state.config.csrf_secret());
    match result {
        Ok(created) => Html(render_secret_result(
            &messages, &tenant, &admin, &created, true,
        ))
        .into_response(),
        Err(AdminApiError::Validation(m)) | Err(AdminApiError::Conflict(m)) => bad_request_form(
            render_new_form_with_message(&messages, &tenant, &admin, &csrf, &values, &m),
        ),
        Err(e) => map_data_error(&messages, &tenant, &admin, &headers, e),
    }
}

// ── Details ──────────────────────────────────────────────────────────────────────

pub async fn detail(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_, client_id)): Path<(String, String)>,
    Query(query): Query<DetailQuery>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);
    // `Messages` (the fluent bundle) is not Send, so build it **after all awaits are done**.
    // Holding it across an await makes the handler's future non-Send, failing axum's `Handler`.
    let client = match state
        .api
        .get_client(AdminCall::new(&correlation.0, &tenant.0, &sso), &client_id)
        .await
    {
        Ok(client) => Some(client),
        Err(AdminApiError::NotFound) => None,
        Err(e) => {
            let messages = Messages::new(locale(&headers));
            return map_data_error(&messages, &tenant, &admin, &headers, e);
        }
    };
    let Some(client) = client else {
        let messages = Messages::new(locale(&headers));
        return not_found(&messages, &tenant, &admin);
    };
    // A service account's single-item screen is on the account side (ADR-0065). When returning here from an edit or
    // permission change, send it there keeping the result (`?error=`).
    if is_system_client(&client) {
        let mut href = service_account_href(&tenant, &client_id);
        if let Some(error) = query.error.as_deref() {
            href.push_str(&format!("?error={}", urlencoding(error)));
        }
        return found(&href);
    }

    // Admin permissions (ADR-0037). If fetching held codes fails, fail the whole screen — confusing an empty list with an
    // unreadable one could wrongly lead to re-granting "missing" permissions that are actually there.
    let permission_codes = match state
        .api
        .list_client_permissions(AdminCall::new(&correlation.0, &tenant.0, &sso), &client_id)
        .await
    {
        Ok(p) => p.permission_codes,
        Err(e) => {
            let messages = Messages::new(locale(&headers));
            return map_data_error(&messages, &tenant, &admin, &headers, e);
        }
    };
    // Only integrations reach here (service accounts were sent to their own screen above). Integrations have no way to get
    // an admin token, so grant candidates are not fetched — if any are still held, only revocation is shown (ADR-0037).
    let grantable: Vec<String> = Vec::new();
    let permissions_load_failed = false;

    let messages = Messages::new(locale(&headers));
    let csrf = console_csrf_from(&headers, state.config.csrf_secret());
    Html(render_detail(
        &messages,
        &tenant,
        &admin,
        &client,
        &csrf,
        &permission_codes,
        &grantable,
        permissions_load_failed,
        query.error.as_deref().and_then(permission_error_key),
    ))
    .into_response()
}

/// Query of the details screen. Carries the error kind when returning via Post/Redirect/Get from grant/revoke.
#[derive(Debug, Deserialize)]
pub struct DetailQuery {
    #[serde(default)]
    pub error: Option<String>,
}

pub(crate) fn permission_error_key(error: &str) -> Option<&'static str> {
    match error {
        "csrf" => Some("admin-error-csrf"),
        "code" => Some("api-client-permission-not-grantable"),
        "notfound" => Some("admin-client-not-found-message"),
        "internal" => Some("admin-error-internal"),
        _ => None,
    }
}

// ── Granting/revoking admin permissions (ADR-0037. Post/Redirect/Get) ──────────────────────────

#[derive(Debug, Deserialize)]
pub struct PermissionForm {
    pub permission_code: String,
    pub csrf_token: String,
}

pub async fn grant_permission(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_, client_id)): Path<(String, String)>,
    Form(form): Form<PermissionForm>,
) -> Response {
    apply_permission_change(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &client_id,
        &form,
        true,
    )
    .await
}

pub async fn revoke_permission(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_, client_id)): Path<(String, String)>,
    Form(form): Form<PermissionForm>,
) -> Response {
    apply_permission_change(
        HandlerRef::new(&state, &correlation, &tenant, &headers),
        &client_id,
        &form,
        false,
    )
    .await
}

async fn apply_permission_change(
    context: HandlerRef<'_>,
    client_id: &str,
    form: &PermissionForm,
    grant: bool,
) -> Response {
    let HandlerRef {
        state,
        correlation,
        tenant,
        headers,
    } = context;
    match resolve_admin(context).await {
        AdminResolution::Ok(_) => {}
        AdminResolution::Reject(resp) => return resp,
    }
    let base = format!("{}{CLIENTS_SEGMENT}/{client_id}", tenant.prefix());
    if !console_csrf_valid_in(headers, &form.csrf_token, state.config.csrf_secret()) {
        return found(&format!("{base}?error=csrf"));
    }
    let sso = sso(headers);
    let result = if grant {
        state
            .api
            .grant_client_permission(
                AdminCall::new(&correlation.0, &tenant.0, &sso),
                client_id,
                &form.permission_code,
            )
            .await
    } else {
        state
            .api
            .revoke_client_permission(
                AdminCall::new(&correlation.0, &tenant.0, &sso),
                client_id,
                &form.permission_code,
            )
            .await
    };
    match result {
        Ok(_) => found(&base),
        Err(AdminApiError::Unauthorized) => redirect_to_login(tenant),
        Err(AdminApiError::Forbidden) => forbidden_response(headers),
        // Blanket admin permissions and unknown codes end up here (they are not among the screen's options,
        // but the api rejects them when POSTed directly. ADR-0037).
        Err(AdminApiError::Validation(_)) => found(&format!("{base}?error=code")),
        Err(AdminApiError::NotFound) => found(&format!("{base}?error=notfound")),
        Err(_) => found(&format!("{base}?error=internal")),
    }
}

// ── Edit form ──────────────────────────────────────────────────────────────

pub async fn edit_form(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Path((_, client_id)): Path<(String, String)>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let result = state
        .api
        .get_client(
            AdminCall::new(&correlation.0, &tenant.0, &sso(&headers)),
            &client_id,
        )
        .await;
    let messages = Messages::new(locale(&headers));
    let csrf = console_csrf_from(&headers, state.config.csrf_secret());
    match result {
        Ok(client) => {
            let values = ClientFormValues::from_client(&client);
            Html(render_edit_form(
                &messages, &tenant, &admin, &client, &csrf, &values, None,
            ))
            .into_response()
        }
        Err(AdminApiError::NotFound) => not_found(&messages, &tenant, &admin),
        Err(e) => map_data_error(&messages, &tenant, &admin, &headers, e),
    }
}

// ── Executing the edit ────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct EditClientForm {
    pub app_name: String,
    pub redirect_uris: String,
    /// Scopes are received as checkboxes (same as new registration; `openid` is required so it has no field).
    #[serde(default)]
    pub scope_profile: Option<String>,
    #[serde(default)]
    pub scope_email: Option<String>,
    #[serde(default)]
    pub scope_offline_access: Option<String>,
    pub client_status: String,
    /// Client purpose (`client_usage`. ADR-0032). Goes through the same translation as new registration.
    pub usage: String,
    /// Client authentication method (G3). Sent only for confidential.
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    /// Verification key for `private_key_jwt` (JWK Set JSON. ADR-0030). Key rotation is done by replacing
    /// this field.
    #[serde(default)]
    pub jwks: Option<String>,
    pub csrf_token: String,
}

pub async fn update(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_, client_id)): Path<(String, String)>,
    Form(form): Form<EditClientForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);
    let sso = sso(&headers);

    // Fetch the current client in case of re-display (for read-only display such as the type). ClientView is Send.
    let client = match state
        .api
        .get_client(AdminCall::new(&correlation.0, &tenant.0, &sso), &client_id)
        .await
    {
        Ok(c) => c,
        Err(AdminApiError::NotFound) => {
            let messages = Messages::new(locale(&headers));
            return not_found(&messages, &tenant, &admin);
        }
        Err(e) => {
            let messages = Messages::new(locale(&headers));
            return map_data_error(&messages, &tenant, &admin, &headers, e);
        }
    };
    let mut values = ClientFormValues::from_client(&client);
    values.app_name = form.app_name.clone();
    values.redirect_uris = form.redirect_uris.clone();
    values.scopes = selected_scopes(
        &form.scope_profile,
        &form.scope_email,
        &form.scope_offline_access,
    )
    .join(" ");
    values.client_status = form.client_status.clone();
    values.usage = form.usage.clone();
    if let Some(method) = form.token_endpoint_auth_method.as_deref() {
        values.token_endpoint_auth_method = method.to_string();
    }
    values.jwks = form.jwks.clone().unwrap_or_default();

    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        let messages = Messages::new(locale(&headers));
        let csrf = console_csrf_from(&headers, state.config.csrf_secret());
        let err = messages.get("admin-error-csrf");
        return bad_request_form(render_edit_form(
            &messages,
            &tenant,
            &admin,
            &client,
            &csrf,
            &values,
            Some(err),
        ));
    }

    let body = json!({
        "app_name": form.app_name,
        "redirect_uris": redirect_uris_for(&form.usage, &form.redirect_uris),
        "scopes": selected_scopes(
            &form.scope_profile,
            &form.scope_email,
            &form.scope_offline_access,
        ),
        "client_status": form.client_status,
        "allow_client_credentials": allow_client_credentials_update(&form.usage),
        "token_endpoint_auth_method": form.token_endpoint_auth_method,
        "jwks": jwks_for_method(&form.token_endpoint_auth_method, &form.jwks),
    });
    let result = state
        .api
        .for_locale(locale(&headers))
        .update_client(
            AdminCall::new(&correlation.0, &tenant.0, &sso),
            &client_id,
            body,
        )
        .await;
    let messages = Messages::new(locale(&headers));
    let csrf = console_csrf_from(&headers, state.config.csrf_secret());
    match result {
        Ok(_) => found(&format!("{}{CLIENTS_SEGMENT}/{client_id}", tenant.prefix())),
        Err(AdminApiError::NotFound) => not_found(&messages, &tenant, &admin),
        Err(AdminApiError::Validation(m)) | Err(AdminApiError::Conflict(m)) => bad_request_form(
            render_edit_form(&messages, &tenant, &admin, &client, &csrf, &values, Some(m)),
        ),
        Err(e) => map_data_error(&messages, &tenant, &admin, &headers, e),
    }
}

// ── Secret reissue ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CsrfForm {
    pub csrf_token: String,
}

/// Logically deletes a client (ADR-0035). The row remains, disappears from the list, and authorization/tokens stop working.
pub async fn delete(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_, client_id)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);

    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        let messages = Messages::new(locale(&headers));
        return bad_request_page(&messages, &tenant, &admin, "admin-error-csrf");
    }
    // The list to return to differs by lineage (service accounts go to the account list. ADR-0065). It cannot be looked up
    // after deletion, so read it first. Deletion proceeds even if it cannot be read (the return just becomes the integration list).
    let kind = state
        .api
        .get_client(
            AdminCall::new(&correlation.0, &tenant.0, &sso(&headers)),
            &client_id,
        )
        .await
        .map(|c| ClientKind::of(&c))
        .unwrap_or(ClientKind::RelyingParty);
    let result = state
        .api
        .for_locale(locale(&headers))
        .delete_client(
            AdminCall::new(&correlation.0, &tenant.0, &sso(&headers)),
            &client_id,
        )
        .await;
    let messages = Messages::new(locale(&headers));
    match result {
        // After deletion the details page is 404, so return to the list.
        Ok(()) => found(&kind.list_href(&tenant)),
        Err(AdminApiError::NotFound) => not_found(&messages, &tenant, &admin),
        Err(e) => map_data_error(&messages, &tenant, &admin, &headers, e),
    }
}

pub async fn rotate_secret(
    HandlerContext {
        state,
        correlation,
        tenant,
        headers,
    }: HandlerContext,
    Path((_, client_id)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let admin = admin_or_return!(&state, &correlation, &tenant, &headers);

    if !console_csrf_valid_in(&headers, &form.csrf_token, state.config.csrf_secret()) {
        let messages = Messages::new(locale(&headers));
        return bad_request_page(&messages, &tenant, &admin, "admin-error-csrf");
    }
    let rotated = state
        .api
        .for_locale(locale(&headers))
        .rotate_client_secret(
            AdminCall::new(&correlation.0, &tenant.0, &sso(&headers)),
            &client_id,
        )
        .await;
    match rotated {
        Ok(secret) => {
            // The reissue result is shown by re-fetching the details (ClientView is Send).
            let client = state
                .api
                .get_client(
                    AdminCall::new(&correlation.0, &tenant.0, &sso(&headers)),
                    &client_id,
                )
                .await;
            let messages = Messages::new(locale(&headers));
            match client {
                Ok(client) => Html(render_rotated_result(
                    &messages,
                    &tenant,
                    &admin,
                    &client,
                    &secret.client_secret,
                ))
                .into_response(),
                Err(e) => map_data_error(&messages, &tenant, &admin, &headers, e),
            }
        }
        Err(AdminApiError::Validation(m)) => {
            let messages = Messages::new(locale(&headers));
            bad_request_page_msg(&messages, &tenant, &admin, &m)
        }
        Err(AdminApiError::NotFound) => {
            let messages = Messages::new(locale(&headers));
            not_found(&messages, &tenant, &admin)
        }
        Err(e) => {
            let messages = Messages::new(locale(&headers));
            map_data_error(&messages, &tenant, &admin, &headers, e)
        }
    }
}

#[cfg(test)]
mod tests;
