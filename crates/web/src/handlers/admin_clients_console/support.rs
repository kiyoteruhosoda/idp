//! Shared by the clients console: parsing the forms, rendering the pages and the common responses.

use super::*;

// ── Shared form representation and parsing ────────────────────────────────────────────────

/// Note sent to the api on new registration. Sent only for service accounts and only when not empty (ADR-0065).
pub(super) fn note_for_new_client(usage: &str, note: &str) -> Option<String> {
    (usage == client_usage::SYSTEM && !note.trim().is_empty()).then(|| note.to_string())
}

/// Single-item screen for a service account (ADR-0065).
pub(super) fn service_account_href(tenant: &WebTenant, client_id: &str) -> String {
    format!("{}/admin/service-accounts/{client_id}", tenant.prefix())
}

/// Minimal encoding of query values (values re-put into `?error=`; everything except alphanumerics and `-` becomes %XX).
pub(super) fn urlencoding(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Whether the purpose includes `client_credentials` (ADR-0032).
pub(super) fn allows_client_credentials(usage: &str) -> bool {
    usage == client_usage::SYSTEM
}

/// `allow_client_credentials` sent to the api on update.
///
/// Since the grace clause of ADR-0032 was removed on 2026-08-27, the "both" shape (`client_credentials` + redirect_uri) is
/// rejected by the api on both registration and update, so **the purpose is always uniquely determined by the screen value**.
/// This function used to return `None` (= leave alone) to preserve existing combinations, but that input can no longer be created.
pub(super) fn allow_client_credentials_update(usage: &str) -> bool {
    allows_client_credentials(usage)
}

/// redirect_uri according to the purpose. System use has none, so leftover field values are not sent
/// (so hidden field values do not survive when saving after switching the purpose).
pub(super) fn redirect_uris_for(usage: &str, raw: &str) -> Vec<String> {
    if usage == client_usage::SYSTEM {
        Vec::new()
    } else {
        parse_uris(raw)
    }
}

/// client_type according to the purpose. For system use the select is not rendered, so it is confidential
/// even if no value arrives.
pub(super) fn client_type_for(usage: &str, raw: &str) -> String {
    if usage == client_usage::SYSTEM {
        "confidential".to_string()
    } else {
        raw.to_string()
    }
}

pub(super) fn parse_uris(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(str::to_string).collect()
}

/// Empty fields (and whitespace-only) are treated as "unspecified" and not sent to the api. Sending an empty string as is
/// makes the api read it as "a value was specified" and fail validation.
pub(super) fn blank_to_none(raw: &Option<String>) -> Option<String> {
    raw.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The verification key is sent only when `private_key_jwt` is selected (ADR-0030).
///
/// The edit form's field still contains the current key, so sending it as is in an update switching to another method
/// would make the api read "a key was specified" and reject it for anything but `private_key_jwt`
/// (= the method could not be switched from the screen). Values not matching the method are not sent.
pub(super) fn jwks_for_method(method: &Option<String>, raw: &Option<String>) -> Option<String> {
    if method.as_deref() != Some("private_key_jwt") {
        return None;
    }
    blank_to_none(raw)
}

/// Verification key sent to the api on new registration.
///
/// `jwks_for_method` plus the client type check. The new form keeps the verification key field in the DOM even while
/// public is selected (if not rendered, the field would not reappear when JS switches back to confidential),
/// so values submitted while still public are dropped here. The edit form does not show the method/key fields for public,
/// so this check is not needed there (the client type cannot be changed after registration).
pub(super) fn jwks_for_new_client(
    client_type: &str,
    method: &Option<String>,
    raw: &Option<String>,
) -> Option<String> {
    if client_type != "confidential" {
        return None;
    }
    jwks_for_method(method, raw)
}

/// Authentication method when re-rendering the new registration form after an input error.
///
/// The new form's select is always rendered so a value normally arrives, but if not, it is aligned to the same
/// `private_key_jwt` as the new form's initial selection (`ClientFormValues::default_new`) and the api's default (ADR-0036).
/// If the 3 places had separate defaults, the selection would change between the initial display and a re-render.
pub(super) fn auth_method_or_default(raw: &Option<String>) -> String {
    raw.as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("private_key_jwt")
        .to_string()
}

/// Turns the checked scopes into the array sent to the api.
///
/// `openid` is required at registration (`validate_scopes`), so it has no field and is always put first.
/// Making it removable would show an option that always yields a 400 the moment it is removed.
pub(super) fn selected_scopes(
    profile: &Option<String>,
    email: &Option<String>,
    offline_access: &Option<String>,
) -> Vec<String> {
    let mut scopes = vec!["openid".to_string()];
    for (checked, scope) in [
        (profile, "profile"),
        (email, "email"),
        (offline_access, "offline_access"),
    ] {
        if checked.is_some() {
            scopes.push(scope.to_string());
        }
    }
    scopes
}

// ── CSRF ─────────────────────────────────────────────────────────────────────

pub(super) fn sso(headers: &HeaderMap) -> String {
    cookies::get(headers, cookies::SSO_SESSION_COOKIE).unwrap_or_default()
}

// ── Rendering ──────────────────────────────────────────────────────────────

pub(super) fn render_list(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    page: &ClientListView,
    offset: i64,
) -> String {
    let list_href = ClientKind::RelyingParty.list_href(tenant);
    let links = crate::pagination::pager_links(&list_href, &[], offset, page.limit, page.total);
    render(&ClientsList {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        title: messages.get("admin-clients-title"),
        new_label: messages.get(ClientKind::RelyingParty.new_key()),
        new_href: ClientKind::RelyingParty.new_href(tenant),
        none_label: messages.get("admin-clients-none"),
        clients: &page.clients,
        total: page.total,
        prev_href: links.prev,
        next_href: links.next,
    })
}

#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) fn render_new_form(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    csrf: &str,
    values: &ClientFormValues,
    error_key: Option<&str>,
) -> String {
    let error = error_key.map(|k| messages.get(k));
    render(&ClientForm {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        csrf,
        error: error.as_deref(),
        heading: &messages.get(ClientKind::from_usage(&values.usage).new_key()),
        action: &ClientKind::from_usage(&values.usage).new_href(tenant),
        is_new: true,
        values,
        list_href: ClientKind::from_usage(&values.usage).list_href(tenant),
    })
}

#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) fn render_new_form_with_message(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    csrf: &str,
    values: &ClientFormValues,
    error: &str,
) -> String {
    render(&ClientForm {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        csrf,
        error: Some(error),
        heading: &messages.get(ClientKind::from_usage(&values.usage).new_key()),
        action: &ClientKind::from_usage(&values.usage).new_href(tenant),
        is_new: true,
        values,
        list_href: ClientKind::from_usage(&values.usage).list_href(tenant),
    })
}

#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) fn render_edit_form(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    client: &ClientView,
    csrf: &str,
    values: &ClientFormValues,
    error: Option<String>,
) -> String {
    render(&ClientForm {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        csrf,
        error: error.as_deref(),
        heading: &format!("{}: {}", messages.get("admin-client-edit"), client.app_name),
        action: &format!(
            "{}{CLIENTS_SEGMENT}/{}/edit",
            tenant.prefix(),
            client.client_id
        ),
        is_new: false,
        values,
        list_href: ClientKind::of(client).list_href(tenant),
    })
}

#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) fn render_detail(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    client: &ClientView,
    csrf: &str,
    permission_codes: &[String],
    grantable_permissions: &[String],
    permissions_load_failed: bool,
    error_key: Option<&'static str>,
) -> String {
    render(&ClientDetail {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        client,
        csrf,
        permission_codes,
        grantable_permissions,
        permissions_load_failed,
        // Only clients that can use `client_credentials` can get tokens for an audience. Which audiences are allowed is
        // decided not here but by the "principals" of the app claiming that audience (ADR-0059).
        shows_resources: is_system_client(client),
        // Only system clients can get admin tokens (ADR-0037). Attaching to others would have no effect,
        // so the whole section is hidden. However, if already held, it is shown so it can be revoked.
        shows_permissions: is_system_client(client) || !permission_codes.is_empty(),
        // Unlike revocation, the grant form is shown only for system clients. Do not let ineffective permissions be added to
        // a browser-login client that merely still has permissions left after its purpose changed, etc.
        shows_grant_form: is_system_client(client),
        error_key,
        list_href: ClientKind::of(client).list_href(tenant),
    })
}

/// Whether it is a system client (can use `client_credentials`). Only this kind can get admin tokens (`resource={issuer}/
/// {tenant_id}/admin`), so admin permissions actually take effect only here
/// (ADR-0037). The api does not let public clients have `client_credentials`, so
/// the presence in grant_types alone decides it.
pub(super) fn is_system_client(client: &ClientView) -> bool {
    client.grant_types.iter().any(|g| g == "client_credentials")
}

pub(super) fn render_secret_result(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    created: &ClientCreatedView,
    is_new: bool,
) -> String {
    render_secret_page(
        ClientKind::of(&created.client),
        messages,
        tenant,
        admin,
        &created.client.client_id,
        created.client_secret.as_deref(),
        is_new,
    )
}

pub(super) fn render_rotated_result(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    client: &ClientView,
    secret: &str,
) -> String {
    render_secret_page(
        ClientKind::of(client),
        messages,
        tenant,
        admin,
        &client.client_id,
        Some(secret),
        false,
    )
}

#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) fn render_secret_page(
    kind: ClientKind,
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    client_id: &str,
    secret: Option<&str>,
    is_new: bool,
) -> String {
    let heading = if is_new {
        messages.get("admin-client-created-title")
    } else {
        messages.get("admin-client-secret-rotated-title")
    };
    render(&ClientSecret {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        heading: &heading,
        client_id,
        secret,
        list_href: kind.list_href(tenant),
    })
}

// ── Shared response helpers ──────────────────────────────────────────────────

/// Maps the api's 401/403 to web screen behavior (lead to login / 403 screen). Anything else is 500.
pub(super) fn map_data_error(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    headers: &HeaderMap,
    e: AdminApiError,
) -> Response {
    match e {
        AdminApiError::Unauthorized => redirect_to_login(tenant),
        AdminApiError::Forbidden => forbidden_response(headers),
        AdminApiError::NotFound => not_found(messages, tenant, admin),
        other => {
            tracing::error!(error = ?debug_error(&other), "admin client console data error");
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
    }
}

pub(super) fn debug_error(e: &AdminApiError) -> String {
    match e {
        AdminApiError::Validation(m) => format!("validation: {m}"),
        AdminApiError::Conflict(m) => format!("conflict: {m}"),
        AdminApiError::Transport(m) => format!("transport: {m}"),
        AdminApiError::NotFound => "not_found".into(),
        AdminApiError::Unauthorized => "unauthorized".into(),
        AdminApiError::Forbidden => "forbidden".into(),
    }
}

pub(super) fn bad_request_form(html: String) -> Response {
    (StatusCode::BAD_REQUEST, Html(html)).into_response()
}

pub(super) fn bad_request_page(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    error_key: &str,
) -> Response {
    bad_request_page_msg(messages, tenant, admin, &messages.get(error_key))
}

pub(super) fn bad_request_page_msg(
    messages: &Messages,
    tenant: &WebTenant,
    admin: &AdminContext,
    message: &str,
) -> Response {
    let body = render(&ConsoleNotice {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        heading: None,
        message,
        is_error: true,
        back_href: Some(&format!("{}{CLIENTS_SEGMENT}", tenant.prefix())),
        back_label: &messages.get("admin-client-back"),
    });
    (StatusCode::BAD_REQUEST, Html(body)).into_response()
}

pub(super) fn not_found(messages: &Messages, tenant: &WebTenant, admin: &AdminContext) -> Response {
    let body = render(&ConsoleNotice {
        messages,
        tenant: &tenant.prefix(),
        admin: Some(admin.chrome()),
        heading: Some(&messages.get("admin-client-not-found-title")),
        message: &messages.get("admin-client-not-found-message"),
        is_error: false,
        back_href: Some(&format!("{}{CLIENTS_SEGMENT}", tenant.prefix())),
        back_label: &messages.get("admin-client-back"),
    });
    (StatusCode::NOT_FOUND, Html(body)).into_response()
}
