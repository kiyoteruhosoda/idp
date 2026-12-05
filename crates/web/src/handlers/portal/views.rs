//! Rendering the portal's forms again with a message.

use super::*;
use crate::correlation::CorrelationId;

pub(super) fn render_login_form(
    messages: &Messages,
    tenant_prefix: &str,
    csrf: &str,
    error_key: Option<&str>,
) -> String {
    render(&PortalLogin {
        messages,
        tenant_prefix,
        csrf,
        error_key,
        // On re-display (credential errors etc.) the external IdP buttons are omitted. This is a synchronous render
        // function that cannot await the api, and distributing the list to every caller for that is not worth it.
        // Users can see the buttons by going back to the login screen once (`GET /login`).
        external_providers: &[],
    })
}

/// Fetches enabled external IdPs (empty on failure; the login screen itself is always shown).
pub(super) async fn load_external_providers(
    state: &WebState,
    correlation: &CorrelationId,
    tenant: &WebTenant,
) -> Vec<assay_contracts::auth::ExternalIdpButton> {
    let request = assay_contracts::auth::InternalExternalProvidersRequest {
        tenant_id: Some(tenant.0.clone()),
    };
    match state.api.external_providers(&correlation.0, &request).await {
        Ok(assay_contracts::auth::InternalExternalProvidersResponse::Ok { providers }) => providers,
        Ok(_) => Vec::new(),
        Err(e) => {
            tracing::error!(error = %e, "external idp list call to api failed");
            Vec::new()
        }
    }
}

/// Renders the forced password change form HTML from the shared template ([`ForcedPasswordChange`]).
/// Submits to the portal's `POST /{tenant_id}/login/password-change` (the admin console uses a different action).
pub(super) fn render_password_change_form(
    messages: &Messages,
    tenant_prefix: &str,
    csrf: &str,
    username: &str,
    error_key: Option<&str>,
) -> String {
    render(&ForcedPasswordChange {
        messages,
        action: &format!("{tenant_prefix}/login/password-change"),
        csrf,
        username,
        error_key,
    })
}

#[expect(clippy::too_many_arguments, reason = "legacy")]
pub(super) fn reshow_password_change(
    messages: &Messages,
    tenant_prefix: &str,
    status: StatusCode,
    csrf: &str,
    username: &str,
    error_key: &str,
) -> Response {
    (
        status,
        Html(render_password_change_form(
            messages,
            tenant_prefix,
            csrf,
            username,
            Some(error_key),
        )),
    )
        .into_response()
}

pub(super) fn reshow_login(
    messages: &Messages,
    tenant_prefix: &str,
    status: StatusCode,
    csrf: &str,
    error_key: &str,
) -> Response {
    (
        status,
        Html(render_login_form(
            messages,
            tenant_prefix,
            csrf,
            Some(error_key),
        )),
    )
        .into_response()
}

pub(super) fn reshow_mfa(
    messages: &Messages,
    tenant_prefix: &str,
    status: StatusCode,
    csrf: &str,
    error_key: &str,
) -> Response {
    (
        status,
        Html(render(&PortalMfa {
            messages,
            action: &format!("{tenant_prefix}/login/mfa"),
            csrf,
            error_key: Some(error_key),
        })),
    )
        .into_response()
}

pub(super) fn message_page(messages: &Messages, key: &str, status: StatusCode) -> Response {
    let body = render(&MessagePage {
        lang: messages.lang(),
        title: messages.get("portal-login-title"),
        message: messages.get(key),
    });
    (status, Html(body)).into_response()
}
