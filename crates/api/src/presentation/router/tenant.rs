//! Routes under a tenant that are not the admin API: discovery, the authenticator app and SAML.

use super::*;

/// Discovery documents, the API of the authenticator app, and the SAML endpoints.
pub(super) fn discovery_approver_and_saml() -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::openid_configuration),
        )
        .route("/.well-known/jwks.json", get(discovery::jwks))
        // Endpoints called by the authenticator app (task #892, ADR-0077). The app holds no token and signs each operation with its key.
        .route(
            "/app-approver/enrollments",
            post(app_approver::start_enrollment),
        )
        .route(
            "/app-approver/enrollments/{id}/key",
            put(app_approver::submit_key),
        )
        .route(
            "/app-approver/enrollments/{id}/activate",
            post(app_approver::activate),
        )
        .route(
            "/app-approver/requests/{id}",
            get(app_approver::view_request),
        )
        .route(
            "/app-approver/requests/{id}/approve",
            post(app_approver::approve),
        )
        .route("/app-approver/requests/{id}/deny", post(app_approver::deny))
        .route("/app-approver/keys/{key_id}", get(app_approver::key_state))
        .route(
            "/app-approver/keys/{key_id}/revoke",
            post(app_approver::revoke),
        )
        // SAML IdP metadata output (public; the metadata an SP imports to trust assay).
        .route("/saml/metadata", get(discovery::saml_idp_metadata))
        // SAML SSO endpoint (the SingleSignOnService the metadata advertises; supports both Redirect and POST).
        .route(
            "/saml/sso",
            get(saml_sso::sso_redirect).post(saml_sso::sso_post),
        )
}
