//! Assembles the axum router. Merges each context's router with `.merge()` / `.nest()`.

mod admin_api;
mod internal;
mod tenant;

use crate::presentation::correlation;
use crate::presentation::cors;
use crate::presentation::handlers::{
    account_setup, admin, admin_accounts, admin_application_logs, admin_applications, admin_audit,
    admin_authentication_policies, admin_client_permissions, admin_clients, admin_external_idps,
    admin_invitations, admin_login_identifiers, admin_members, admin_permissions, admin_resources,
    admin_restart, admin_saml_service_providers, admin_signing_keys, admin_ssh_keys,
    admin_system_settings, admin_tenant_settings, admin_tenant_smtp, admin_tenants, admin_users,
    app_approver, authorize, consent, discovery, health, internal_admin_token,
    internal_app_approval, internal_auth, internal_device_enrollment, internal_devices,
    internal_runtime_settings, internal_security_status, internal_session_keys,
    internal_sign_in_history, internal_ssh_keys, introspect, invitations, logout, mfa, passkey,
    register, revoke, saml_sso, token, userinfo,
};
use crate::presentation::openapi::ApiDoc;
use crate::presentation::security_headers::add_security_headers;
use crate::presentation::state::AppState;
use crate::presentation::tenant::resolve_tenant;
use axum::middleware;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

pub fn build(state: AppState) -> Router {
    let hsts_max_age = state.config.hsts_max_age();
    let api_docs_enabled = state.config.api_docs_enabled();
    let internal = internal_routes(&state);
    let tenant_scoped = tenant_routes(&state);

    // Paths outside tenants (no prefix; ADR-0009 §6): health checks, internal API, API docs.
    Router::new()
        .route("/healthz", get(health::liveness))
        // App Link for the authenticator app (task #892). assetlinks.json and the guide shown when opened in a browser.
        .route(
            "/.well-known/assetlinks.json",
            get(app_approver::asset_links),
        )
        .route("/app/approve", get(app_approver::app_link_fallback))
        .route("/app/enrolled", get(app_approver::app_link_fallback))
        .route("/readyz", get(health::readiness))
        .nest("/{tenant_id}", tenant_scoped)
        .merge(internal)
        // Swagger UI and OpenAPI document (SEC12). The api surface is public, so they are not served by default
        // (the spec of every endpoint, admin API included, would be readable without auth). Enable them in
        // dev / test environments with `API_DOCS_ENABLED=true`.
        .merge(if api_docs_enabled {
            SwaggerUi::new("/api/docs")
                .url("/api/openapi.json", ApiDoc::openapi())
                .into()
        } else {
            Router::new()
        })
        // CORS (G1). Attached with `layer`, not `route_layer`, because a preflight (OPTIONS) matches
        // no route and would be 405 — it is caught here and returned with CORS headers.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            cors::apply_cors,
        ))
        .layer(axum::middleware::from_fn(correlation::propagate))
        // Per-endpoint duration (G6). Placed outside `correlation::propagate` to measure
        // "entry to exit" including the correlation ID assignment.
        .layer(axum::middleware::from_fn(
            crate::presentation::metrics::track_http_metrics,
        ))
        // The access span records only the path (so `code` and `code_challenge` in the query string
        // never reach the logs; SEC9). The builder is shared with web.
        .layer(TraceLayer::new_for_http().make_span_with(assay_contracts::http_trace::request_span))
        .layer(middleware::from_fn(move |req, next| {
            add_security_headers(req, next, hsts_max_age)
        }))
        .with_state(state)
}

/// Tenant-scoped routes (ADR-0009 §6). Paths do not contain `/{tenant_id}`; it is prefixed with `.nest()`.
/// `resolve_tenant` is attached via `route_layer`, and each handler receives `Extension<ResolvedTenant>`.
fn tenant_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(register::register))
        .route("/auth/verify-email", post(register::verify_email))
        .route("/authorize", get(authorize::authorize))
        // The three token endpoints (client auth = Argon2 verification) go through the load gate (SEC10).
        // When adding routes, put them on the same gate if they involve client authentication.
        .merge(
            Router::new()
                .route("/token", post(token::token))
                .route("/revoke", post(revoke::revoke))
                .route("/introspect", post(introspect::introspect))
                .route_layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    crate::presentation::token_endpoint_load::limit_token_endpoint_load,
                )),
        )
        .route("/userinfo", get(userinfo::userinfo))
        .merge(admin_api::tenants())
        .merge(admin_api::settings())
        .merge(admin_api::members_and_invitations())
        .merge(admin_api::clients_and_permissions())
        .merge(admin_api::users())
        .merge(admin_api::applications_and_resources())
        .merge(admin_api::policies_and_external_idps())
        .merge(admin_api::logs_saml_and_signing_keys())
        .merge(tenant::discovery_approver_and_saml())
        // Attaches tenant resolution (UUID validation, existence / ACTIVE check) to all tenant routes (ADR-0009 §7).
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            resolve_tenant,
        ))
}

/// Internal auth API (ADR-0007 §3, §5). Service-to-service I/F from web (future) to api. Not public
/// (assumes the reverse proxy blocks /internal/*). As defence in depth, a route_layer requiring the
/// service auth token (X-Internal-Auth-Token) is attached to this sub-router only.
fn internal_routes(state: &AppState) -> Router<AppState> {
    Router::new()
        .merge(internal::sign_in())
        .merge(internal::account_and_external_login())
        .merge(internal::authenticators_and_step_up())
        .merge(internal::security_and_devices())
        .merge(internal::app_approval_and_key_binding())
        .merge(internal::account_devices_and_keys())
        .merge(internal::setup_reset_and_consent())
        .merge(internal::passkeys())
        .merge(internal::operations())
        // The "trusted country" attached by web (task #895). Read only on requests that passed the service token check (outer).
        .route_layer(axum::middleware::from_fn(
            crate::presentation::client_country::capture_client_country,
        ))
        // The current browser's device mark attached by web (task #916). Likewise read only inside the service token check.
        .route_layer(axum::middleware::from_fn(
            crate::presentation::client_device::capture_client_device,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            internal_auth::require_service_token,
        ))
}
