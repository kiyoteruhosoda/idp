//! Assembly of web's axum router (ADR-0009 §6, §10, MT13).
//!
//! Except for non-tenant paths (`/healthz`, `/readyz`), every screen URL is uniformly placed under
//! `/{tenant_id}/...` (no special branch even for root; same scheme as the api's router.rs).

mod assets;
mod console;
mod sign_in;

use crate::client_ip::resolve_client_ip;
use crate::correlation;
use crate::display_preferences::resolve_display_preferences;
use crate::error_pages;
use crate::handlers::{
    account_setup, admin_accounts_console, admin_applications_console,
    admin_authentication_policies_console, admin_clients_console, admin_console,
    admin_external_idps_console, admin_invitations_console, admin_login_identifiers_console,
    admin_members_console, admin_resources_console, admin_restart_console,
    admin_saml_clients_console, admin_settings, admin_signing_keys_console, admin_status_console,
    admin_tenants_console, admin_users_console, app_approval, authenticators, consent,
    console_script, device_enrollment, external_login, health, invitation_accept, locale, login,
    mfa_totp, page_scripts, passkey, password_change, password_reset, portal, react_assets,
    rp_logout, saml_sso, step_up, stylesheet, submit_feedback_script, user_security, user_settings,
    vendor_assets, verify_email, web_app_manifest,
};
use crate::i18n::Messages;
use crate::login_context::load_rp_login_context;
use crate::security_headers::add_security_headers;
use crate::state::WebState;
use crate::templates::{render, MessagePage};
use crate::tenant::capture_tenant;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::Router;
use tower_http::trace::TraceLayer;

pub fn build(state: WebState) -> Router {
    let hsts_max_age = state.config.hsts_max_age();
    let trust_forwarded = state.config.trust_forwarded_headers();
    let cookie_policy = state.config.cookie_policy().clone();
    let tenant_scoped = tenant_routes(&state);

    Router::new()
        .route("/", get(root_entrypoint))
        .route("/healthz", get(health::liveness))
        .route("/readyz", get(health::readiness))
        // Detailed health (ADR-0031). Returns version, uptime, server time and reachability of the api.
        // The public surface (`/healthz`, `/readyz`) goes only as far as the service name; details are behind the service token.
        .merge(
            Router::new()
                .route("/internal/health", get(health::internal_health))
                .route_layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    crate::internal_auth::require_service_token,
                )),
        )
        .merge(assets::styles_and_icons())
        .merge(assets::scripts())
        // Binding SSO sessions to the device key (Chrome's DBSC. task #887, ADR-0074). Not tenant-scoped
        // (there is one SSO session cookie per origin).
        .route("/dbsc/register", post(crate::session_key::register))
        .route("/dbsc/refresh", post(crate::session_key::refresh))
        // Routes under this nest with `{user_id}` etc. have two path parameters together with the
        // nesting `{tenant_id}`. Handlers must receive them as a `Path<(String, String)>` tuple
        // (`Path<String>` gives a runtime 500 "Wrong number of path arguments").
        .nest("/{tenant_id}", tenant_scoped)
        // Requests matching no route get the 404 error page (avoids axum's default empty response).
        .fallback(error_pages::fallback)
        // Tell the api which device signed in (task #872). Whatever the login path, only whether the response set the SSO
        // session cookie is looked at. Placed inside the tracking key (correlation) and client IP.
        // For SSO sessions bound to the device key, the long cookie is removed without a matching short cookie (task #887).
        // Placed inside the cookie name mapping (looks at mapped names) and inside the tracking key.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::session_key::enforce,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::device_observation::observe_sign_ins,
        ))
        // Keep the current request's trustworthy country only for the request so it can be attached to internal api calls (task #895).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::client_country::scope_client_country,
        ))
        .layer(axum::middleware::from_fn(correlation::propagate))
        // Mapping session cookie names (over HTTPS only `__Host-` prefixed ones are read. task #583).
        // Placed outside the routes so it runs before any handler or route_layer.
        .layer(axum::middleware::from_fn(move |req, next| {
            crate::cookies::bind_session_cookie_names(cookie_policy.clone(), req, next)
        }))
        // Deciding the client IP (SEC1). Whether to trust `X-Forwarded-For` is gated by the same setting key as the api;
        // when untrusted it falls back to the TCP peer. Handlers receive only the result via `Extension<ClientIp>`.
        .layer(axum::middleware::from_fn(move |req, next| {
            resolve_client_ip(trust_forwarded, req, next)
        }))
        // Make the bodies of all error responses (4xx / 5xx) the shared error page. Responses returned by handlers without a body,
        // extractor rejections and method mismatches (405) are also turned into HTML here (see the `error_pages` module
        // documentation). Placing it outside routing covers unmatched and rejected paths too.
        .layer(axum::middleware::from_fn(error_pages::render_error_pages))
        // The access span records only the path (do not drop single-use handles like `?auth_session=` in the query string
        // into logs. SEC9). The building is shared with the api.
        .layer(TraceLayer::new_for_http().make_span_with(assay_contracts::http_trace::request_span))
        .layer(axum::middleware::from_fn(move |req, next| {
            add_security_headers(req, next, hsts_max_age)
        }))
        .with_state(state)
}

/// The routes under `/{tenant_id}`, with what stands in front of all of them.
fn tenant_routes(state: &WebState) -> Router<WebState> {
    Router::new()
        .merge(sign_in::sign_in_and_out())
        .merge(sign_in::passwords_and_setup())
        .merge(sign_in::settings_and_authenticators())
        .merge(sign_in::security_and_invitations())
        .merge(sign_in::consent_mfa_and_passkeys())
        .merge(console::entry())
        .merge(console::policies_and_external_idps())
        .merge(console::users_and_settings())
        .merge(console::tenants_and_clients())
        .merge(console::saml_clients_and_users())
        .merge(console::accounts())
        .merge(console::members_and_invitations())
        .merge(console::logs_and_applications())
        .merge(console::resources_and_keys())
        // Deciding the display language (MT20) happens inside tenant resolution. The priority of `?lang=` / user setting / cookie /
        // `ui_locales` / browser language is unified here, and each handler just calls
        // `handlers::locale`.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            resolve_display_preferences,
        ))
        // Re-fetching the context an authorization request brings (`login_hint` / `ui_locales`. G12). The language decision
        // reads `ui_locales`, so it sits outside (= runs before) `resolve_display_preferences`.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            load_rp_login_context,
        ))
        .route_layer(axum::middleware::from_fn(capture_tenant))
}

/// Landing for the root (no tenant specified).
///
/// It used to redirect to `/{root_tenant_id}/admin/login`, which exposed the root tenant's UUID and the admin login
/// screen just by accessing the bare domain, a possible starting point for attacks on root.
/// To avoid revealing tenants, the redirect was removed and a generic guidance page not touching any specific tenant is
/// rendered (legitimate users access via the `/{tenant_id}/...` URL given by their admin).
async fn root_entrypoint(headers: HeaderMap) -> impl IntoResponse {
    let messages = Messages::new(locale(&headers));
    (
        StatusCode::NOT_FOUND,
        Html(render(&MessagePage {
            lang: messages.lang(),
            title: messages.get("root-landing-title"),
            message: messages.get("root-landing-message"),
        })),
    )
}

/// Collects the paths `build` declared in `route`, with parameter names collapsed (`/admin/users/{}`).
///
/// It reads its own source because axum's `Router` does not expose registered paths. This keeps checks needing the route
/// list (template link targets, reverse proxy routing) from diverging from a separate list updated by hand
/// whenever routes are added.
#[cfg(test)]
pub(crate) fn declared_route_paths() -> std::collections::HashSet<String> {
    // The routes are spread over this file and the files under `router/`.
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src.join("router.rs")];
    for entry in std::fs::read_dir(src.join("router")).expect("read router dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && path.file_name().and_then(|n| n.to_str()) != Some("tests.rs")
        {
            files.push(path);
        }
    }
    // Below this function (test-only code) there are path strings that are not routes, so cut them off.
    // Comment lines are also dropped (so example `route`s written as explanations are not counted as real routes).
    let source: String = files
        .iter()
        .map(|path| std::fs::read_to_string(path).expect("read router source"))
        .flat_map(|source| {
            source
                .split("#[cfg(test)]")
                .next()
                .unwrap_or_default()
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut paths = std::collections::HashSet::new();
    for after in source.split(".route(").skip(1) {
        let Some(open) = after.find('"') else {
            continue;
        };
        let Some(len) = after[open + 1..].find('"') else {
            continue;
        };
        paths.insert(collapse_params(&after[open + 1..open + 1 + len]));
    }
    paths
}

/// Collapses parameters like `{{ expr }}` (Askama) and `{param}` (axum routes) into `{}`.
/// Discards everything up to the closing symbol at once so consecutive opening symbols `{{` count as one parameter.
#[cfg(test)]
pub(crate) fn collapse_params(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let Some(end) = rest[start..].find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        out.push_str("{}");
        // Skip consecutive closing symbols like `}}`.
        rest = rest[start + end..].trim_start_matches('}');
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests;
