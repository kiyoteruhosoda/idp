use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use std::sync::Arc;
use tower::ServiceExt;

/// The reverse proxy in the single-origin setup (`PUBLISH_TOPOLOGY=single-origin`) routes to web or the api
/// by path. If a web screen path is not listed in `docker/nginx.conf`, it flows to the api via the catch-all
/// and becomes 404 (the route exists in web but is never reached; the same mix-up of path and service as
/// web-origin-relative links not reaching api paths in the domain-split setup).
///
/// Regular expressions are not evaluated. It only checks that **the screen's first segment appears in the config**,
/// detecting regressions where a route was added but its routing forgotten.
#[test]
fn single_origin_proxy_routes_every_web_page_to_web() {
    let conf = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docker/nginx.conf"
    ))
    .expect("read docker/nginx.conf");
    // Only `location` block declaration lines are considered (merely mentioning it in a comment does not route).
    let locations: String = conf
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("location"))
        .collect::<Vec<_>>()
        .join("\n");
    // Non-tenant paths are excluded. `/` and `/assets/...` have dedicated locations in the proxy, and
    // `/healthz` and `/readyz` also exist as api routes, so the api may answer via the catch-all.
    // `/internal/health` correctly **must not be reachable from outside** (blocked by `location /internal/ { return 404; }`;
    // ADR-0031 decision 2). Not flowing to web is as expected, so it is excluded.
    let non_tenant = ["/", "/healthz", "/readyz", "/internal/health"];
    let mut checked = 0;
    for route in declared_route_paths() {
        if non_tenant.contains(&route.as_str()) || route.starts_with("/assets/") {
            continue;
        }
        let Some(segment) = route.trim_start_matches('/').split('/').next() else {
            continue;
        };
        checked += 1;
        assert!(
                locations.contains(segment),
                "route `{route}` is served by web but `{segment}` does not appear in any \
                 location of docker/nginx.conf; in the single-origin setup it flows to the api and becomes 404"
            );
    }
    assert!(checked > 0, "expected routes to check");
}

/// ADR-0031 decision 1: with only a 200, "which service answered" could not be told.
#[tokio::test]
async fn liveness_names_the_service_that_answered() {
    let response = build(test_state())
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["service"], "web");
}

/// ADR-0031 decision 2: details are exposed only behind the internal token.
#[tokio::test]
async fn the_detailed_health_is_not_readable_without_the_service_token() {
    for header in [None, Some("wrong-token")] {
        let mut request = Request::builder().uri("/internal/health");
        if let Some(token) = header {
            request = request.header(assay_contracts::internal_auth::SERVICE_TOKEN_HEADER, token);
        }
        let response = build(test_state())
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "detailed health must not be readable with token={header:?}"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        assert!(
            !String::from_utf8_lossy(&body).contains("git_version"),
            "the rejection response must not carry build info"
        );
    }
}

/// With the token, version, uptime, server time and dependency check results are returned.
#[tokio::test]
async fn the_detailed_health_reports_the_service_state() {
    let state = test_state();
    let token = state.config.internal_service_token().to_string();
    let response = build(state)
        .oneshot(
            Request::builder()
                .uri("/internal/health")
                .header(assay_contracts::internal_auth::SERVICE_TOKEN_HEADER, token)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["service"], "web");
    assert!(json["version"]["git_version"].is_string());
    assert!(json["started_at"].is_string());
    assert!(json["server_time"].is_string());
    assert!(json["uptime_seconds"].is_number());
    // The only dependency web checks is the api (there is no api in tests, so it is a fail).
    assert_eq!(json["checks"][0]["name"], "api");
    assert_eq!(json["status"], json["checks"][0]["status"]);
}

fn test_state() -> WebState {
    WebState::build(Arc::new(
        crate::config::Config::from_env().expect("config with dev defaults"),
    ))
}

/// Regression test that the root `/` does not redirect but returns a guidance page (404) and the response never contains
/// the root tenant's UUID (bare domain access must not expose root).
#[tokio::test]
async fn root_does_not_redirect_or_leak_tenant() {
    let response = build(test_state())
        .oneshot(
            Request::builder()
                .uri("/")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // No redirect (no Location header).
    assert!(
        response
            .headers()
            .get(axum::http::header::LOCATION)
            .is_none(),
        "root must not redirect"
    );
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&body);
    // Do not embed a UUID (`/{tenant_id}/...`) in the body.
    assert!(
        !text.contains("/admin/login"),
        "root page must not expose an admin login link"
    );
    let uuid_re_hits = text
        .split(|c: char| !(c.is_ascii_hexdigit() || c == '-'))
        .any(|tok| uuid::Uuid::parse_str(tok).is_ok());
    assert!(!uuid_re_hits, "root page must not embed any tenant UUID");
}

/// Regression test that a URL matching no route returns the 404 error page (with an HTML body) (not axum's
/// default empty response).
#[tokio::test]
async fn unmatched_route_returns_404_error_page() {
    let response = build(test_state())
        .oneshot(
            Request::builder()
                .uri("/no/such/path")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&body);
    // An error page containing the status code and description is rendered.
    assert!(text.contains("404"), "error page must show the status code");
    assert!(
        text.contains("<!DOCTYPE html>"),
        "fallback must render the full error page, not an empty body"
    );
}

/// Regression test that the error page middleware works on the real router too (405 for a method mismatch, and
/// no exposure of extractor rejection internal messages). Turning error responses into HTML is centralized in
/// `error_pages`, so this only checks it is wired up.
#[tokio::test]
async fn error_responses_are_rendered_as_pages_by_the_router() {
    // POST to a GET-only route (405).
    let response = build(test_state())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("405"), "error page must show the status code");
    assert!(text.contains("<!DOCTYPE html>"));

    // Form extraction rejections must not expose axum's default plain text (internal details).
    let tenant = "019f6514-08ea-7138-ad71-838a7bdd3575";
    let response = build(test_state())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/{tenant}/login"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert!(response.status().is_client_error());
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&body);
    assert!(
        !text.contains("Failed to deserialize"),
        "internal rejection message must not leak: {text}"
    );
    assert!(text.contains("<!DOCTYPE html>"));
}

/// MT20: the middleware decides the display language, and `?lang=` works on **every screen**.
///
/// Verified on the signed-out login screen (a screen renderable without calling the api). A request with `?lang=`
/// (1) is rendered in the given language and (2) saves the `lang` cookie (a temporary switch;
/// not written to user settings — task #79).
/// Previously screens differed in whether they interpreted `?lang=` (only the settings screen did).
#[tokio::test]
async fn language_query_applies_to_every_page_and_is_kept_in_the_cookie() {
    let tenant = "019f6514-08ea-7138-ad71-838a7bdd3575";
    let english = Messages::new(crate::i18n::Locale::En).get("login-title");
    let japanese = Messages::new(crate::i18n::Locale::Ja).get("login-title");

    for (uri, expected, expect_cookie) in [
        // `?lang=` has top priority (stronger than Accept-Language).
        (format!("/{tenant}/admin/login?lang=en"), &english, true),
        (format!("/{tenant}/login?lang=en"), &english, true),
        // Unsupported values are ignored and fall to the next priority (here no Accept-Language, so the default ja).
        (format!("/{tenant}/admin/login?lang=fr"), &japanese, false),
        // Without `?lang=`, the default ja. The cookie is not rewritten either.
        (format!("/{tenant}/admin/login"), &japanese, false),
    ] {
        let response = build(test_state())
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("accept-language", "ja")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let cookies: Vec<String> = response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        let saved = cookies.iter().any(|c| c.starts_with("lang="));
        assert_eq!(saved, expect_cookie, "uri={uri} cookies={cookies:?}");

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains(expected.as_str()), "uri={uri}: {text}");
    }
}

/// Without `?lang=` the `lang` cookie applies, and without it, it falls back to the browser language.
#[tokio::test]
async fn language_falls_back_to_the_cookie_then_the_browser() {
    let tenant = "019f6514-08ea-7138-ad71-838a7bdd3575";
    let english = Messages::new(crate::i18n::Locale::En).get("login-title");
    let uri = format!("/{tenant}/admin/login");

    // The cookie takes priority over the browser language.
    let response = build(test_state())
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header(axum::http::header::COOKIE, "lang=en")
                .header("accept-language", "ja")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    assert!(String::from_utf8_lossy(&body).contains(english.as_str()));

    // Without the cookie, the browser language.
    let response = build(test_state())
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header("accept-language", "en-US,en;q=0.9")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    assert!(String::from_utf8_lossy(&body).contains(english.as_str()));
}

/// Regression test that `Path` extraction works for two-parameter routes under the nest, `{tenant_id}` + `{user_id}` etc.
/// A mismatched extraction makes axum return 500 ("Wrong number of path arguments").
/// Here a body-less POST is expected to stop at the `Form` extraction failure (4xx), and
/// reaching the API is unnecessary (no network dependency).
#[tokio::test]
async fn nested_two_param_routes_extract_path_without_error() {
    let tenant = "019f6514-08ea-7138-ad71-838a7bdd3575";
    let id = "019f7576-b5b8-73f2-a496-0df7a83c667f";
    let post_uris = [
        format!("/{tenant}/admin/members/{id}/revoke"),
        format!("/{tenant}/admin/members/{id}/status"),
        format!("/{tenant}/admin/members/{id}/reset-password"),
        format!("/{tenant}/admin/members/{id}/reset-mfa"),
        format!("/{tenant}/admin/members/{id}/reissue-tokens"),
        format!("/{tenant}/admin/members/{id}/suspend"),
        format!("/{tenant}/admin/members/{id}/resume"),
        format!("/{tenant}/admin/members/{id}/delete"),
        format!("/{tenant}/admin/users/{id}/profile"),
        format!("/{tenant}/admin/users/{id}/permissions/grant"),
        format!("/{tenant}/admin/users/{id}/permissions/revoke"),
        format!("/{tenant}/admin/clients/{id}/edit"),
        format!("/{tenant}/admin/clients/{id}/rotate-secret"),
        format!("/{tenant}/admin/tenants/{id}/update"),
        format!("/{tenant}/admin/tenants/{id}/delete"),
        format!("/{tenant}/admin/tenants/{id}/reset-admin-password"),
        format!("/{tenant}/admin/saml-clients/{id}/update"),
        format!("/{tenant}/admin/saml-clients/{id}/delete"),
    ];
    for uri in post_uris {
        let response = build(test_state())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_ne!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "path extraction failed for {uri}"
        );
        assert!(
            response.status().is_client_error(),
            "unexpected status for {uri}"
        );
    }
}

/// The router sources: `router.rs` and, once it is split, every file under `router/`.
fn router_sources() -> Vec<String> {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src.join("router.rs")];
    let mut pending = vec![src.join("router")];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read router dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                && path.file_name().and_then(|n| n.to_str()) != Some("tests.rs")
            {
                files.push(path);
            }
        }
    }
    files
        .iter()
        .map(|path| std::fs::read_to_string(path).expect("read router source"))
        .collect()
}

/// Every `.route(...)` call in the sources, without whitespace and trailing commas, sorted.
fn route_calls(sources: &[String]) -> Vec<String> {
    let mut calls = Vec::new();
    for source in sources {
        let code = source
            .split("#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for after in code.split(".route(").skip(1) {
            let mut depth = 1usize;
            let mut call = String::new();
            for c in after.chars() {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
                if !c.is_whitespace() {
                    call.push(c);
                }
            }
            let call = call.replace(",)", ")");
            calls.push(call.trim_end_matches(',').to_string());
        }
    }
    calls.sort();
    calls
}

/// The lines of a recorded table, without blank lines.
fn recorded(table: &str) -> Vec<&str> {
    table
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

/// Pins which handler each path and method is bound to. The router is one long list, and reshaping it
/// must not drop a method or rebind a handler. When a route changes on purpose, update the table.
#[test]
fn every_route_is_bound_as_recorded() {
    let actual = route_calls(&router_sources());
    let expected = recorded(include_str!("route_bindings.txt"));
    assert!(
        actual == expected,
        "the route bindings changed. If that is intended, make src/router/route_bindings.txt read:\n{}",
        actual.join("\n")
    );
}

/// The answers table must cover every declared path, or a new route would go unrecorded.
#[test]
fn the_recorded_answers_cover_every_declared_path() {
    let answers = recorded(include_str!("route_answers.txt"));
    let covered: std::collections::HashSet<&str> = answers
        .iter()
        .filter_map(|line| line.split_whitespace().nth(2))
        .collect();
    let missing: Vec<String> = route_calls(&router_sources())
        .iter()
        .map(|call| {
            call.trim_start_matches('"')
                .split('"')
                .next()
                .unwrap_or_default()
                .to_string()
        })
        .filter(|path| {
            !covered.contains(path.as_str())
                && !covered.contains(format!("/{{tenant_id}}{path}").as_str())
        })
        .collect();
    assert!(
        missing.is_empty(),
        "src/router/route_answers.txt has no line for: {missing:?}"
    );
}

/// Pins how every path answers each of five methods without a session or a body: which paths exist,
/// which methods they take, and what stands in front of the handler. The api is not reachable from
/// this test, so pages that need it answer with their error; that is part of what is recorded.
#[tokio::test]
async fn every_route_answers_as_recorded() {
    let app = build(test_state());
    let expected = recorded(include_str!("route_answers.txt"));
    let mut actual = Vec::new();
    for line in &expected {
        let mut fields = line.split_whitespace();
        let who = fields.next().expect("who");
        let method = fields.next().expect("method");
        let path = fields.next().expect("path");
        let mut uri = String::new();
        let mut rest = path.replacen("{tenant_id}", "019f6514-08ea-7138-ad71-838a7bdd3575", 1);
        while let Some(start) = rest.find('{') {
            let end = rest[start..].find('}').expect("closing brace") + start;
            uri.push_str(&rest[..start]);
            uri.push_str("00000000-0000-0000-0000-000000000000");
            rest = rest[end + 1..].to_string();
        }
        uri.push_str(&rest);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(&uri)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        actual.push(format!(
            "{who} {method} {path} {}",
            response.status().as_u16()
        ));
    }
    assert!(
        actual == expected,
        "the answers of the routes changed. If that is intended, make src/router/route_answers.txt read:\n{}",
        actual.join("\n")
    );
}
