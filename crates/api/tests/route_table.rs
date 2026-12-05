//! Pins the route table of the api: which handler each path and method is bound to, and how every
//! route answers a request that carries no body.
//!
//! The router is one long list, and reshaping it must not move a route to another group of
//! middleware, drop a method or rebind a handler. Two recorded tables hold today's behaviour:
//!
//! - `data/route_bindings.txt`: every `.route(...)` call of the router sources, without whitespace.
//! - `data/route_answers.txt`: the status of each path for five methods without credentials, and
//!   of `GET` with an admin token. Requests carry no body, so no handler gets far enough to change
//!   anything.
//!
//! When a route is added or changed on purpose, update both files; the failure message prints the
//! table as it is now.
//!
//! The answers need a database and run only when `TEST_DATABASE_URL` is set:
//!   TEST_DATABASE_URL='mysql://idp:idp@127.0.0.1:3306/idp' cargo test --test route_table

// Test code is outside the coding rules (tools/rules/check.py requires this exact list).
#![allow(
    clippy::too_many_lines,
    clippy::excessive_nesting,
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::struct_excessive_bools,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

mod support;

use axum::body::Body;
use axum::http::Request;
use std::path::{Path, PathBuf};
use support::{admin_token, send};

/// An id that no row has. Path parameters other than the tenant take this value.
const NO_SUCH_ID: &str = "00000000-0000-0000-0000-000000000000";

/// Paths that the router declares through a constant instead of a literal.
const PATH_CONSTANTS: &[(&str, &str)] = &[(
    "assay_contracts::runtime_settings::SHARED_RUNTIME_SETTINGS_PATH",
    assay_contracts::runtime_settings::SHARED_RUNTIME_SETTINGS_PATH,
)];

/// The router sources: `router.rs` and, once it is split, every file under `router/`.
fn router_sources() -> Vec<String> {
    let presentation = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/presentation");
    let mut files = vec![presentation.join("router.rs")];
    let mut pending: Vec<PathBuf> = vec![presentation.join("router")];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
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

/// The path a `.route(...)` call declares.
fn declared_path(call: &str) -> String {
    if let Some(rest) = call.strip_prefix('"') {
        return rest.split('"').next().unwrap_or_default().to_string();
    }
    let name = call.split(',').next().unwrap_or_default();
    PATH_CONSTANTS
        .iter()
        .find(|(constant, _)| *constant == name)
        .map(|(_, path)| (*path).to_string())
        .unwrap_or_else(|| panic!("add `{name}` to PATH_CONSTANTS"))
}

/// The lines of a recorded table, without blank lines.
fn recorded(table: &str) -> Vec<&str> {
    table
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

#[test]
fn every_route_is_bound_as_recorded() {
    let actual = route_calls(&router_sources());
    let expected = recorded(include_str!("data/route_bindings.txt"));
    assert!(
        actual == expected,
        "the route bindings changed. If that is intended, make tests/data/route_bindings.txt read:\n{}",
        actual.join("\n")
    );
}

/// The answers table must cover every declared path, or a new route would go unrecorded.
#[test]
fn the_recorded_answers_cover_every_declared_path() {
    let answers = recorded(include_str!("data/route_answers.txt"));
    let covered: std::collections::HashSet<&str> = answers
        .iter()
        .filter_map(|line| line.split_whitespace().nth(2))
        .collect();
    let missing: Vec<String> = route_calls(&router_sources())
        .iter()
        .map(|call| declared_path(call))
        .filter(|path| {
            !covered.contains(path.as_str())
                && !covered.contains(format!("/{{tenant_id}}{path}").as_str())
        })
        .collect();
    assert!(
        missing.is_empty(),
        "tests/data/route_answers.txt has no line for: {missing:?}"
    );
}

#[tokio::test]
async fn every_route_answers_as_recorded() {
    let Some(env) = support::setup("route table").await else {
        return;
    };
    let bearer = admin_token(&env.app, &env.pool, &env.root_tenant_id, &env.root_admin_id).await;
    let expected = recorded(include_str!("data/route_answers.txt"));
    let mut actual = Vec::new();
    for line in &expected {
        let mut fields = line.split_whitespace();
        let who = fields.next().expect("who");
        let method = fields.next().expect("method");
        let path = fields.next().expect("path");
        let uri = concrete(path, &env.root_tenant_id);
        let mut request = Request::builder().method(method).uri(&uri);
        if who == "admin" {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let response = send(&env.app, request.body(Body::empty()).expect("request")).await;
        actual.push(format!(
            "{who} {method} {path} {}",
            response.status().as_u16()
        ));
    }
    assert!(
        actual == expected,
        "the answers of the routes changed. If that is intended, make tests/data/route_answers.txt read:\n{}",
        actual.join("\n")
    );
}

/// Fills the path parameters: the tenant with a real one, everything else with an id nobody has.
fn concrete(path: &str, tenant_id: &str) -> String {
    let mut out = String::new();
    let mut rest = path.replacen("{tenant_id}", tenant_id, 1);
    while let Some(start) = rest.find('{') {
        let end = rest[start..].find('}').expect("closing brace") + start;
        out.push_str(&rest[..start]);
        out.push_str(NO_SUCH_ID);
        rest = rest[end + 1..].to_string();
    }
    out.push_str(&rest);
    out
}
