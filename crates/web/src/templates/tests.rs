use super::*;
use crate::admin_dto::{
    RuntimeSettingView, SettingChoiceView, SystemSettingsView, TenantOverrideView,
    TenantSettingView, TenantSettingsListView,
};
use crate::i18n::{Locale, Messages};

mod console_and_login;
mod security_and_layout;

fn tenant_setting(
    key: &str,
    kind: &str,
    value: &str,
    origin: &str,
    whole: &str,
) -> TenantSettingView {
    TenantSettingView {
        key: key.to_string(),
        description: format!("{key} の説明"),
        kind: kind.to_string(),
        choices: Vec::new(),
        value: value.to_string(),
        origin: origin.to_string(),
        whole_idp_value: whole.to_string(),
    }
}

fn render_settings_page(
    messages: &Messages,
    tenant_settings: Option<&TenantSettingsListView>,
    system: Option<&SystemSettingsView>,
) -> String {
    render(&AdminSettings {
        messages,
        tenant: "/t",
        admin: Some(ConsoleAdmin {
            label: "admin",
            tenant_name: Some("Acme"),
            permissions: &["idp.tenant.admin".to_string()],
            csrf_token: "test-console-csrf",
        }),
        tenant_id: "00000000-0000-7000-8000-000000000000",
        tenant_name: "Acme",
        tenant_status: "ACTIVE",
        tenant_self_registration: false,
        tenant_email_login: false,
        csrf: "csrf-token",
        saved: false,
        error_key: None,
        tenant_settings,
        tenant_smtp: None,
        system,
        pending_api_keys: &[],
        stale_web_keys: &[],
        filter: &crate::settings_filter::SettingsFilter::default(),
        tenant_values_total: 0,
        runtime_total: 0,
    })
}

fn render_with_tenant_smtp(
    messages: &Messages,
    tenant_smtp: Option<&crate::admin_dto::TenantSmtpView>,
) -> String {
    render(&AdminSettings {
        messages,
        tenant: "/t",
        admin: Some(ConsoleAdmin {
            label: "admin",
            tenant_name: Some("Acme"),
            permissions: &["idp.smtp:write".to_string()],
            csrf_token: "test-console-csrf",
        }),
        tenant_id: "00000000-0000-7000-8000-000000000000",
        tenant_name: "Acme",
        tenant_status: "ACTIVE",
        tenant_self_registration: false,
        tenant_email_login: false,
        csrf: "csrf-token",
        saved: false,
        error_key: None,
        tenant_settings: None,
        tenant_smtp,
        system: None,
        pending_api_keys: &[],
        stale_web_keys: &[],
        filter: &crate::settings_filter::SettingsFilter::default(),
        tenant_values_total: 0,
        runtime_total: 0,
    })
}

/// Extracts the `<li>` of one item (to check each item's display without mixing it with others).
fn tenant_value_item(html: &str, key: &str) -> String {
    let marker = format!("id=\"tenant-value-{key}\"");
    let start = html
        .find(&marker)
        .unwrap_or_else(|| panic!("{key}: {html}"));
    let end = html[start..].find("</li>").expect("item end");
    html[start..start + end].to_string()
}

fn assert_attributes(html: &str, shared: &[&str], extra: &[&str]) {
    // The entry is rendered `hidden`, and the script removes it after confirming "WebAuthn is usable here".
    // **If the wrapper id drifts, nobody can see it**, so pin them as a pair.
    assert!(
        html.contains(r#"<div id="passkey-login" hidden>"#),
        "{html}"
    );
    for attribute in shared.iter().chain(extra) {
        assert!(html.contains(attribute), "{attribute} missing from {html}");
    }
}

fn html_has_link(html: &str, href: &str) -> bool {
    html.contains(&format!(r#"href="{href}""#))
}

/// Enumerates templates' `href="…"` / `action="…"` / `src="…"` as (file name, value).
///
/// `src` is checked too because forgetting the serving route for `<script src="/assets/…">` gives 404,
/// and behaviour silently disappears while the screen still renders (actually happened with `client-form.js`).
fn template_link_targets() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("read templates dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, out);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("html") {
                continue;
            }
            let name = path.display().to_string();
            let source = std::fs::read_to_string(&path).expect("read template");
            for attr in ["href=\"", "action=\"", "src=\""] {
                for after in source.split(attr).skip(1) {
                    if let Some(len) = after.find('"') {
                        out.push((name.clone(), after[..len].to_string()));
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(
        std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/templates")),
        &mut out,
    );
    out
}

/// Normalizes a template value into a form comparable with `router.rs` paths. `None` if undecidable.
fn normalize_template_path(raw: &str) -> Option<String> {
    let raw = raw.trim();
    // External URLs, anchors and empty values are not routes.
    if raw.is_empty()
        || raw.starts_with("http://")
        || raw.starts_with("https://")
        || raw.starts_with('#')
        || raw.starts_with("mailto:")
    {
        return None;
    }
    // The whole value is a template expression (= a URL built by the handler; may be absolute).
    if raw.starts_with("{{") && raw.ends_with("}}") && raw.matches("{{").count() == 1 {
        return None;
    }
    let path = crate::router::collapse_params(raw);
    // Query and fragment do not matter for identifying the route.
    let path = path.split(['?', '#']).next().unwrap_or_default();
    // Drop the leading tenant prefix (`{{ tenant }}…` / `/{{ t.id }}…`).
    let path = path.strip_prefix("{}").unwrap_or(path);
    let path = path.strip_prefix("/{}").unwrap_or(path);
    path.starts_with('/').then(|| path.to_string())
}
