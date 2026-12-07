use super::*;

/// Second-based settings are shown with a readable duration (owner: "seconds are hard to read", task #887).
#[test]
fn seconds_are_shown_with_a_readable_duration() {
    let ja = Messages::new(Locale::Ja);
    let en = Messages::new(Locale::En);
    assert_eq!(duration_label(&ja, 604_800).as_deref(), Some("7 日"));
    assert_eq!(duration_label(&ja, 28_800).as_deref(), Some("8 時間"));
    assert_eq!(duration_label(&ja, 2_592_000).as_deref(), Some("30 日"));
    assert_eq!(
        duration_label(&ja, 95_400).as_deref(),
        Some("1 日 2 時間 30 分")
    );
    assert_eq!(duration_label(&ja, 0), None);
    assert_eq!(duration_label(&en, 86_400).as_deref(), Some("1 day"));
    assert_eq!(duration_label(&en, 900).as_deref(), Some("15 minutes"));
    assert!(is_seconds_setting("SSO_IDLE_TTL_SECS"));
    assert!(!is_seconds_setting("PASSWORD_MAX_AGE_DAYS"));
}

/// The sidebar and the home page must not lay out menus on their own.
///
/// ⚠ **This was actually broken for a while** -- "External IdP" was only in the sidebar and
/// "Authentication policies" only on home; neither was a subset of the other, so users could not
/// even read it as "abbreviated". As long as both render from [`CONSOLE_NAV`], drift **cannot be written**.
/// The moment someone writes an `href` directly, this fails.
#[test]
fn the_console_menu_is_the_only_place_that_lists_admin_screens() {
    // Only the link to home itself (the sidebar's first item "Console top") lives outside the definition.
    const ALLOWED: &str = "{{ tenant }}/admin\"";
    for (name, source) in [
        (
            "layout.html",
            include_str!("../../../templates/console/layout.html"),
        ),
        (
            "home.html",
            include_str!("../../../templates/console/home.html"),
        ),
    ] {
        for (n, line) in source.lines().enumerate() {
            if !line.contains("{{ tenant }}/admin") || line.contains(ALLOWED) {
                continue;
            }
            // Authentication actions (log out, switch tenant) are header controls, not menu items.
            if line.contains("/admin/logout") || line.contains("/admin/switch-tenant") {
                continue;
            }
            // The endpoint the new-version notice polls (not a screen).
            if line.contains("/admin/version/current") {
                continue;
            }
            panic!(
                "{name}:{} writes a menu directly; add it to CONSOLE_NAV: {}",
                n + 1,
                line.trim()
            );
        }
    }
}

/// Menu translation keys must exist in both languages.
///
/// ⚠ **A state where only the description keys were missing actually existed** -- "External IdP" was only
/// in the sidebar, which does not show descriptions, so nobody defined `-desc`. As soon as it was put
/// on home, the raw key name appeared on screen (`Messages::get` returns unknown keys as is).
#[test]
fn every_menu_entry_has_both_a_name_and_a_description() {
    for locale in [Locale::Ja, Locale::En] {
        let messages = Messages::new(locale);
        for group in CONSOLE_NAV {
            for key in [group.label, group.description] {
                assert_ne!(messages.get(key), key, "{key} untranslated ({locale:?})");
            }
            for item in group.items {
                for key in [item.label, item.description] {
                    assert_ne!(messages.get(key), key, "{key} untranslated ({locale:?})");
                }
            }
        }
    }
}

/// Groups and destinations must not be duplicated (never place the same screen in two places).
#[test]
fn the_console_menu_lists_each_screen_once() {
    let mut seen = std::collections::BTreeSet::new();
    for group in CONSOLE_NAV {
        for item in group.items {
            assert!(seen.insert(item.path), "{} is listed twice", item.path);
        }
    }
}

/// Detects mismatches between fields the form submits and fields the handler requires (ADR-0032).
///
/// `usage` is a **required** field of `NewClientForm` / `EditClientForm`, so if the template stops
/// rendering it, registration returns 400. In fact, when this field was added only the E2E script did not
/// send it and CI failed -- pin the renderer/receiver correspondence here, not on a slow path.
#[test]
fn the_client_form_renders_the_controls_the_handler_requires() {
    let messages = Messages::new(Locale::Ja);
    let values = ClientFormValues::default_new();
    let form = ClientForm {
        messages: &messages,
        tenant: "/019f6514-08ea-7138-ad71-838a7bdd3575",
        admin: None,
        csrf: &"0".repeat(64),
        error: None,
        heading: "新規クライアント",
        action: "/x/admin/clients/new",
        is_new: true,
        values: &values,
        list_href: "/x/admin/clients".to_string(),
    };
    let html = render(&form);
    for control in [
        r#"name="app_name""#,
        r#"name="usage""#,
        r#"name="client_type""#,
        r#"name="redirect_uris""#,
        r#"name="scope_profile""#,
        r#"name="scope_email""#,
        r#"name="scope_offline_access""#,
        r#"name="csrf_token""#,
    ] {
        assert!(html.contains(control), "{control} is not rendered");
    }
    // The entry point decides the usage, so the form shows no choice and carries it as hidden (ADR-0038).
    // `usage` is required by the handler, so if the hidden field disappears registration returns 400.
    assert!(
        html.contains(r#"<input type="hidden" id="client-usage" name="usage" value="user_login">"#),
        "{html}"
    );
    assert!(
        !html.contains(r#"<select class="form-select" id="client-usage""#),
        "no usage select is shown: {html}"
    );
    // `openid` cannot be removed (it has no input; the handler always adds it).
    assert!(html.contains(r#"id="client-scope-openid""#), "{html}");
    assert!(
        !html.contains(r#"name="scope_openid""#),
        "openid must not be a submitted input: {html}"
    );
}

/// ADR-0032: usage is decided by whether `client_credentials` is present.
#[test]
fn usage_reflects_what_the_client_can_actually_do() {
    let login = vec!["authorization_code".to_string()];
    let system = vec!["client_credentials".to_string()];
    let uris = vec!["https://a.example.com/cb".to_string()];
    assert_eq!(
        usage_from_registration(&login, &uris),
        client_usage::USER_LOGIN
    );
    assert_eq!(usage_from_registration(&system, &[]), client_usage::SYSTEM);
    // Even with no grant at all (should not happen), do not treat it as a system client.
    assert_eq!(usage_from_registration(&[], &[]), client_usage::USER_LOGIN);
    // The "both" shape (the api does not allow creating it). Reading it as system hides the redirect_uri field,
    // and merely saving would erase the registered redirect URIs. Lean toward keeping the URIs.
    let both = vec![
        "authorization_code".to_string(),
        "client_credentials".to_string(),
    ];
    assert_eq!(
        usage_from_registration(&both, &uris),
        client_usage::USER_LOGIN
    );
}

#[test]
fn asset_version_is_url_safe_and_non_empty() {
    let v = asset_version();
    assert!(!v.is_empty());
    assert!(v
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')));
}

/// So that the URL changes with asset content even in builds without an injected git version,
/// the version always includes the content digest.
#[test]
fn asset_version_includes_content_digest() {
    let digest = format!("{:016x}", embedded_assets_digest());
    assert!(asset_version().ends_with(&digest));
}

#[test]
fn content_digest_changes_when_asset_bytes_change() {
    let base = 0xcbf2_9ce4_8422_2325;
    assert_ne!(
        fnv1a64(base, b"body { color: red }"),
        fnv1a64(base, b"body { color: blue }")
    );
    assert_ne!(fnv1a64(base, b""), fnv1a64(fnv1a64(base, b"a"), b""));
}

/// The restart-wait screen must "return to the settings screen on its own" and "have no clickable links"
/// (ADR-0017). web stops right after returning this screen, so any navigation would leave every link
/// unreachable for a few seconds, looking broken.
#[test]
fn the_restarting_page_reloads_itself_and_offers_no_console_navigation() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&Restarting {
        messages: &messages,
        settings_href: "/t/admin/settings",
        retry_after_seconds: 20,
    });
    assert!(
        html.contains(r#"<meta http-equiv="refresh" content="20;url=/t/admin/settings">"#),
        "{html}"
    );
    assert!(
        !html.contains("<nav"),
        "no navigation while both are down: {html}"
    );
    assert!(!html.contains("/admin/logout"), "{html}");
}

/// Rows that cannot be operated on individually (primary identifier, primary email) get no action buttons.
///
/// ⚠ **Do not decide by whether a row exists.** Since AP15b the primary identifier is also a registry row
/// and always has an `id`, so deciding by `id` alone shows **buttons that always fail when pressed** (the api
/// rejects on `primary_of_user IS NULL` / `primary_email_of_user IS NULL`).
#[test]
fn rows_that_cannot_be_operated_on_show_no_buttons() {
    let messages = Messages::new(Locale::Ja);
    let render_row = |is_primary: bool, is_primary_email: bool| {
        render(&LoginIdentifiersConsole {
            messages: &messages,
            tenant: "/t",
            admin: Some(ConsoleAdmin {
                label: "admin",
                tenant_name: Some("Acme"),
                permissions: &["idp.tenant.admin".to_string()],
                csrf_token: "test-console-csrf",
            }),
            csrf: "csrf-token",
            user_id: "11111111-1111-1111-1111-111111111111",
            identifiers: &[LoginIdentifierRow {
                id: Some("22222222-2222-2222-2222-222222222222"),
                identifier_type: "email",
                type_label: "メールアドレス".to_string(),
                display_value: "u@example.com",
                normalized_value: "u@example.com",
                is_active: true,
                is_primary,
                is_primary_email,
            }],
            type_options: &[],
            error_key: None,
            notice_key: None,
        })
    };

    let ordinary = render_row(false, false);
    assert!(ordinary.contains("/active"), "{ordinary}");
    assert!(ordinary.contains("/delete"), "{ordinary}");

    for (is_primary, is_primary_email) in [(true, false), (false, true)] {
        let html = render_row(is_primary, is_primary_email);
        assert!(!html.contains("/active"), "{html}");
        assert!(!html.contains("/delete"), "{html}");
        assert!(
            html.contains(&messages.get("admin-login-identifiers-primary-hint")),
            "{html}"
        );
    }

    // The primary email row is shown under a heading separate from the primary identifier (otherwise one cannot tell how to fix it).
    let primary_email = render_row(false, true);
    assert!(
        primary_email.contains(&messages.get("admin-login-identifiers-primary-email")),
        "{primary_email}"
    );
}

/// Promote-to-primary-email is shown **only on email-type rows** (ADR-0052). Showing it on phone numbers
/// or employee numbers would show buttons that always fail (the api rejects by type).
#[test]
fn only_email_rows_offer_the_promotion_to_primary_email() {
    let messages = Messages::new(Locale::Ja);
    let render_row = |identifier_type: &str, is_primary_email: bool| {
        render(&LoginIdentifiersConsole {
            messages: &messages,
            tenant: "/t",
            admin: Some(ConsoleAdmin {
                label: "admin",
                tenant_name: Some("Acme"),
                permissions: &["idp.tenant.admin".to_string()],
                csrf_token: "test-console-csrf",
            }),
            csrf: "csrf-token",
            user_id: "11111111-1111-1111-1111-111111111111",
            identifiers: &[LoginIdentifierRow {
                id: Some("22222222-2222-2222-2222-222222222222"),
                identifier_type,
                type_label: "種別".to_string(),
                display_value: "u@example.com",
                normalized_value: "u@example.com",
                is_active: true,
                is_primary: false,
                is_primary_email,
            }],
            type_options: &[],
            error_key: None,
            notice_key: None,
        })
    };

    let alias_email = render_row("email", false);
    assert!(alias_email.contains("/primary-email"), "{alias_email}");
    assert!(
        alias_email.contains(&messages.get("admin-login-identifiers-promote-email")),
        "{alias_email}"
    );

    // Not shown for other types.
    for other in ["username", "phone_number", "employee_number"] {
        let html = render_row(other, false);
        assert!(!html.contains("/primary-email"), "{other}: {html}");
    }

    // A row that is already the primary email is not a target at all (no promote button either).
    let already_primary = render_row("email", true);
    assert!(
        !already_primary.contains("/primary-email"),
        "{already_primary}"
    );
}

/// Tenant settings show the email-login toggle reflecting the current state (ADR-0050 decision 3).
#[test]
fn the_tenant_settings_show_the_email_login_toggle() {
    let messages = Messages::new(Locale::Ja);
    let render_with = |enabled: bool| {
        render(&AdminSettings {
            messages: &messages,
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
            tenant_email_login: enabled,
            csrf: "csrf-token",
            saved: false,
            error_key: None,
            tenant_settings: None,
            tenant_smtp: None,
            system: None,
            pending_api_keys: &[],
            stale_web_keys: &[],
            filter: &crate::settings_filter::SettingsFilter::default(),
            tenant_values_total: 0,
            runtime_total: 0,
        })
    };

    let off = render_with(false);
    assert!(off.contains("name=\"email_login_enabled\""), "{off}");
    assert!(
        off.contains(&messages.get("admin-settings-email-login")),
        "{off}"
    );

    /// Extracts only the toggle's `<input>` tag (so it is not confused with the self-registration toggle).
    fn toggle_input(html: &str) -> String {
        let start = html.find(r#"id="email_login_enabled""#).expect("toggle");
        let end = html[start..].find('>').expect("tag end");
        html[start..start + end].to_string()
    }

    assert!(!toggle_input(&off).contains("checked"), "{off}");
    let on = render_with(true);
    assert!(toggle_input(&on).contains("checked"), "{on}");
}

/// Shows the filter form, writes back the conditions, and shows the pre-filter count and "no matches".
/// The runtime-setting kind is shown only when that list is viewable (root).
#[test]
fn the_settings_filter_keeps_its_condition_and_shows_counts() {
    let messages = Messages::new(Locale::Ja);
    let filter = crate::settings_filter::SettingsFilter::new(Some("zzz"), Some("1"), None);
    let empty = TenantSettingsListView { settings: vec![] };
    let html = render(&AdminSettings {
        messages: &messages,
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
        tenant_settings: Some(&empty),
        tenant_smtp: None,
        system: None,
        pending_api_keys: &[],
        stale_web_keys: &[],
        filter: &filter,
        tenant_values_total: 16,
        runtime_total: 0,
    });
    assert!(html.contains("id=\"settings-filter\""), "{html}");
    assert!(html.contains("value=\"zzz\""), "{html}");
    assert!(
        html.contains("id=\"settings-filter-mine\" name=\"mine\" value=\"1\" checked"),
        "{html}"
    );
    // Without root, the runtime-setting kind is not shown.
    assert!(!html.contains("id=\"settings-filter-runtime\""), "{html}");
    assert!(html.contains("0 / 16"), "{html}");
    assert!(
        html.contains(&messages.get("admin-settings-filter-none")),
        "{html}"
    );
    assert!(
        html.contains(&messages.get("admin-settings-filter-clear")),
        "{html}"
    );
}

/// The tenant's mail route (ADR-0058 §8). Without permission the whole section is hidden. When following the global
/// route, say so and do not show "revert to global route". ⚠ Passwords are never rendered (only whether set).
#[test]
fn the_tenant_mail_route_section_follows_its_origin() {
    let messages = Messages::new(Locale::Ja);

    let hidden = render_with_tenant_smtp(&messages, None);
    assert!(!hidden.contains("id=\"tenant-smtp\""), "{hidden}");

    let inherited = crate::admin_dto::TenantSmtpView {
        inherited: true,
        ..Default::default()
    };
    let html = render_with_tenant_smtp(&messages, Some(&inherited));
    assert!(html.contains("id=\"tenant-smtp\""), "{html}");
    assert!(
        html.contains(&messages.get("admin-tenant-smtp-inherited")),
        "{html}"
    );
    assert!(!html.contains("/admin/settings/smtp/clear"), "{html}");

    let own = crate::admin_dto::TenantSmtpView {
        inherited: false,
        smtp_host: "smtp.tenant.example".into(),
        smtp_port: Some(587),
        smtp_username: "tenant-user".into(),
        smtp_password_set: true,
        smtp_from_address: "noreply@tenant.example".into(),
        smtp_use_tls: true,
    };
    let html = render_with_tenant_smtp(&messages, Some(&own));
    assert!(
        html.contains(&messages.get("admin-tenant-smtp-own")),
        "{html}"
    );
    assert!(html.contains("value=\"smtp.tenant.example\""), "{html}");
    assert!(html.contains("/admin/settings/smtp/clear"), "{html}");
    assert!(
        html.contains(&messages.get("admin-settings-smtp-password-set")),
        "{html}"
    );
}

/// ⚠ Never show only the value (ADR-0058 §6). Always show whether it "follows the global setting" or
/// "was set by this tenant", alongside the global value. "Revert to global" appears only for items set by this tenant.
#[test]
fn tenant_values_show_where_each_value_comes_from_and_the_whole_idp_value() {
    let messages = Messages::new(Locale::Ja);
    let list = TenantSettingsListView {
        settings: vec![
            tenant_setting(
                "PASSWORD_MIN_LENGTH",
                "UNSIGNED_INTEGER",
                "16",
                "TENANT_OVERRIDE",
                "8",
            ),
            tenant_setting(
                "LOGIN_MAX_FAILED_ATTEMPTS",
                "UNSIGNED_INTEGER",
                "10",
                "INHERITED",
                "10",
            ),
            tenant_setting(
                "PASSWORD_BREACH_CHECK_ENABLED",
                "BOOLEAN",
                "false",
                "INHERITED",
                "false",
            ),
            tenant_setting("A_KEY_WITHOUT_A_LABEL", "TEXT", "x", "INHERITED", "x"),
        ],
    };
    let html = render_settings_page(&messages, Some(&list), None);

    let overridden = tenant_value_item(&html, "PASSWORD_MIN_LENGTH");
    assert!(
        overridden.contains(&messages.get("admin-tenant-values-origin-override")),
        "{overridden}"
    );
    assert!(overridden.contains(&messages.get("admin-tenant-setting-PASSWORD_MIN_LENGTH")));
    assert!(overridden.contains("<code>16</code>"), "{overridden}");
    assert!(
        overridden.contains("<code>8</code>"),
        "whole-IdP value: {overridden}"
    );
    assert!(
        overridden.contains("/admin/settings/tenant/keys/clear"),
        "{overridden}"
    );

    let inherited = tenant_value_item(&html, "LOGIN_MAX_FAILED_ATTEMPTS");
    assert!(
        inherited.contains(&messages.get("admin-tenant-values-origin-inherited")),
        "{inherited}"
    );
    assert!(!inherited.contains(&messages.get("admin-tenant-values-origin-override")));
    assert!(
        !inherited.contains("/admin/settings/tenant/keys/clear"),
        "{inherited}"
    );
    assert!(inherited.contains("type=\"number\""), "{inherited}");

    let boolean = tenant_value_item(&html, "PASSWORD_BREACH_CHECK_ENABLED");
    assert!(boolean.contains("<select"), "{boolean}");
    assert!(boolean.contains(&format!(
        "<code>{}</code>",
        messages.get("admin-tenant-values-false")
    )));

    // Even a key without a translation keeps its item; the key itself becomes the heading.
    let unlabeled = tenant_value_item(&html, "A_KEY_WITHOUT_A_LABEL");
    assert!(unlabeled.contains("A_KEY_WITHOUT_A_LABEL"), "{unlabeled}");
    assert!(
        !unlabeled.contains("admin-tenant-setting-A_KEY"),
        "{unlabeled}"
    );
}

/// When unreadable (`None`), the whole section is hidden.
#[test]
fn tenant_values_are_hidden_without_the_read_permission() {
    let messages = Messages::new(Locale::Ja);
    let html = render_settings_page(&messages, None, None);
    assert!(!html.contains("id=\"tenant-values\""), "{html}");
}

/// Options that could lock people out read as "confirmation before saving" even before being chosen.
#[test]
fn choices_that_can_lock_people_out_are_marked() {
    let messages = Messages::new(Locale::Ja);
    let mut item = tenant_setting(
        "AUTH_POLICY_DEFAULT_EFFECT",
        "CHOICE",
        "allow",
        "INHERITED",
        "allow",
    );
    item.choices = vec![
        SettingChoiceView {
            value: "allow".to_string(),
            locks_out: false,
        },
        SettingChoiceView {
            value: "deny".to_string(),
            locks_out: true,
        },
    ];
    let list = TenantSettingsListView {
        settings: vec![item],
    };
    let html = tenant_value_item(
        &render_settings_page(&messages, Some(&list), None),
        "AUTH_POLICY_DEFAULT_EFFECT",
    );
    let note = messages.get("admin-tenant-values-choice-locks-out");
    assert!(html.contains(&format!("deny（{note}）")), "{html}");
    assert!(!html.contains(&format!("allow（{note}）")), "{html}");
}

/// The global settings screen shows, for tenant-overridable keys, the "following" count and the "deviating tenants".
#[test]
fn whole_idp_settings_show_how_tenants_follow_each_overridable_key() {
    let messages = Messages::new(Locale::Ja);
    let system = SystemSettingsView {
        smtp_host: String::new(),
        smtp_port: None,
        smtp_username: String::new(),
        smtp_password_set: false,
        smtp_from_address: String::new(),
        smtp_use_tls: false,
        sms_gateway_url: String::new(),
        sms_auth_header: String::new(),
        sms_auth_token_set: false,
        sms_sender_id: String::new(),
        runtime_settings: vec![
            RuntimeSettingView {
                key: "LOGIN_LOCK_DURATION_SECS".to_string(),
                tenant_overridable: true,
                tenants_following: Some(3),
                tenants_overriding: vec![TenantOverrideView {
                    tenant_id: "t-1".to_string(),
                    tenant_name: "Branch Office".to_string(),
                    value: "1234".to_string(),
                }],
                ..Default::default()
            },
            RuntimeSettingView {
                key: "ACCESS_TOKEN_TTL_SECS".to_string(),
                ..Default::default()
            },
        ],
    };
    let html = render_settings_page(&messages, None, Some(&system));
    assert!(
        html.contains(&messages.get_arg("admin-settings-runtime-tenants-following", "count", "3")),
        "{html}"
    );
    assert!(html.contains(&messages.get_arg(
        "admin-settings-runtime-tenants-overriding",
        "count",
        "1"
    )));
    assert!(html.contains("Branch Office: <code>1234</code>"), "{html}");
    // Not shown for keys tenants cannot change.
    assert_eq!(
        html.matches(&messages.get("admin-settings-runtime-tenant-overridable"))
            .count(),
        1
    );
}

/// The confirmation screen resends the same value with `confirmed` added.
#[test]
fn the_confirmation_page_resends_the_value_with_confirmed() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&AdminTenantSettingConfirm {
        messages: &messages,
        tenant: "/t",
        admin: None,
        csrf: "csrf-token",
        key: "APPLICATION_ASSIGNMENT_ENFORCEMENT",
        label: "label",
        description: "",
        current_value: Some("record_only"),
        value: "enforce",
    });
    assert!(html.contains("name=\"confirmed\" value=\"1\""), "{html}");
    assert!(html.contains("name=\"value\" value=\"enforce\""), "{html}");
    assert!(html.contains("<code>record_only</code>"), "{html}");
    assert!(html.contains(&messages.get("admin-tenant-value-confirm-lead")));
}

/// The login screen uses the authorization request's `login_hint` as the username field's initial value (G12). The
/// value is an arbitrary string from the RP, so also verify it is HTML-escaped as an attribute value.
#[test]
fn the_login_form_prefills_the_username_from_the_login_hint() {
    let messages = Messages::new(Locale::Ja);
    let render_with = |login_hint| {
        render(&LoginTemplate {
            messages: &messages,
            tenant_prefix: "/t",
            csrf: "csrf-token",
            error_key: None,
            login_hint,
            client_name: None,
            tenant_name: None,
            app_approval_offered: false,
        })
    };

    /// Extracts only the username field's `<input>` tag (so it is not confused with other inputs).
    fn username_input(html: &str) -> String {
        let start = html.find(r#"id="login-username""#).expect("username input");
        let end = html[start..].find('>').expect("tag end");
        html[start..start + end].to_string()
    }

    let html = render_with(Some("alice@example.com"));
    assert!(
        username_input(&html).contains(r#"value="alice@example.com""#),
        "{html}"
    );

    // Without a hint there is no initial value (not even an empty value attribute).
    let html = render_with(None);
    assert!(!username_input(&html).contains("value="), "{html}");

    // A value that closes the attribute and injects another stays inside value, quotes and all escaped.
    let html = render_with(Some(r#"" autofocus onfocus="alert(1)"#));
    let tag = username_input(&html);
    assert!(tag.contains("alert(1)"), "the value is kept: {html}");
    // Quotes are escaped, so the value attribute is not closed and no `onfocus="..."` appears.
    assert!(
        !tag.contains(r#"onfocus=""#),
        "but never as an attribute: {html}"
    );
}

/// The sidebar and home **list the same destinations** (the symptom users first noticed).
///
/// ⚠ Previously `/admin/external-idps` was only in the sidebar and
/// `/admin/authentication-policies` only on home. Neither was a subset of the other, so it did not
/// even read as "one side abbreviates". Home is rendered including the shared layout
/// (= the sidebar), so **both can be counted in one render**.
#[test]
fn the_sidebar_and_the_home_cards_offer_the_same_screens() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&ConsoleHome {
        messages: &messages,
        tenant: "/t",
        error_key: None,
        admin: Some(ConsoleAdmin {
            label: "admin",
            tenant_name: Some("Acme"),
            // The api returns the list with implications expanded (a root admin also gets signing-key permissions).
            permissions: &["idp.system.admin".to_string(), "idp.keys:read".to_string()],
            csrf_token: "test-console-csrf",
        }),
    });

    for group in CONSOLE_NAV {
        for item in group.items {
            let href = format!("\"/t{}\"", item.path);
            assert_eq!(
                html.matches(&href).count(),
                2,
                "{} must appear exactly once in both the sidebar and home",
                item.path
            );
        }
    }
}

/// Screens not in the menu also resolve to the item they were opened from (source of the sidebar marker and tab title).
#[test]
fn every_admin_screen_resolves_to_the_menu_entry_it_was_opened_from() {
    fn entry(path: &str) -> Option<&'static str> {
        console_nav_item_for(path).map(|item| item.path)
    }
    // The item itself and screens under it.
    assert_eq!(entry("/admin/accounts"), Some("/admin/accounts"));
    assert_eq!(entry("/admin/clients/new"), Some("/admin/clients"));
    assert_eq!(
        entry("/admin/applications/0190/assignments"),
        Some("/admin/applications")
    );
    // Screens at other paths but opened from "Accounts" / "Settings".
    for path in [
        "/admin/users/new",
        "/admin/members/0190",
        "/admin/service-accounts/abc",
        "/admin/invitations",
    ] {
        assert_eq!(entry(path), Some("/admin/accounts"), "{path}");
    }
    assert_eq!(
        entry("/admin/system-settings/runtime"),
        Some("/admin/settings")
    );
    assert_eq!(entry("/admin/restart"), Some("/admin/settings"));
    // Screens belonging to no item. ⚠ `/admin/logs` must not capture `/admin/login`.
    for path in [
        "/admin",
        "/admin/login",
        "/admin/switch-tenant",
        "/settings",
        "",
    ] {
        assert_eq!(entry(path), None, "{path}");
    }
    // Items written as the opening source must exist in the menu (fix together when renaming an item).
    for (prefix, parent) in CONSOLE_NAV_PARENTS {
        assert_eq!(entry(parent), Some(*parent), "{prefix} -> {parent}");
    }
}

/// The shared layout marks the open screen on one sidebar item and in the tab title.
///
/// ⚠ Before the marker, the sidebar looked the same on every screen and the tab title was
/// "Admin console" everywhere (tabs side by side could not be told apart).
#[test]
fn the_layout_marks_the_open_screen_in_the_menu_and_the_tab_title() {
    let messages = Messages::new(Locale::Ja);
    let render_at = |path: &str| {
        crate::tenant::with_relative_path(path, || {
            render(&ConsoleHome {
                messages: &messages,
                tenant: "/t",
                error_key: None,
                admin: Some(ConsoleAdmin {
                    label: "admin",
                    tenant_name: Some("Acme"),
                    permissions: &["idp.system.admin".to_string()],
                    csrf_token: "test-console-csrf",
                }),
            })
        })
    };
    let console = messages.get("admin-console-title");

    // Screens not in the menu (creating a user) still mark the item they were opened from, "Accounts".
    let html = render_at("/admin/users/new");
    assert_eq!(html.matches(r#"aria-current="page""#).count(), 1, "{html}");
    assert!(
        html.contains(r#"href="/t/admin/accounts" aria-current="page""#),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "<title>{} · {console}</title>",
            messages.get("admin-nav-accounts")
        )),
        "{html}"
    );

    // Home marks the home row, and the tab title is just "Admin console".
    let html = render_at("/admin");
    assert_eq!(html.matches(r#"aria-current="page""#).count(), 1, "{html}");
    assert!(
        html.contains(r#"href="/t/admin" aria-current="page""#),
        "{html}"
    );
    assert!(
        html.contains(&format!("<title>{console}</title>")),
        "{html}"
    );

    // Screens belonging to no item (switch tenant) mark nothing.
    let html = render_at("/admin/switch-tenant");
    assert!(!html.contains("aria-current"), "{html}");
}

/// A logged-in admin console carries the new-version notice widget, hidden.
///
/// It holds, as attributes, the rendered build label (same as the footer) and the endpoint to query the
/// running build; `assets/console.js` compares them. ⚠ If the endpoint path is not routed, the notice silently
/// never appears (the query just ends in 404), so also check that it is routed.
#[test]
fn the_signed_in_console_carries_the_hidden_update_notice() {
    let messages = Messages::new(Locale::Ja);
    let render_with = |admin| {
        render(&ConsoleHome {
            messages: &messages,
            tenant: "/t",
            error_key: None,
            admin,
        })
    };
    let signed_in = render_with(Some(ConsoleAdmin {
        label: "admin",
        tenant_name: Some("Acme"),
        permissions: &[],
        csrf_token: "test-console-csrf",
    }));
    assert!(
            signed_in.contains(&format!(
                r#"<div class="update-notice" role="status" hidden data-update-notice data-build="{}" data-build-check="/t/admin/version/current">"#,
                footer_version()
            )),
            "{signed_in}"
        );
    assert!(
        signed_in.contains(&messages.get("update-notice-message")),
        "{signed_in}"
    );
    assert!(
        crate::router::declared_route_paths().contains("/admin/version/current"),
        "the endpoint the notice polls is not routed"
    );

    // Not placed on logged-out screens (do not expose the running build on unauthenticated surfaces; ADR-0034).
    let signed_out = render_with(None);
    assert!(!signed_out.contains("data-update-notice"), "{signed_out}");
    assert!(!signed_out.contains("data-build="), "{signed_out}");
}

/// The three account settings screens show the same tabs and mark only the open screen's tab.
#[test]
fn the_account_screens_share_one_set_of_tabs() {
    let messages = Messages::new(Locale::Ja);
    let general = render(&UserSettings {
        messages: &messages,
        tenant: "/t",
        current_lang: "ja",
        current_theme: "system",
        current_name: "",
        preferred_username: "",
        saved_key: None,
        error_key: None,
        from_admin: false,
        csrf: "csrf",
    });
    let authenticators = render(&UserAuthenticators {
        messages: &messages,
        tenant: "/t",
        csrf: "csrf",
        authenticators: &[],
        recovery_codes_remaining: 0,
        sms_available: false,
        phone_registered: false,
        awaiting_phone_code: false,
        saved_key: None,
        error_key: None,
    });
    let security = render(&UserSecurity {
        messages: &messages,
        tenant: "/t",
        csrf: "csrf",
        sessions: &[],
        connected_apps: &[],
        devices: &[],
        current_device_registered: false,
        current_device_identified: true,
        passkey_fresh: false,
        resume_device_name: None,
        devices_alerts_enabled: true,
        approver_keys: &[],
        sign_ins: &[],
        sign_ins_older: None,
        sign_ins_paged: false,
        ssh_keys_enabled: false,
        ssh_keys: &[],
        ssh_keys_passkey_fresh: false,
        status: None,
        saved_key: None,
        error_key: None,
    });
    for (html, current) in [
        (&general, "/t/settings"),
        (&authenticators, "/t/settings/authenticators"),
        (&security, "/t/settings/security"),
    ] {
        for href in [
            "/t/settings",
            "/t/settings/authenticators",
            "/t/settings/security",
        ] {
            let marked = html.contains(&format!(r#"href="{href}" aria-current="page""#));
            assert_eq!(marked, href == current, "{href} on {current}: {html}");
        }
        // Sign-out is available from any tab.
        assert!(
            html.contains(r#"<form method="post" action="/t/logout""#),
            "{current}: {html}"
        );
    }
}

/// Screens requiring `idp.system.admin` (error/warning logs, tenant management) are not in the menu of
/// admins without that permission. When they were shown, clicking led to a dead end with the api returning 403.
#[test]
fn the_console_hides_the_screens_this_admin_cannot_open() {
    let messages = Messages::new(Locale::Ja);
    let render_as = |permissions: &[String]| {
        render(&ConsoleHome {
            messages: &messages,
            tenant: "/t",
            error_key: None,
            admin: Some(ConsoleAdmin {
                label: "admin",
                tenant_name: Some("Acme"),
                permissions,
                csrf_token: "test-console-csrf",
            }),
        })
    };

    let tenant_admin = render_as(&["idp.members:read".to_string()]);
    assert!(!tenant_admin.contains("/t/admin/logs"), "{tenant_admin}");
    assert!(!tenant_admin.contains("/t/admin/tenants"), "{tenant_admin}");
    // Screens open regardless of permission remain (check that we do not hide too much).
    assert!(tenant_admin.contains("/t/admin/accounts"), "{tenant_admin}");
    // Signing keys are root-only (task #580). In child tenants the api drops idp.keys:* from the list.
    assert!(
        !tenant_admin.contains("/t/admin/signing-keys"),
        "{tenant_admin}"
    );
    let root_admin = render_as(&["idp.keys:read".to_string()]);
    assert!(root_admin.contains("/t/admin/signing-keys"), "{root_admin}");

    let system_admin = render_as(&["idp.system.admin".to_string()]);
    assert!(system_admin.contains("/t/admin/logs"), "{system_admin}");
    assert!(system_admin.contains("/t/admin/tenants"), "{system_admin}");

    // An empty list means "the api is too old to filter", so show everything as before
    // (reading it as no permission and hiding the menu would change the screen only during the seconds old and new coexist).
    let unknown = render_as(&[]);
    assert!(unknown.contains("/t/admin/logs"), "{unknown}");
    assert!(unknown.contains("/t/admin/tenants"), "{unknown}");
}

/// Users redirected via SSO can only learn "where am I signing in" from the screen.
/// Show the app name in the heading and the tenant name in the top-left label. **Fall back to defaults when
/// lookup fails** (the form keeps showing whether the api is old or the display name is empty).
#[test]
fn the_login_form_names_the_application_and_the_tenant() {
    let messages = Messages::new(Locale::Ja);
    let render_with = |client_name, tenant_name| {
        render(&LoginTemplate {
            messages: &messages,
            tenant_prefix: "/t",
            csrf: "csrf-token",
            error_key: None,
            login_hint: None,
            client_name,
            tenant_name,
            app_approval_offered: false,
        })
    };

    let html = render_with(Some("PhotoNest"), Some("Acme Corp"));
    assert!(html.contains("PhotoNest にサインイン"), "{html}");
    assert!(
        html.contains(r#"<span class="navbar-brand mb-0 h1">Acme Corp</span>"#),
        "{html}"
    );

    // Without a name, both the label and the heading revert to the previous defaults.
    let html = render_with(None, None);
    assert!(
        html.contains(r#"<span class="navbar-brand mb-0 h1">assay</span>"#),
        "{html}"
    );
    assert!(html.contains(">サインイン<"), "{html}");

    // The display name is a registered value, not an RP claim, but arbitrary strings can be entered from the admin screen.
    // Verify it goes through template escaping.
    let html = render_with(Some("<script>alert(1)</script>"), None);
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(html.contains("&#60;script&#62;"), "{html}");
}

/// **Every error code that can occur on a screen has a message.** The script reads messages only
/// from `#passkey-error` data attributes, so a code without an attribute silently falls back to the
/// default message (the user repeats the same action without knowing what happened). Neither the response
/// side nor the screen side alone reveals this, so pin them side by side per screen.
#[test]
fn every_login_screen_has_a_message_for_the_codes_its_route_returns() {
    let messages = Messages::new(Locale::Ja);
    // Two needed on every screen (browser ceremony aborted, server unreachable).
    let shared = [
        "data-msg-invalid-credential",
        "data-msg-challenge-not-found",
        "data-msg-cancelled",
        "data-msg-server",
        "data-msg-policy-denied",
    ];

    // OIDC authorization flow: consent, session expiry and rate limiting can be returned.
    let oidc = render(&LoginTemplate {
        messages: &messages,
        tenant_prefix: "/t",
        csrf: "csrf-token",
        error_key: None,
        login_hint: None,
        client_name: None,
        tenant_name: None,
        app_approval_offered: false,
    });
    assert_attributes(
        &oidc,
        &shared,
        &["data-msg-session-expired", "data-msg-rate-limited"],
    );

    // Admin console: adds the no-admin-permission case (`forbidden`).
    let console = render(&ConsoleLogin {
        messages: &messages,
        tenant_prefix: "/t",
        csrf: "csrf-token",
        error_key: None,
    });
    assert_attributes(
        &console,
        &shared,
        &["data-msg-forbidden", "data-msg-rate-limited"],
    );

    // Portal: adds the email verification gate (SEC6b).
    let portal = render(&PortalLogin {
        messages: &messages,
        tenant_prefix: "/t",
        csrf: "csrf-token",
        error_key: None,
        external_providers: &[],
    });
    assert_attributes(
        &portal,
        &shared,
        &[
            "data-msg-email-verification-required",
            "data-msg-rate-limited",
        ],
    );
}

/// Passkey screens branch off account settings, so **put "Back" at the top of the body**.
/// The top-left label also links home, but it is not visibly a link, so do not rely on it
/// as the way back (never create dead ends).
#[test]
fn the_passkey_screens_offer_a_way_back_in_the_page_body() {
    let messages = Messages::new(Locale::Ja);
    let list = render(&PasskeyListTemplate {
        messages: &messages,
        tenant_prefix: "/t",
        credentials: &[],
        csrf_token: "test-csrf",
        saved_key: None,
        error_key: None,
    });
    let register = render(&PasskeyRegisterTemplate {
        messages: &messages,
        tenant_prefix: "/t",
        error_key: None,
    });
    for html in [&list, &register] {
        assert!(
            html.contains(
                r#"<a class="navbar-brand mb-0 h1 text-decoration-none" href="/t/settings""#
            ),
            "{html}"
        );
    }
    // The list goes back to account settings, registration back to the list (points one screen up).
    assert!(html_has_link(&list, "/t/settings"), "{list}");
    assert!(html_has_link(&register, "/t/account/passkey"), "{register}");
}

/// "Last used" uses the same format as the registration time (conversion to the user's time zone is `local-time`).
/// Not shown for passkeys never used.
#[test]
fn the_passkey_list_shows_last_use_like_the_registration_time() {
    let messages = Messages::new(Locale::Ja);
    let credential = |last_used_at: Option<&str>| PasskeyCredentialInfo {
        id: "c1".into(),
        name: "ノート PC".into(),
        created_at: "2026-08-20T10:00:00Z".into(),
        last_used_at: last_used_at.map(Into::into),
        suspended: false,
    };
    let render_list = |credentials: &[PasskeyCredentialInfo]| {
        render(&PasskeyListTemplate {
            messages: &messages,
            tenant_prefix: "/t",
            credentials,
            csrf_token: "test-csrf",
            saved_key: None,
            error_key: None,
        })
    };

    let used = render_list(&[credential(Some("2026-10-16T08:00:00Z"))]);
    assert!(
            used.contains(
                r#"<time class="local-time" datetime="2026-10-16T08:00:00Z">2026-10-16 08:00 UTC</time>"#
            ),
            "{used}"
        );
    assert!(!used.contains(": 2026-10-16T08:00:00Z"), "{used}");

    let unused = render_list(&[credential(None)]);
    assert!(
        !unused.contains(&messages.get("passkey-last-used")),
        "{unused}"
    );
}

/// A failed registration is not a dead end (besides retrying, leave a way out to the list).
#[test]
fn the_passkey_register_screen_can_be_left_after_a_failure() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&PasskeyRegisterTemplate {
        messages: &messages,
        tenant_prefix: "/t",
        error_key: None,
    });
    let error_step = html
        .split_once(r#"<div id="step-error""#)
        .expect("step-error block")
        .1;
    assert!(html_has_link(error_step, "/t/account/passkey"), "{html}");
}

/// **Every second-step screen takes a recovery code** (task #1219). The portal's and the admin console's second step
/// (`portal_mfa.html`) once limited the field to six digits, so a browser refused a recovery code (20 hex
/// characters) and users who lost their authenticator could only get in through the OIDC flow. Pin the field of
/// both screens to the same shape: no digits-only pattern or keyboard, room for a recovery code, and the help text
/// that says a recovery code goes here.
#[test]
fn every_second_step_screen_accepts_a_recovery_code() {
    let messages = Messages::new(Locale::Ja);
    let portal = render(&PortalMfa {
        messages: &messages,
        action: "/t/login/mfa",
        csrf: "csrf-token",
        error_key: None,
    });
    let oidc = render(&TotpVerifyTemplate {
        messages: &messages,
        csrf: "csrf-token",
        error_key: None,
        email_otp_available: false,
        email_otp_action: "/t/mfa/email",
        sms_otp_action: "/t/mfa/sms",
    });

    /// Extracts only the code field's `<input>` tag.
    fn code_input(html: &str) -> String {
        let start = html.find(r#"id="totp_code""#).expect("code input");
        let end = html[start..].find('>').expect("tag end");
        html[start..start + end].to_string()
    }

    // A recovery code is 10 random bytes in hex (`RECOVERY_CODE_BYTES` in the core).
    let recovery_code_length = 20;
    let help = messages.get("mfa-verify-code-help");
    for (screen, html) in [("portal_mfa", &portal), ("mfa_totp_verify", &oidc)] {
        let tag = code_input(html);
        assert!(
            !tag.contains("pattern="),
            "{screen}: a pattern would refuse a recovery code: {tag}"
        );
        assert!(
            !tag.contains(r#"inputmode="numeric""#),
            "{screen}: a digits-only keyboard cannot type a recovery code: {tag}"
        );
        let maxlength: usize = tag
            .split_once(r#"maxlength=""#)
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(value, _)| value.parse().expect("numeric maxlength"))
            .unwrap_or_else(|| panic!("{screen}: the field has a length limit: {tag}"));
        assert_eq!(
            maxlength, 64,
            "{screen}: same limit as the other screen: {tag}"
        );
        assert!(maxlength >= recovery_code_length, "{screen}: {tag}");
        assert!(
            html.contains(&*help),
            "{screen}: the help text names the recovery code: {html}"
        );
    }
    assert_eq!(
        code_input(&portal),
        code_input(&oidc),
        "both second steps offer the same field"
    );
}
