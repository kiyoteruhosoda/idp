use super::*;

/// Tables are rearranged into cards on narrow screens (ADR-0048). **All tables** are covered; leaving one out
/// collapses that screen's columns -- in fact, two tables on the security screen were shipped without
/// `.table-cards`, so on smartphones app names split vertically one character per line and times were
/// cut off at the right edge. Inspect the templates directly so adding a new table cannot repeat this.
#[test]
fn every_table_collapses_into_cards_on_narrow_screens() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let mut offenders = Vec::new();
    let mut checked = 0usize;
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("read templates dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("html") {
                continue;
            }
            let html = std::fs::read_to_string(&path).expect("read template");
            for tag in html.match_indices("<table") {
                checked += 1;
                let rest = &html[tag.0..];
                let end = rest.find('>').unwrap_or(rest.len());
                if !rest[..end].contains("table-cards") {
                    offenders.push(format!("{}: {}", path.display(), &rest[..end]));
                }
            }
        }
    }
    assert!(checked > 0, "no tables found — did the templates move?");
    assert!(
            offenders.is_empty(),
            "these tables would squeeze on a phone (add .table-cards and data-label to each cell): {offenders:#?}"
        );
}

/// The "Devices" section (task #872): registered devices with revoke, and a registration field for unregistered browsers.
#[test]
fn the_security_page_lists_devices_and_offers_registration() {
    let messages = Messages::new(Locale::Ja);
    let devices = vec![SecurityDeviceView {
        id: "0197aaaa-0000-7000-8000-000000000001".to_string(),
        name: "kyon-pc".to_string(),
        current: false,
        user_agent: "Mozilla/5.0".to_string(),
        last_used_at: "2026-11-04T09:00:00Z".to_string(),
        last_country: "JP".to_string(),
        expires_at: "2027-05-03T09:00:00Z".to_string(),
    }];
    let render_with = |registered: bool, identified: bool| {
        render(&UserSecurity {
            messages: &messages,
            tenant: "/t",
            csrf: "csrf",
            sessions: &[],
            connected_apps: &[],
            devices: &devices,
            current_device_registered: registered,
            current_device_identified: identified,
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
        })
    };
    let html = render_with(false, true);
    assert!(html.contains("kyon-pc"), "{html}");
    assert!(html.contains(r#"action="/t/settings/security/revoke-device""#));
    assert!(html.contains(r#"action="/t/settings/security/register-device""#));
    assert!(html.contains(r#"name="device_id" value="0197aaaa-0000-7000-8000-000000000001""#));

    let html = render_with(true, true);
    assert!(!html.contains(r#"action="/t/settings/security/register-device""#));

    let html = render_with(false, false);
    assert!(!html.contains(r#"action="/t/settings/security/register-device""#));
}

/// After returning from passkey verification, registration is auto-submitted with the typed name (task #916; one press).
/// Not submitted when the verification is not fresh yet or the name was not carried over.
#[test]
fn returning_from_the_passkey_check_finishes_the_device_registration() {
    let messages = Messages::new(Locale::Ja);
    let render_with = |passkey_fresh: bool, resume: Option<&str>| {
        render(&UserSecurity {
            messages: &messages,
            tenant: "/t",
            csrf: "csrf",
            sessions: &[],
            connected_apps: &[],
            devices: &[],
            current_device_registered: false,
            current_device_identified: true,
            passkey_fresh,
            resume_device_name: resume,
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
        })
    };
    let html = render_with(true, Some("自宅の Windows"));
    assert!(html.contains("data-auto-submit"), "{html}");
    assert!(html.contains(r#"value="自宅の Windows""#), "{html}");
    assert!(html.contains("/assets/auto-submit.js"));
    for (fresh, resume) in [(false, Some("自宅の Windows")), (true, None)] {
        let html = render_with(fresh, resume);
        assert!(
            !html.contains("data-auto-submit"),
            "fresh={fresh} resume={resume:?}"
        );
    }
}

/// The "Sign-in history" section (task #879): success and failure are distinguishable, a refresh's "sender" is
/// written separately from the sign-in source, and the disclaimer about apps extending outside assay appears.
#[test]
fn the_security_page_lists_sign_ins_and_refresh_usage() {
    let messages = Messages::new(Locale::Ja);
    let sign_ins = vec![
        SignInView {
            occurred_at: "2026-11-04T09:00:00Z".to_string(),
            outcome_key: "user-security-signins-outcome-succeeded",
            succeeded: true,
            failure_key: None,
            ip_address: "203.0.113.10".to_string(),
            country: "JP".to_string(),
            browser_summary: "Windows・Chrome".to_string(),
            user_agent: "Mozilla/5.0 (Windows NT 10.0)".to_string(),
            method_keys: vec![
                "user-security-signins-method-password",
                "user-security-signins-method-totp",
            ],
            attempted_app: String::new(),
            current: true,
            device_registered: Some(false),
            apps: vec![SignInAppView {
                app_name: "photonest".to_string(),
                last_issued_at: "2026-11-04T09:00:05Z".to_string(),
                refresh: Some(SignInRefreshView {
                    use_count: "12".to_string(),
                    last_used_at: "2026-11-04T10:00:00Z".to_string(),
                    last_ip_address: "198.51.100.20".to_string(),
                    last_browser_summary: String::new(),
                    last_user_agent: "python-httpx/0.28".to_string(),
                    reuse_detected_at: "2026-11-04T10:05:00Z".to_string(),
                    state_key: "user-security-signins-refresh-state-revoked",
                    active: false,
                    revoked_at: "2026-11-04T10:05:00Z".to_string(),
                }),
            }],
        },
        SignInView {
            occurred_at: "2026-11-04T08:59:00Z".to_string(),
            outcome_key: "user-security-signins-outcome-failed",
            succeeded: false,
            failure_key: Some("user-security-signins-failure-wrong-password"),
            ip_address: "192.0.2.99".to_string(),
            country: String::new(),
            browser_summary: String::new(),
            user_agent: String::new(),
            method_keys: Vec::new(),
            attempted_app: "photonest".to_string(),
            current: false,
            device_registered: None,
            apps: Vec::new(),
        },
    ];
    let html = render(&UserSecurity {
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
        sign_ins: &sign_ins,
        sign_ins_older: Some(41),
        sign_ins_paged: false,
        ssh_keys_enabled: false,
        ssh_keys: &[],
        ssh_keys_passkey_fresh: false,
        status: None,
        saved_key: None,
        error_key: None,
    });
    assert!(html.contains(r#"id="sign-ins""#), "{html}");
    // Telling success from failure (AC2).
    assert!(html.contains(r#"data-outcome="succeeded""#));
    assert!(html.contains(r#"data-outcome="refused""#));
    assert!(html.contains("パスワード違い"));
    // Time, IP and country, browser and OS, sign-in method, target app (AC1).
    assert!(html.contains("203.0.113.10"));
    assert!(html.contains("JP"));
    assert!(html.contains("Windows・Chrome"));
    assert!(
        html.contains("パスワード・確認コード（認証アプリ）"),
        "{html}"
    );
    assert!(html.contains("photonest"));
    // When the country is unknown, say "unknown" rather than guessing (AC7).
    assert!(html.contains("（国は不明）"));
    // Refresh usage (AC3), written separately from the sender (AC4).
    assert!(html.contains("延長した回数: 12"), "{html}");
    assert!(html.contains("取り消し済み"));
    assert!(html.contains("使い終えたトークンがもう一度使われました"));
    assert!(html.contains("送ってきた相手: 198.51.100.20"), "{html}");
    // Disclaimer for apps that use assay only for the first sign-in (AC5).
    assert!(html.contains("ここには出ません"));
    // To older history.
    assert!(html.contains(r#"href="/t/settings/security?history_before=41#sign-ins""#));
}

#[test]
fn browser_summaries_name_the_os_and_the_browser() {
    let chrome_win = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
    assert_eq!(browser_summary(chrome_win), "Windows・Chrome");
    let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0";
    assert_eq!(browser_summary(edge), "Windows・Edge");
    let android = "Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36";
    assert_eq!(browser_summary(android), "Android・Chrome");
    let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
    assert_eq!(browser_summary(iphone), "iOS・Safari");
    let firefox_mac =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0; rv:131.0) Gecko/20100101 Firefox/131.0";
    assert_eq!(browser_summary(firefox_mac), "macOS・Firefox");
    assert_eq!(browser_summary("python-httpx/0.28"), "");
    assert_eq!(browser_summary(""), "");
}

/// The "SSH keys" section (task #885): hidden if the organization does not use it. If it does, show the registration
/// field, fingerprints and revoke, and a path to verification if passkey verification is still pending.
#[test]
fn the_security_page_lists_ssh_keys_only_when_enabled() {
    let messages = Messages::new(Locale::Ja);
    let keys = vec![SecuritySshKeyView {
        id: "0197aaaa-0000-7000-8000-000000000009".to_string(),
        name: "kyon-pc".to_string(),
        key_type: "sk-ssh-ed25519@openssh.com".to_string(),
        fingerprint: "SHA256:1rYiSPZV2H9QsZrfrX/5nhreVmcpuSKQQYA/CKjnPfU".to_string(),
        created_at: "2026-11-04T09:00:00Z".to_string(),
    }];
    let render_with = |enabled: bool, fresh: bool| {
        render(&UserSecurity {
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
            ssh_keys_enabled: enabled,
            ssh_keys: &keys,
            ssh_keys_passkey_fresh: fresh,
            status: None,
            sign_ins: &[],
            sign_ins_older: None,
            sign_ins_paged: false,
            saved_key: None,
            error_key: None,
        })
    };
    let html = render_with(false, false);
    assert!(!html.contains(r#"id="ssh-keys""#), "{html}");
    assert!(!html.contains("register-ssh-key"));

    let html = render_with(true, false);
    assert!(html.contains(r#"id="ssh-keys""#));
    assert!(html.contains(r#"action="/t/settings/security/register-ssh-key""#));
    assert!(html.contains(r#"action="/t/settings/security/revoke-ssh-key""#));
    assert!(html.contains("SHA256:1rYiSPZV2H9QsZrfrX/5nhreVmcpuSKQQYA/CKjnPfU"));
    assert!(html.contains(r#"name="key_id" value="0197aaaa-0000-7000-8000-000000000009""#));
    assert!(html.contains("operation=manage_ssh_keys"));

    let html = render_with(true, true);
    assert!(!html.contains("operation=manage_ssh_keys"));
}

/// Times are output as a machine-readable value (`datetime`) and a human-readable one (element content) (ADR-0048).
/// JavaScript replaces the content with the viewer's time zone, but it is output in a readable form even
/// without replacement -- an RFC 3339 string with microseconds is not readable as a date as is.
#[test]
fn timestamps_carry_a_machine_value_and_a_readable_one() {
    let messages = Messages::new(Locale::Ja);
    let sessions = [SecuritySessionView {
        id: "s1".to_string(),
        current: false,
        multi_factor: false,
        auth_time: "2026-09-09T11:20:04.512345Z".to_string(),
        user_agent: "UA".to_string(),
        ip_address: "203.0.113.1".to_string(),
        absolute_expires_at: "2026-09-09T19:20:04.512345Z".to_string(),
        status: None,
    }];
    let html = render(&UserSecurity {
        messages: &messages,
        tenant: "/t",
        csrf: "csrf",
        sessions: &sessions,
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
    assert!(
            html.contains(r#"<time class="local-time" datetime="2026-09-09T11:20:04.512345Z">2026-09-09 11:20 UTC</time>"#),
            "{html}"
        );
    // Raw RFC 3339 does not appear in the body (if it did, the screen before replacement would be unreadable).
    assert!(!html.contains(">2026-09-09T11:20:04.512345Z<"), "{html}");
}

/// "Status" (task #896): bound + registered vs. neither changes how device, binding, lifetime basis,
/// belongings, token kind and organization rules are worded. When unreadable, only guidance is shown.
#[test]
fn the_status_section_tells_a_bound_registered_session_from_a_plain_one() {
    let messages = Messages::new(Locale::Ja);
    let session = |bound: bool| SessionStatusView {
        id: "s1".to_string(),
        current: true,
        auth_time: "2026-11-05T01:00:00Z".to_string(),
        expires_at: "2026-12-05T01:00:00Z".to_string(),
        method_keys: vec!["user-security-signins-method-passkey"],
        multi_factor: bound,
        browser: "Windows・Chrome".to_string(),
        user_agent: "UA".to_string(),
        ip_address: "203.0.113.1".to_string(),
        country: String::new(),
        device_identified: true,
        device_name: if bound {
            "家の PC".to_string()
        } else {
            String::new()
        },
        device_registered_at: "2026-11-01T00:00:00Z".to_string(),
        device_last_used_at: "2026-11-05T01:00:00Z".to_string(),
        binding_key: if bound {
            "user-security-status-binding-device-key"
        } else {
            "user-security-status-binding-unbound"
        },
        basis_key: if bound {
            "user-security-status-basis-bound-registered"
        } else {
            "user-security-status-basis-unbound"
        },
        basis_short_key: if bound {
            "user-security-status-basis-bound-registered-short"
        } else {
            "user-security-status-basis-unbound-short"
        },
        long_lifetime: bound,
        key_algorithm: if bound {
            "ES256".to_string()
        } else {
            String::new()
        },
        key_thumbprint_head: "abcdefghijkl".to_string(),
        key_bound_at: "2026-11-05T01:00:01Z".to_string(),
        key_refreshed_at: String::new(),
        approver_device_name: String::new(),
        approver_level_key: "",
        passkey_fresh_until: String::new(),
    };
    let view = |bound: bool| SecurityStatusView {
        current: Some(session(bound)),
        browser: "Windows・Chrome".to_string(),
        user_agent: "UA".to_string(),
        ip_address: "203.0.113.1".to_string(),
        country: String::new(),
        bound_cookie_expires_at: String::new(),
        belongings: if bound {
            vec![BelongingView {
                kind_key: "user-security-status-kind-device",
                use_key: "user-security-status-use-device",
                strength_key: "user-security-status-strength-marker",
                name: "家の PC".to_string(),
                detail: "Windows・Chrome".to_string(),
                detail_key: "",
                registered_at: "2026-11-01T00:00:00Z".to_string(),
                last_used_at: "2026-11-05T01:00:00Z".to_string(),
                last_use_invisible: false,
                expires_at: "2027-05-04T01:00:00Z".to_string(),
            }]
        } else {
            Vec::new()
        },
        apps: vec![AppTokensView {
            app_name: "photonest".to_string(),
            scopes: "openid".to_string(),
            active_refresh_tokens: u32::from(bound),
            dpop_bound_refresh_tokens: u32::from(bound),
            token_key: if bound {
                "user-security-status-token-dpop"
            } else {
                "user-security-status-token-none"
            },
            last_issued_at: String::new(),
            refresh_use_count: 0,
            refresh_last_used_at: String::new(),
            refresh_last_sender: String::new(),
            refresh_reuse_detected_at: String::new(),
        }],
        policy: PolicyView {
            unregistered_device_alerts: false,
            ssh_keys_enabled: true,
            bound_ttl: duration_label(&messages, 2_592_000).unwrap_or_default(),
            absolute_ttl: duration_label(&messages, 604_800).unwrap_or_default(),
            idle_ttl: duration_label(&messages, 604_800).unwrap_or_default(),
            device_expiry_days: 180,
        },
        warnings: if bound {
            Vec::new()
        } else {
            vec![WarningView {
                key: "user-security-status-warning-unregistered",
                count: 2,
                last_at: "2026-11-05T01:00:00Z".to_string(),
            }]
        },
        failure_days: Vec::new(),
        warning_window_days: 30,
    };
    let render_with = |status: Option<&SecurityStatusView>| {
        render(&UserSecurity {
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
            status,
            saved_key: None,
            error_key: None,
        })
    };

    let bound = view(true);
    let html = render_with(Some(&bound));
    assert!(html.contains(r#"id="status""#), "{html}");
    assert!(
        html.contains("端末の鍵に結び付き、かつ登録した端末なので 30 日です。"),
        "{html}"
    );
    assert!(html.contains("結び付いています"));
    assert!(html.contains("ES256"));
    assert!(html.contains("家の PC"));
    assert!(html.contains("登録した端末"));
    assert!(html.contains("端末の鍵に結び付き（DPoP）"));
    assert!(
        html.contains("国なし"),
        "home network has no country: {html}"
    );
    assert!(!html.contains(r#"id="status-warnings""#));

    let plain = view(false);
    let html = render_with(Some(&plain));
    assert!(
        html.contains("端末の鍵に結び付いていないので 7 日です。"),
        "{html}"
    );
    assert!(html.contains("結び付いていません"));
    assert!(html.contains("登録していない端末"));
    assert!(html.contains("リフレッシュトークンは持っていません"));
    assert!(html.contains(r#"id="status-warnings""#));
    assert!(html.contains("まだ登録した持ち物はありません。"));

    let html = render_with(None);
    assert!(html.contains(r#"id="status-unavailable""#));
    assert!(!html.contains(r#"id="status""#));
}

/// Unparseable values are output as is rather than dropped (leave a clue rather than missing display).
#[test]
fn an_unparsable_timestamp_is_left_alone() {
    assert_eq!(
        utc_short("2026-09-09T11:20:04.512345Z"),
        "2026-09-09 11:20 UTC"
    );
    assert_eq!(utc_short("never"), "never");
    assert_eq!(utc_short(""), "");
    // Values with an offset are also converted to UTC (the api returns Z, but don't tie it to one source).
    assert_eq!(
        utc_short("2026-09-09T20:20:04+09:00"),
        "2026-09-09 11:20 UTC"
    );
}

/// Asset references always carry `?v={asset_version}` so the URL changes per deploy
/// (prevents intermediate caches (CDN, browser) from keeping serving old CSS/JS).
#[test]
fn rendered_pages_reference_versioned_asset_urls() {
    let messages = Messages::new(Locale::Ja);
    let console = render(&ConsoleHome {
        messages: &messages,
        tenant: "/t",
        error_key: None,
        admin: None,
    });
    let auth = render(&ConsoleLogin {
        messages: &messages,
        tenant_prefix: "/t",
        csrf: "csrf",
        error_key: None,
    });
    let v = asset_version();
    for html in [&console, &auth] {
        assert!(html.contains(&format!("/assets/app.css?v={v}")));
        assert!(html.contains(&format!("/assets/vendor/bootstrap.min.css?v={v}")));
        assert!(html.contains(&format!("/assets/vendor/bootstrap.bundle.min.js?v={v}")));
        assert!(html.contains(&format!("/assets/react/app.js?v={v}")));
        assert!(!html.contains("/assets/app.css\""));
    }
    // The shared confirmation-dialog script is loaded by the admin console layout (`console/layout.html`).
    // The login screen uses `page.html` and has no forms with `data-confirm`, so it is out of scope.
    assert!(console.contains(&format!("/assets/console.js?v={v}")));
    // The submitting marker is needed by forms on every screen, so both layouts load it.
    for html in [&console, &auth] {
        assert!(html.contains(&format!("/assets/submit-feedback.js?v={v}")));
    }
    // Loaded after the confirmation dialog so cancelled submissions are not marked (they run in registration order).
    assert!(
        console.find("/assets/console.js") < console.find("/assets/submit-feedback.js"),
        "submit-feedback.js must load after console.js: {console}"
    );
    // The marking DOM operation is shared, so load it before the scripts that call it.
    for html in [&console, &auth] {
        assert!(html.contains(&format!("/assets/button-pending.js?v={v}")));
        assert!(
            html.find("/assets/button-pending.js") < html.find("/assets/submit-feedback.js"),
            "button-pending.js must load first: {html}"
        );
    }
    // The color scheme must be settled before the first paint, so load it before the stylesheets.
    for html in [&console, &auth] {
        assert!(html.contains(&format!("/assets/theme.js?v={v}")));
        assert!(
            html.find("/assets/theme.js") < html.find("/assets/vendor/bootstrap.min.css"),
            "theme.js must load before the stylesheet: {html}"
        );
        // With `defer`, a white screen is painted and then repainted black.
        let tag_start = html
            .find("/assets/theme.js")
            .expect("theme.js is referenced");
        let tag_end = tag_start + html[tag_start..].find('>').expect("tag end");
        assert!(
            !html[tag_start..tag_end].contains("defer"),
            "theme.js must not be deferred: {html}"
        );
    }
}

/// The three login screens render the hooks the shared script `passkey-login.js` needs
/// (button, error area, completion endpoint).
///
/// One script is shared by the three screens and receives only the completion target via `data-complete-path`.
/// Renaming an attribute on only one side yields a screen whose button silently does nothing, so pin it on the rendering side.
#[test]
fn every_login_screen_renders_the_passkey_hooks() {
    let messages = Messages::new(Locale::Ja);
    let admin = render(&ConsoleLogin {
        messages: &messages,
        tenant_prefix: "/t",
        csrf: "csrf",
        error_key: None,
    });
    let portal = render(&PortalLogin {
        messages: &messages,
        tenant_prefix: "/t",
        csrf: "csrf",
        error_key: None,
        external_providers: &[],
    });
    let authorize = render(&LoginTemplate {
        messages: &messages,
        tenant_prefix: "/t",
        tenant_name: None,
        client_name: None,
        csrf: "csrf",
        error_key: None,
        login_hint: None,
        app_approval_offered: false,
    });
    // Direct login also points its start at a dedicated route (so it never picks up the Cookie of an abandoned
    // authorization flow; ADR-0040 decision 4). The authorization flow uses the script defaults, so it has no data attributes.
    for (screen, html, paths) in [
        (
            "admin",
            &admin,
            Some((
                "/passkey/login/direct/begin",
                "/passkey/login/admin/complete",
            )),
        ),
        (
            "portal",
            &portal,
            Some((
                "/passkey/login/direct/begin",
                "/passkey/login/portal/complete",
            )),
        ),
        ("authorize", &authorize, None),
    ] {
        assert!(
            html.contains(r#"id="btn-passkey-login""#),
            "{screen}: {html}"
        );
        assert!(html.contains(r#"id="passkey-error""#), "{screen}: {html}");
        assert!(
            html.contains(r#"id="passkey-error-msg""#),
            "{screen}: {html}"
        );
        assert!(
            html.contains("/assets/passkey-login.js"),
            "{screen}: {html}"
        );
        match paths {
            Some((begin_path, complete_path)) => {
                assert!(
                    html.contains(&format!(r#"data-begin-path="{begin_path}""#)),
                    "{screen}: {html}"
                );
                assert!(
                    html.contains(&format!(r#"data-complete-path="{complete_path}""#)),
                    "{screen}: {html}"
                );
            }
            None => {
                assert!(!html.contains("data-begin-path"), "{screen}: {html}");
                assert!(!html.contains("data-complete-path"), "{screen}: {html}");
            }
        }
    }
}

/// MT20: the admin console's shared layout has a language switcher (also on logged-out screens;
/// if the language cannot be changed before login, users are forced to sign in in a language they cannot read).
/// It is a GET form without `action`, so on every screen inheriting the layout it submits to the current path.
#[test]
fn console_layout_offers_a_language_switcher() {
    let messages = Messages::new(Locale::Ja);
    for admin in [
        Some(ConsoleAdmin {
            label: "admin-1",
            tenant_name: None,
            permissions: &[],
            csrf_token: "test-console-csrf",
        }),
        None,
    ] {
        let html = render(&ConsoleHome {
            messages: &messages,
            tenant: "/t",
            error_key: None,
            admin,
        });
        assert!(
            html.contains(&messages.get("admin-language-switch")),
            "admin={admin:?}: {html}"
        );
        assert!(html.contains(r#"name="lang" value="ja""#), "{html}");
        assert!(html.contains(r#"name="lang" value="en""#), "{html}");
        // The target is the current path (no `action`).
        assert!(!html.contains(r#"<form method="get" action"#), "{html}");
    }
}

/// Logout in the header POSTs with a CSRF token (task #143). The token arrives via `ConsoleAdmin`,
/// so every screen inheriting the layout gets the same field.
#[test]
fn console_logout_posts_the_token() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&ConsoleHome {
        messages: &messages,
        tenant: "/t",
        error_key: None,
        admin: Some(ConsoleAdmin {
            label: "admin-1",
            tenant_name: None,
            permissions: &[],
            csrf_token: "test-console-csrf",
        }),
    });
    let form = html
        .split(r#"<form method="post" action="/t/admin/logout">"#)
        .nth(1)
        .and_then(|rest| rest.split("</form>").next())
        .unwrap_or_else(|| panic!("no logout form: {html}"));
    assert!(
        form.contains(r#"<input type="hidden" name="csrf_token" value="test-console-csrf">"#),
        "{form}"
    );
}

/// The tenant being operated on is visible on every admin console screen (shown in the shared layout header).
/// It exists to prevent operating on the wrong tenant, so it lives in the layout, not just on home.
#[test]
fn console_layout_always_shows_the_current_tenant_for_signed_in_admins() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&ConsoleHome {
        messages: &messages,
        tenant: "/t",
        error_key: None,
        admin: Some(ConsoleAdmin {
            label: "admin-1",
            tenant_name: Some("Acme Inc."),
            permissions: &[],
            csrf_token: "test-console-csrf",
        }),
    });
    assert!(html.contains("Acme Inc."), "{html}");
    assert!(
        html.contains(&messages.get("admin-current-tenant")),
        "{html}"
    );
    // The tenant label in the header doubles as the link to the switch screen.
    assert!(html.contains(r#"href="/t/admin/switch-tenant""#), "{html}");

    // When the name cannot be fetched (old api), only the name is omitted; the screen does not break.
    let html = render(&ConsoleHome {
        messages: &messages,
        tenant: "/t",
        error_key: None,
        admin: Some(ConsoleAdmin {
            label: "admin-1",
            tenant_name: None,
            permissions: &[],
            csrf_token: "test-console-csrf",
        }),
    });
    assert!(html.contains("admin-1"), "{html}");
    assert!(!html.contains("navbar-tenant-label"), "{html}");
}

/// In the external IdP list, long URLs to register with the counterpart wrap to show in full (`code-wrap`),
/// with a copy button. ⚠ Without wrapping the table overflows to the right even at 1280px.
#[test]
fn external_idp_list_wraps_long_urls_and_offers_a_copy_button() {
    let messages = Messages::new(Locale::Ja);
    let acs =
        "https://assay.example.com/019f0000-0000-7000-8000-00000000a001/federation/saml/acs/corp";
    let providers: Vec<crate::admin_dto::ExternalIdpView> = serde_json::from_value(serde_json::json!([{
            "id": "p1", "provider_code": "corp", "display_name": "Corp", "issuer": "https://idp.example.org",
            "protocol": "saml", "has_client_secret": false, "enabled": true, "allow_auto_link": false,
            "saml_sp_entity_id": "https://assay.example.com/019f0000-0000-7000-8000-00000000a001/saml/sp",
            "saml_acs_url": acs, "redirect_uri": "https://assay.example.com/unused",
            "created_at": "2026-10-16T00:00:00Z", "updated_at": "2026-10-16T00:00:00Z"
        }]))
        .expect("view");
    let html = render(&ExternalIdpsConsole {
        messages: &messages,
        tenant: "/t",
        admin: None,
        csrf: "csrf",
        providers: &providers,
        saved: false,
        deleted: false,
        error_key: None,
    });
    assert!(
        html.contains(&format!(r#"<code class="code-wrap">{acs}</code>"#)),
        "{html}"
    );
    assert!(
        html.contains(&format!(r#"data-copy-text="{acs}""#)),
        "{html}"
    );
    assert!(html.contains("data-copy-status"), "{html}");
    assert!(!html.contains(r#"<code class="text-break">"#), "{html}");
}

/// The IdP metadata download link is a web route, not a direct link to the api.
#[test]
fn saml_console_links_idp_metadata_on_the_web_origin() {
    let messages = Messages::new(Locale::Ja);
    let html = render(&SamlServiceProvidersConsole {
        messages: &messages,
        tenant: "/t",
        idp_metadata_url: "/t/admin/saml-clients/idp-metadata",
        admin: Some(ConsoleAdmin {
            label: "admin-1",
            tenant_name: None,
            permissions: &[],
            csrf_token: "test-console-csrf",
        }),
        csrf: "csrf",
        saved: false,
        updated: false,
        deleted: false,
        imported: false,
        error_key: None,
        providers: &[],
        values: &SamlServiceProviderFormValues::default(),
    });
    assert!(
        html.contains(r#"href="/t/admin/saml-clients/idp-metadata""#),
        "{html}"
    );
    assert!(!html.contains("api.idp.example.com"), "{html}");
}

/// `href` / `action` paths written directly in templates must always be **web's own routes**.
///
/// Do not write api-only paths relative to the web origin. If a browser-facing link is needed, add an explicit
/// use-case route to web (values that are entirely template expressions are excluded from static checking).
#[test]
fn template_link_targets_are_routes_this_service_serves() {
    let routes = crate::router::declared_route_paths();
    let mut checked = 0;
    for (template, raw) in template_link_targets() {
        let Some(path) = normalize_template_path(&raw) else {
            continue;
        };
        checked += 1;
        assert!(
            routes.contains(&path),
            "{template} links `{raw}` but web serves no route `{path}`; \
                 for an api endpoint, pass an issuer-based absolute URL from the handler"
        );
    }
    assert!(checked > 0, "expected link targets to check");
}

/// Templates with `data-confirm` must inherit a layout that loads the shared script.
/// Otherwise the confirmation dialog silently never appears and destructive operations are submitted.
#[test]
fn templates_using_data_confirm_load_the_confirm_handler() {
    // `data-confirm` is an attribute read by the handler in `assets/console.js`. Writing the attribute but
    // forgetting to load the script lets destructive operations through with no dialog (nothing changes on
    // screen, so it goes unnoticed). Via the shared layout or a direct load is fine, but one is required.
    let roots = [
        concat!(env!("CARGO_MANIFEST_DIR"), "/templates"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/templates/console"),
    ];
    let mut checked = 0;
    for dir in roots {
        for entry in std::fs::read_dir(dir).expect("read templates dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("html") {
                continue;
            }
            let source = std::fs::read_to_string(&path).expect("read template");
            if !source.contains("data-confirm=") {
                continue;
            }
            checked += 1;
            let extends_layout = |src: &str| src.contains(r#"{% extends "console/layout.html" %}"#);
            // Partials (fragments inserted via `{% include %}`) are fine if every includer inherits the layout.
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let include = format!(r#"{{% include "console/{name}" %}}"#);
            let includers: Vec<String> = std::fs::read_dir(roots[1])
                .expect("read templates dir")
                .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
                .filter(|src| src.contains(&include))
                .collect();
            let loads_handler = extends_layout(&source)
                || source.contains("/assets/console.js")
                || (!includers.is_empty() && includers.iter().all(|src| extends_layout(src)));
            assert!(
                loads_handler,
                "{} uses data-confirm but never loads assets/console.js",
                path.display()
            );
        }
    }
    assert!(checked > 0, "expected templates using data-confirm");
}

/// The recovery codes screen offers one button that copies every code, one per line. The copy itself is
/// done by `console.js`, so the page must load it.
#[test]
fn recovery_codes_offer_a_copy_all_button() {
    let messages = Messages::new(Locale::Ja);
    let codes = vec!["AAAA-1111".to_string(), "BBBB-2222".to_string()];
    let html = render(&RecoveryCodes {
        messages: &messages,
        tenant: "/t",
        codes: &codes,
    });
    assert!(
        html.contains("data-copy-text=\"AAAA-1111\nBBBB-2222\""),
        "{html}"
    );
    assert!(html.contains("data-copy-status"), "{html}");
    assert!(html.contains("/assets/console.js"), "{html}");
    assert!(html.contains("すべてコピー"), "{html}");
}
