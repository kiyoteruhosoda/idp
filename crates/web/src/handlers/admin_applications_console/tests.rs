use super::delete_summary;
use crate::admin_dto::{
    group_binding_candidates, ApplicationAssignmentView, ApplicationBindingCandidateView,
    ApplicationBindingView, ApplicationDetailView, ApplicationServiceAccountAssignmentView,
    ApplicationView,
};
use crate::handlers::admin_console::AdminContext;
use crate::i18n::{Locale, Messages};
use crate::templates::{render, ApplicationDetail};

fn application() -> ApplicationView {
    ApplicationView {
        id: "app-1".into(),
        display_name: "wiki".into(),
        status: "ACTIVE".into(),
        assignment_mode: "INDIVIDUAL".into(),
        bindings: Vec::new(),
        assigned_count: 1,
        registered_device_required: false,
        created_at: "2026-09-16T00:00:00Z".into(),
        updated_at: "2026-09-16T00:00:00Z".into(),
    }
}

/// "Principals using this app" lists people and service accounts in one list, and ⚠ **never icon-only:
/// the kind text is always attached** (distinguishable with screen readers too. ADR-0048 / ADR-0059).
/// The remove operation sends the value matching the row's kind.
#[test]
fn people_and_service_accounts_share_one_list_with_their_kind_spelled_out() {
    let messages = Messages::new(Locale::Ja);
    let admin = AdminContext::for_test("admin", Some("Root"));
    let assigned = vec![ApplicationAssignmentView {
        user_id: "user-1".into(),
        sub: "sub-1".into(),
        email: "alice@example.com".into(),
        name: None,
        status: "ACTIVE".into(),
        assigned_at: "2026-09-16T00:00:00Z".into(),
    }];
    let accounts = vec![ApplicationServiceAccountAssignmentView {
        client_id: "wiki-machine".into(),
        app_name: "wiki machine".into(),
        status: "ACTIVE".into(),
        assigned_at: "2026-09-16T00:00:00Z".into(),
    }];
    let html = render(&ApplicationDetail {
        messages: &messages,
        tenant: "/t",
        admin: Some(admin.chrome()),
        application: &application(),
        assigned: &assigned,
        assigned_service_accounts: &accounts,
        current_users: &[],
        current_users_truncated: false,
        current_users_total: 0,
        candidate_groups: &[],
        candidates_unavailable: false,
        pending_move: None,
        delete_summary: "",
        record_only: false,
        csrf: "csrf",
        error: None,
    });

    assert!(html.contains("このアプリを使う主体"));
    assert!(html.contains(r#"<i class="fa-solid fa-user me-1" aria-hidden="true"></i>人"#));
    assert!(html.contains(r#"<i class="fa-solid fa-server me-1" aria-hidden="true"></i>サービス"#));
    assert!(html.contains("alice@example.com"));
    assert!(html.contains("wiki-machine"));
    assert!(html.contains(r#"name="kind" value="service_account""#));
    assert!(html.contains(r#"name="target" value="wiki-machine""#));
    assert!(html.contains("「全員」に含まれるのは人だけです"));
}

fn candidate(
    kind: &str,
    reference: &str,
    owner: Option<(&str, &str)>,
) -> ApplicationBindingCandidateView {
    ApplicationBindingCandidateView {
        kind: kind.into(),
        reference: reference.into(),
        identifier: reference.into(),
        display_name: format!("{reference} の登録名"),
        application_id: owner.map(|(id, _)| id.to_string()),
        application_name: owner.map(|(_, name)| name.to_string()),
    }
}

/// Binding targets are chosen from per-kind candidates, not typed IDs (ADR-0067). Another app's binding has
/// its owner attached, and there is no free-input field.
#[test]
fn binding_targets_are_chosen_from_candidates_that_name_their_owner() {
    let messages = Messages::new(Locale::Ja);
    let admin = AdminContext::for_test("admin", Some("Root"));
    let groups = group_binding_candidates(vec![
        candidate("resource", "api://wiki", None),
        candidate("oidc", "wiki-login", Some(("app-auto", "wiki（自動）"))),
        candidate("service_account", "wiki-machine", None),
    ]);
    let html = render(&ApplicationDetail {
        messages: &messages,
        tenant: "/t",
        admin: Some(admin.chrome()),
        application: &application(),
        assigned: &[],
        assigned_service_accounts: &[],
        current_users: &[],
        current_users_truncated: false,
        current_users_total: 0,
        candidate_groups: &groups,
        candidates_unavailable: false,
        pending_move: None,
        delete_summary: "",
        record_only: false,
        csrf: "csrf",
        error: None,
    });

    assert!(
        html.contains(
            r#"<select class="form-select" id="bind-candidate" name="candidate" required>"#
        ),
        "{html}"
    );
    assert!(
        !html.contains(r#"id="bind-target""#),
        "the free-text target is gone: {html}"
    );
    // Grouped in kind order (login → service account → audience).
    let login = html
        .find(r#"<optgroup label="ログイン（OIDC）">"#)
        .expect("login group");
    let machine = html
        .find(r#"<optgroup label="サービスアカウント">"#)
        .expect("service account group");
    let resource = html
        .find(r#"<optgroup label="API の宛名（aud）">"#)
        .expect("resource group");
    assert!(login < machine && machine < resource, "{html}");
    assert!(html.contains(r#"value="oidc:wiki-login""#), "{html}");
    assert!(html.contains(r#"value="resource:api://wiki""#), "{html}");
    assert!(
        html.contains("いま「wiki（自動）」の名乗り"),
        "the owner is named: {html}"
    );
}

/// On the English screen the owner note is attached in ASCII parentheses, and counts are phrased in a plural-safe form.
#[test]
fn english_owner_note_and_delete_summary_read_naturally() {
    let messages = Messages::new(Locale::En);
    assert_eq!(
        messages.get_arg("admin-applications-candidate-owned", "application", "wiki"),
        r#" (currently on "wiki")"#
    );
    assert_eq!(
        messages.get_args(
            "admin-applications-delete-summary",
            &[("bindings", "1"), ("principals", "0")],
        ),
        "Deleting removes these from this application: identities: 1, assigned principals: 0."
    );
}

/// If the chosen target is another app's binding, a "move from X" confirmation is shown. The resend names the source.
#[test]
fn a_target_owned_elsewhere_asks_to_move_it_from_that_application() {
    let messages = Messages::new(Locale::Ja);
    let admin = AdminContext::for_test("admin", Some("Root"));
    let owned = candidate("oidc", "wiki-login", Some(("app-auto", "wiki（自動）")));
    let html = render(&ApplicationDetail {
        messages: &messages,
        tenant: "/t",
        admin: Some(admin.chrome()),
        application: &application(),
        assigned: &[],
        assigned_service_accounts: &[],
        current_users: &[],
        current_users_truncated: false,
        current_users_total: 0,
        candidate_groups: &[],
        candidates_unavailable: false,
        pending_move: Some(&owned),
        delete_summary: "",
        record_only: false,
        csrf: "csrf",
        error: None,
    });

    assert!(html.contains("「wiki（自動）」から移しますか？"), "{html}");
    assert!(
        html.contains(r#"name="candidate" value="oidc:wiki-login""#),
        "{html}"
    );
    assert!(
        html.contains(r#"name="move_from" value="app-auto""#),
        "{html}"
    );
    assert!(html.contains("「wiki（自動）」から移す</button>"), "{html}");
}

/// Before deleting, the screen says what will be removed. If there is a login binding, it also says it leaves the check.
#[test]
fn deleting_says_what_comes_off_before_asking() {
    let messages = Messages::new(Locale::Ja);
    let admin = AdminContext::for_test("admin", Some("Root"));
    let mut app = application();
    app.bindings = vec![ApplicationBindingView {
        id: "b-1".into(),
        kind: "oidc".into(),
        identifier: Some("wiki-login".into()),
        display_name: Some("wiki".into()),
    }];
    let detail = ApplicationDetailView {
        application: app.clone(),
        assigned: Vec::new(),
        assigned_service_accounts: Vec::new(),
        enforcement: "enforce".into(),
    };
    let summary = delete_summary(&messages, &detail);
    assert_eq!(
        summary,
        "名乗り 1 件と、使う主体 0 件を外して、このアプリを消します。"
    );
    let html = render(&ApplicationDetail {
        messages: &messages,
        tenant: "/t",
        admin: Some(admin.chrome()),
        application: &app,
        assigned: &[],
        assigned_service_accounts: &[],
        current_users: &[],
        current_users_truncated: false,
        current_users_total: 0,
        candidate_groups: &[],
        candidates_unavailable: false,
        pending_move: None,
        delete_summary: &summary,
        record_only: false,
        csrf: "csrf",
        error: None,
    });
    assert!(html.contains(&summary), "{html}");
    assert!(
        html.contains(r#"action="/t/admin/applications/app-1/delete""#),
        "{html}"
    );
    assert!(
        html.contains(r#"data-confirm="「wiki」を消します。元に戻せません。よろしいですか？""#),
        "{html}"
    );
    assert!(
        html.contains("このテナントの誰でもログインできるようになります"),
        "{html}"
    );

    let empty = ApplicationDetailView {
        application: application(),
        assigned: Vec::new(),
        assigned_service_accounts: Vec::new(),
        enforcement: "enforce".into(),
    };
    assert_eq!(
        delete_summary(&messages, &empty),
        "このアプリには名乗りも使う主体もありません。"
    );
}
