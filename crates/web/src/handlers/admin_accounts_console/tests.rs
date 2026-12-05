use super::*;
use crate::admin_dto::{
    AccountApplicationListView, AccountApplicationView, AccountNoteView, AccountView, ClientView,
    IdentityApplicationView, MemberView, ServiceAccountView,
};
use crate::handlers::admin_console::AdminContext;
use crate::handlers::admin_console::AdminPage;
use crate::i18n::Locale;

fn tenant() -> WebTenant {
    WebTenant("00000000-0000-7000-8000-000000000000".to_string())
}

pub(crate) fn user_account(member: MemberView) -> AccountView {
    AccountView {
        kind: KIND_USER.into(),
        user: Some(member),
        service_account: None,
    }
}

fn service_account(name: &str) -> ServiceAccountView {
    ServiceAccountView {
        client_id: "c0ffee".into(),
        app_name: name.into(),
        status: "ACTIVE".into(),
        created_at: "2026-09-25T00:00:00Z".into(),
        identity_of: None,
        note: None,
    }
}

fn sa_account(sa: ServiceAccountView) -> AccountView {
    AccountView {
        kind: KIND_SERVICE_ACCOUNT.into(),
        user: None,
        service_account: Some(sa),
    }
}

fn render_with(
    accounts: Vec<AccountView>,
    readable: &[&str],
    kind: &str,
    notice_key: Option<&str>,
) -> String {
    let messages = Messages::new(Locale::Ja);
    let total = accounts.len() as i64;
    render_list(
        AdminPage::new(
            &messages,
            &tenant(),
            &AdminContext::for_test("admin-1", Some("Acme")),
        ),
        &AccountListView {
            accounts,
            kinds: readable.iter().map(|k| k.to_string()).collect(),
            readable_kinds: readable.iter().map(|k| k.to_string()).collect(),
            total,
            limit: 50,
            offset: 0,
        },
        kind,
        "",
        0,
        None,
        notice_key,
    )
}

/// List for an admin who can read only people (used by the member screen tests).
pub(crate) fn render_accounts(accounts: Vec<AccountView>, notice_key: Option<&str>) -> String {
    render_with(accounts, &[KIND_USER], "", notice_key)
}

#[test]
fn a_service_account_row_leads_to_its_own_page_and_shows_its_client_id() {
    let mut sa = service_account("夜間同期");
    sa.note = Some(AccountNoteView {
        text: "wiki の同期\n詳しくは中で".into(),
        updated_at: "2026-09-25T00:00:00Z".into(),
    });
    let html = render_with(
        vec![sa_account(sa)],
        &[KIND_USER, KIND_SERVICE_ACCOUNT],
        "",
        None,
    );
    assert!(
        html.contains("/admin/service-accounts/c0ffee\">夜間同期</a>"),
        "{html}"
    );
    assert!(html.contains("<code>c0ffee</code>"), "{html}");
    assert!(html.contains("wiki の同期…"), "{html}");
    let messages = Messages::new(Locale::Ja);
    assert!(html.contains(&messages.get("admin-accounts-kind-service-account")));
}

#[test]
fn a_disabled_service_account_is_badged() {
    let mut sa = service_account("止めた");
    sa.status = "DISABLED".into();
    let html = render_with(vec![sa_account(sa)], &[KIND_SERVICE_ACCOUNT], "", None);
    let messages = Messages::new(Locale::Ja);
    assert!(html.contains(&format!(
        "text-bg-danger\">{}",
        messages.get("admin-members-user-status-disabled")
    )));
}

/// Kind options are shown only when two kinds are readable.
#[test]
fn kind_tabs_appear_only_when_there_is_a_choice() {
    let messages = Messages::new(Locale::Ja);
    let both = render_with(Vec::new(), &[KIND_USER, KIND_SERVICE_ACCOUNT], "", None);
    assert!(
        both.contains(&messages.get("admin-accounts-kind-all")),
        "{both}"
    );
    assert!(
        both.contains("/admin/accounts?kind=service_account\""),
        "{both}"
    );
    assert!(both.contains("/admin/service-accounts/new"), "{both}");
    let one = render_with(Vec::new(), &[KIND_USER], "", None);
    assert!(!one.contains("?kind=service_account"), "{one}");
    assert!(
        !one.contains("/admin/service-accounts/new"),
        "do not offer service account registration to an admin who can read only people: {one}"
    );
}

/// The search box filters just by typing (`assets/live-search.js`). It renders the region to replace and the
/// "clear" hidden when the term is empty. The button stays so it can be submitted without the script.
#[test]
fn the_search_box_filters_as_you_type() {
    let html = render_with(Vec::new(), &[KIND_USER, KIND_SERVICE_ACCOUNT], "", None);
    assert!(html.contains("data-live-search>"), "{html}");
    assert!(
        html.contains("data-live-search-region=\"results\""),
        "{html}"
    );
    assert!(html.contains("data-live-search-region=\"kinds\""), "{html}");
    assert!(html.contains("/assets/live-search.js?v="), "{html}");
    assert!(html.contains("data-live-search-clear hidden"), "{html}");
    assert!(html.contains("type=\"submit\""), "{html}");
}

#[test]
fn old_lists_are_forwarded_to_the_filtered_account_list() {
    let q = ListQuery {
        q: Some("a b".into()),
        notice: Some("note-saved".into()),
        ..ListQuery::default()
    };
    assert_eq!(
        list_href(&tenant(), KIND_USER, &q),
        "/00000000-0000-7000-8000-000000000000/admin/accounts?kind=user&q=a%20b&notice=note-saved"
    );
}

fn client_view() -> ClientView {
    serde_json::from_value(serde_json::json!({
        "id": "0197-row",
        "client_id": "c0ffee",
        "client_type": "confidential",
        "client_status": "ACTIVE",
        "app_name": "夜間同期",
        "redirect_uris": [],
        "grant_types": ["client_credentials"],
        "response_types": [],
        "scopes": ["openid"],
        "token_endpoint_auth_method": "private_key_jwt",
        "created_at": "2026-09-25T00:00:00Z",
        "updated_at": "2026-09-25T00:00:00Z",
    }))
    .expect("client view")
}

fn render_detail(
    account: &ServiceAccountView,
    applications: Option<&AccountApplicationListView>,
) -> String {
    let messages = Messages::new(Locale::Ja);
    render(&ServiceAccountDetail {
        messages: &messages,
        tenant: &tenant().prefix(),
        admin: Some(AdminContext::for_test("admin-1", Some("Acme")).chrome()),
        account,
        client: &client_view(),
        applications,
        permission_codes: &["idp.members:read".to_string()],
        grantable_permissions: &[],
        permissions_load_failed: false,
        csrf: "csrf123",
        error_key: None,
        notice_key: None,
    })
}

/// Same skeleton as the person screen: note section, identity, admin permissions, edit and danger zone are all there.
#[test]
fn the_detail_has_the_same_skeleton_as_a_member() {
    let mut sa = service_account("夜間同期");
    sa.identity_of = Some(IdentityApplicationView {
        application_id: "app-1".into(),
        display_name: "wiki".into(),
    });
    let html = render_detail(&sa, None);
    let base = "/00000000-0000-7000-8000-000000000000/admin/service-accounts/c0ffee";
    assert!(html.contains(&format!("action=\"{base}/note\"")), "{html}");
    assert!(html.contains("maxlength=\"2000\""), "{html}");
    assert!(
        html.contains("/admin/applications/app-1\">wiki</a>"),
        "{html}"
    );
    assert!(html.contains("idp.members:read</code>"), "{html}");
    assert!(html.contains("/admin/clients/c0ffee/edit"), "{html}");
    assert!(
        html.contains("/admin/clients/c0ffee/rotate-secret"),
        "{html}"
    );
    assert!(html.contains("/admin/clients/c0ffee/delete"), "{html}");
}

/// The destinations of the shared note/app sections are built by struct methods (the template's static check
/// cannot follow them). Instead, verify here that the built destinations are web routes.
#[test]
fn card_actions_are_routes_this_service_serves() {
    let routes = crate::router::declared_route_paths();
    let messages = Messages::new(Locale::Ja);
    let mut sa = service_account("x");
    sa.client_id = "{client_id}".into();
    let client = client_view();
    let sa_page = ServiceAccountDetail {
        messages: &messages,
        tenant: "",
        admin: None,
        account: &sa,
        client: &client,
        applications: None,
        permission_codes: &[],
        grantable_permissions: &[],
        permissions_load_failed: false,
        csrf: "",
        error_key: None,
        notice_key: None,
    };
    let mut member: MemberView = serde_json::from_value(serde_json::json!({
        "user_id": "{user_id}", "membership_type": "HOME", "status": "ACTIVE"
    }))
    .expect("member");
    member.note = None;
    let member_page = crate::templates::MemberDetail {
        messages: &messages,
        tenant: "",
        admin: None,
        member: &member,
        applications: None,
        active_tokens: None,
        csrf: "",
        error_key: None,
        notice_key: None,
    };
    for action in [
        sa_page.note_action(),
        sa_page.assignment_action("{application_id}", "assign"),
        sa_page.assignment_action("{application_id}", "unassign"),
        member_page.note_action(),
        member_page.assignment_action("{application_id}", "assign"),
        member_page.assignment_action("{application_id}", "unassign"),
    ] {
        let path = crate::router::collapse_params(&action);
        assert!(routes.contains(&path), "{action} is not a web route");
    }
}

/// ⚠ Service accounts are not included in "everyone" apps — the add/remove controls are shown regardless of mode.
#[test]
fn service_accounts_can_be_assigned_even_to_everyone_applications() {
    let apps = AccountApplicationListView {
        applications: vec![AccountApplicationView {
            application_id: "everyone".into(),
            display_name: "全員のアプリ".into(),
            status: "ACTIVE".into(),
            assignment_mode: "EVERYONE".into(),
            access: "not_assigned".into(),
            assigned_at: None,
        }],
        enforcement: "record_only".into(),
    };
    let html = render_detail(&service_account("夜間同期"), Some(&apps));
    assert!(
        html.contains("/admin/service-accounts/c0ffee/applications/everyone/assign"),
        "{html}"
    );
    let messages = Messages::new(Locale::Ja);
    assert!(html.contains(&messages.get("admin-service-account-applications-mode-everyone")));
    assert!(
        !html.contains(&messages.get("admin-member-applications-record-only")),
        "staged rollout of people's login is irrelevant to service accounts: {html}"
    );
}
