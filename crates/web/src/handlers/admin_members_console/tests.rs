use super::*;
use crate::admin_dto::MemberView;
use crate::handlers::admin_console::AdminContext;
use crate::i18n::Locale;
use crate::tenant::WebTenant;

fn tenant() -> WebTenant {
    WebTenant("00000000-0000-7000-8000-000000000000".to_string())
}

fn member(membership_type: &str) -> MemberView {
    MemberView {
        user_id: "11111111-1111-1111-1111-111111111111".into(),
        email: Some("u@example.com".into()),
        preferred_username: Some("u".into()),
        name: None,
        membership_type: membership_type.into(),
        status: "ACTIVE".into(),
        user_status: Some("ACTIVE".into()),
        locked: false,
        pending_setup: false,
        setup_link_expires_at: None,
        setup_link_expired: false,
        note: None,
    }
}

/// Renders the people-only account list (the list belongs to the accounts screen. ADR-0065).
fn render_page(members: &[MemberView], notice_key: Option<&str>) -> String {
    crate::handlers::admin_accounts_console::tests::render_accounts(
        members
            .iter()
            .cloned()
            .map(crate::handlers::admin_accounts_console::tests::user_account)
            .collect(),
        notice_key,
    )
}

/// Renders the single-person screen. ⚠ **This is where to check for the presence of operations, not the list**
/// (the list became the place to find).
fn render_detail(m: &MemberView) -> String {
    render_detail_in(Locale::Ja, m)
}

fn render_detail_in(locale: Locale, m: &MemberView) -> String {
    let messages = Messages::new(locale);
    render(&crate::templates::MemberDetail {
        messages: &messages,
        tenant: &tenant().prefix(),
        admin: Some(AdminContext::for_test("admin-1", Some("Acme")).chrome()),
        member: m,
        applications: None,
        active_tokens: None,
        csrf: "csrf123",
        error_key: None,
        notice_key: None,
    })
}

fn render_detail_with_tokens(
    locale: Locale,
    m: &MemberView,
    tokens: &crate::admin_dto::UserActiveTokensView,
) -> String {
    let messages = Messages::new(locale);
    render(&crate::templates::MemberDetail {
        messages: &messages,
        tenant: &tenant().prefix(),
        admin: Some(AdminContext::for_test("admin-1", Some("Acme")).chrome()),
        member: m,
        applications: None,
        active_tokens: Some(tokens),
        csrf: "csrf123",
        error_key: None,
        notice_key: None,
    })
}

/// task #83: the single-person screen shows the number of currently valid refresh tokens **together with what was counted**.
/// Showing only the number reads as "access tokens are counted too" or "0 means nothing is alive"
/// (access tokens have no DB rows and cannot be counted).
#[test]
fn active_token_count_is_shown_with_what_was_counted() {
    let tokens = crate::admin_dto::UserActiveTokensView {
        user_id: member("HOME").user_id,
        active_refresh_tokens: 3,
    };
    let ja = render_detail_with_tokens(Locale::Ja, &member("HOME"), &tokens);
    assert!(ja.contains("data-active-refresh-tokens=\"3\""), "{ja}");
    assert!(ja.contains("3 本"), "{ja}");
    assert!(ja.contains("アプリに渡している有効なトークン"), "{ja}");
    assert!(ja.contains("アクセストークンは数えられないため"), "{ja}");

    let en = render_detail_with_tokens(Locale::En, &member("HOME"), &tokens);
    assert!(en.contains("Active app tokens"), "{en}");
    assert!(en.contains("access tokens cannot be counted"), "{en}");
}

/// When the count could not be fetched (`None`), the section is hidden. Do not let it be mistaken for 0.
#[test]
fn active_token_count_is_hidden_when_unknown() {
    let html = render_detail(&member("HOME"));
    assert!(!html.contains("data-active-refresh-tokens"), "{html}");
}

fn render_detail_with_applications(
    m: &MemberView,
    applications: &crate::admin_dto::AccountApplicationListView,
) -> String {
    let messages = Messages::new(Locale::Ja);
    render(&crate::templates::MemberDetail {
        messages: &messages,
        tenant: &tenant().prefix(),
        admin: Some(AdminContext::for_test("admin-1", Some("Acme")).chrome()),
        member: m,
        applications: Some(applications),
        active_tokens: None,
        csrf: "csrf123",
        error_key: None,
        notice_key: None,
    })
}

fn app(
    id: &str,
    mode: &str,
    access: &str,
    assigned_at: Option<&str>,
) -> crate::admin_dto::AccountApplicationView {
    crate::admin_dto::AccountApplicationView {
        application_id: id.into(),
        display_name: format!("app-{id}"),
        status: "ACTIVE".into(),
        assignment_mode: mode.into(),
        access: access.into(),
        assigned_at: assigned_at.map(Into::into),
    }
}

/// ⚠ **Do not put operations back in the list.** Back when 7 buttons sat in one cell, they were stacked
/// 7 high in the 168px operations column, and wide ones were cut off at the right edge. The list may only have
/// the link to the single-person screen, never destructive endpoints (delete, remove).
#[test]
fn the_list_carries_no_actions_only_a_way_into_each_member() {
    let html = render_page(&[member("HOME"), member("GUEST")], None);
    // ⚠ Do not use substring matching — `/status` also hits the sidebar's `/admin/status` (client status).
    //   Count only the endpoints under members.
    let uid = member("HOME").user_id;
    for action in [
        "reset-mfa",
        "reset-password",
        "reissue-tokens",
        "unlock",
        "delete",
        "revoke",
        "suspend",
        "resume",
        "status",
    ] {
        let path = format!("/admin/members/{uid}/{action}");
        assert!(!html.contains(&path), "{path} remains in the list: {html}");
    }
    // The list may have the search form and logout (layout). What is forbidden is
    // **submission endpoints targeting members** only.
    assert!(
        !html.contains("action=\"/00000000-0000-7000-8000-000000000000/admin/members/"),
        "submission endpoints targeting members remain in the list: {html}"
    );
    assert!(
        html.contains("/admin/members/11111111-1111-1111-1111-111111111111"),
        "a link to the single-person screen is required: {html}"
    );
}

/// MT21: the MFA removal button is shown only for users whose home (HOME) is this tenant. Guests are handled by
/// their home tenant's admin and must not get it from here (the api returns 404 too).
#[test]
fn mfa_reset_button_is_shown_for_home_members_only() {
    let home = render_detail(&member("HOME"));
    assert!(home.contains("/reset-mfa"), "{home}");
    assert!(home.contains("name=\"csrf_token\" value=\"csrf123\""));

    let guest = render_detail(&member("GUEST"));
    assert!(!guest.contains("/reset-mfa"), "{guest}");
}

/// ADR-0047: token reissue is also shown only for users whose home (HOME) is this tenant (the api returns 404 for
/// users of other tenants, so for guests it would be a button that cannot be pressed).
#[test]
fn token_reissue_button_is_shown_for_home_members_only() {
    let home = render_detail(&member("HOME"));
    assert!(home.contains("/reissue-tokens"), "{home}");

    let guest = render_detail(&member("GUEST"));
    assert!(!guest.contains("/reissue-tokens"), "{guest}");
}

/// The confirm dialog wording is passed via the `data-confirm` attribute (not embedded in inline JS strings).
///
/// Embedded in `onsubmit="return confirm('…')"`, even though Askama turns `'` into `&#39;`, the browser turns it
/// back into `'` when interpreting the attribute value, so an apostrophe like English "user's" terminates the JS string,
/// the whole handler becomes a syntax error, and **the destructive operation is submitted without confirmation**.
/// Passed as an attribute value, HTML escaping as is is the correct defense.
#[test]
fn confirmation_text_is_passed_as_an_attribute_not_inline_javascript() {
    let html = render_detail(&member("HOME"));
    assert!(!html.contains("onsubmit="), "no inline handlers: {html}");
    assert!(html.contains("data-confirm="));

    // Even wording containing an apostrophe (English locale) is correctly escaped as an attribute,
    // and a raw `'` does not terminate the attribute value.
    let english = render_detail_in(Locale::En, &member("HOME"));
    let messages = Messages::new(Locale::En);
    let confirm = messages.get("admin-members-reset-mfa-confirm");
    assert!(confirm.contains('\''), "fixture must contain an apostrophe");
    assert!(english.contains("&#39;"), "apostrophe must be escaped");
    assert!(!english.contains(&format!("data-confirm=\"{confirm}\"")));
}

/// MT24: suspend/resume buttons only on guest rows, showing only one depending on state
/// (showing "suspend" while suspended would just give a 403 when pressed, while looking operable).
#[test]
fn suspend_and_resume_buttons_follow_the_membership_state() {
    let active_guest = render_detail(&member("GUEST"));
    assert!(active_guest.contains("/suspend"), "{active_guest}");
    assert!(!active_guest.contains("/resume"));

    let mut suspended = member("GUEST");
    suspended.status = "SUSPENDED".into();
    let html = render_detail(&suspended);
    assert!(html.contains("/resume"), "{html}");
    assert!(!html.contains("/suspend"));

    // Being suspended is visible **in the list** (the place to find needs the state).
    let listed = render_page(&[suspended], None);
    assert!(listed.contains(&Messages::new(Locale::Ja).get("admin-members-status-suspended")));

    // HOME cannot be suspended (the api returns 403 too), so no entry is shown.
    let home = render_detail(&member("HOME"));
    assert!(!home.contains("/suspend"));
    assert!(!home.contains("/resume"));

    // Invited (not accepted) has no access yet, so it is not a suspension target.
    let mut invited = member("GUEST");
    invited.status = "INVITED".into();
    let html = render_detail(&invited);
    assert!(!html.contains("/suspend"), "{html}");
    assert!(!html.contains("/resume"));
}

/// The unlock entry is shown **only for locked HOME users**. Showing it always would line up operations
/// that change nothing when pressed, and locked users could not be told apart (AP6).
#[test]
fn the_unlock_action_appears_only_for_a_locked_home_member() {
    let unlocked = render_detail(&member("HOME"));
    assert!(!unlocked.contains("/unlock"), "{unlocked}");

    let mut locked = member("HOME");
    locked.locked = true;
    let html = render_detail(&locked);
    assert!(html.contains("/unlock"), "{html}");
    assert!(html.contains(&Messages::new(Locale::Ja).get("admin-members-unlock-button")));

    // Being locked is visible **in the list too** (the place to find who cannot get in).
    let listed = render_page(&[locked], None);
    assert!(listed.contains(&Messages::new(Locale::Ja).get("admin-members-user-status-locked")));

    // A guest's `users` record can only be operated by their home tenant's admin (ADR-0009 §3).
    let mut guest = member("GUEST");
    guest.locked = true;
    let guest_html = render_detail(&guest);
    assert!(!guest_html.contains("/unlock"), "{guest_html}");
}

/// The list shows the username (the primary login identifier).
///
/// With only the email address and display name, **when a user says "I can't get in", you cannot tell what
/// to have them type**. It is attached under the heading (email).
#[test]
fn the_list_shows_the_login_identifier_under_the_email() {
    let mut m = member("HOME");
    m.preferred_username = Some("kyon".into());
    m.name = Some("Kyon".into());
    let html = render_page(&[m], None);
    assert!(html.contains(">u@example.com</a>"), "{html}");
    assert!(html.contains("kyon · Kyon"), "{html}");
}

/// A value identical to the heading is not attached (people using their email as username would get the same string twice).
#[test]
fn the_list_does_not_repeat_the_headline() {
    let mut m = member("HOME");
    m.preferred_username = Some("u@example.com".into());
    assert!(m.secondary_names().is_empty());
    m.email = None;
    m.name = Some("U".into());
    assert_eq!(m.headline(), "u@example.com");
    assert_eq!(m.secondary_names(), vec!["U"]);
}

/// ⚠ **Do not put badges on ordinary people.** If everyone shows "HOME" and "ACTIVE", the stopped ones get buried.
#[test]
fn the_list_badges_only_what_is_unusual() {
    let html = render_page(&[member("HOME")], None);
    assert!(!html.contains(">HOME<"), "{html}");
    assert!(!html.contains(">ACTIVE<"), "{html}");

    let mut disabled = member("GUEST");
    disabled.user_status = Some("DISABLED".into());
    let html = render_page(&[disabled], None);
    let messages = Messages::new(Locale::Ja);
    assert!(
        html.contains(&messages.get("admin-members-type-guest")),
        "{html}"
    );
    assert!(
        html.contains(&messages.get("admin-members-user-status-disabled")),
        "{html}"
    );
}

/// ADR-0064: provisionally registered people are shown as "provisional", not "active".
#[test]
fn a_pending_member_is_shown_as_pending_not_active() {
    let messages = Messages::new(Locale::Ja);
    let mut m = member("HOME");
    m.pending_setup = true;
    let html = render_page(&[m.clone()], None);
    assert!(
        html.contains(&messages.get("admin-members-user-status-pending")),
        "{html}"
    );
    assert!(
        !html.contains(&format!(
            ">{}<",
            messages.get("admin-members-user-status-active")
        )),
        "{html}"
    );
    let detail = render_detail(&m);
    assert!(detail.contains(&messages.get("admin-members-user-status-pending-help")));
}

/// Provisionally registered people show the setup link expiry, and the badge changes once expired. The button is "reissue setup link".
#[test]
fn a_pending_member_shows_the_setup_link_deadline_and_its_expiry() {
    let messages = Messages::new(Locale::Ja);
    let mut m = member("HOME");
    m.pending_setup = true;
    m.setup_link_expires_at = Some("2026-09-25T14:39:45Z".into());
    let list = render_page(&[m.clone()], None);
    assert!(
        list.contains(&messages.get("admin-members-setup-link-until")),
        "{list}"
    );
    assert!(list.contains("datetime=\"2026-09-25T14:39:45Z\""), "{list}");
    let detail = render_detail(&m);
    assert!(
        detail.contains(&messages.get("admin-members-reissue-setup-link-button")),
        "{detail}"
    );
    assert!(
        !detail.contains(&messages.get("admin-members-reset-password-button")),
        "do not offer \"password reissue\" to provisionally registered people: {detail}"
    );

    m.setup_link_expired = true;
    let list = render_page(&[m.clone()], None);
    assert!(
        list.contains(&messages.get("admin-members-user-status-setup-expired")),
        "{list}"
    );
    assert!(
        !list.contains(&format!(
            ">{}<",
            messages.get("admin-members-user-status-pending")
        )),
        "an expired one must not get the same badge as an ordinary provisional one: {list}"
    );
    let detail = render_detail(&m);
    assert!(detail.contains(&messages.get("admin-members-user-status-setup-expired-help")));
}

/// ADR-0063: the list shows only the first line of the note (the full text is read on the single-person screen).
#[test]
fn the_list_shows_the_first_line_of_the_note() {
    let mut m = member("HOME");
    m.note = Some(crate::admin_dto::AccountNoteView {
        text: "家族として招待\n2 行目は出さない".into(),
        updated_at: "2026-09-24T12:00:00Z".into(),
    });
    let html = render_page(&[m.clone()], None);
    assert!(html.contains("家族として招待…"), "{html}");
    assert!(!html.contains("2 行目は出さない"), "{html}");

    m.note.as_mut().unwrap().text = "あ".repeat(100);
    let excerpt = m.note.as_ref().unwrap().excerpt().unwrap();
    assert_eq!(excerpt.chars().count(), 61, "60 chars + ellipsis");
}

/// ADR-0063: the note section is shown for both HOME and guests, with content and date when written.
#[test]
fn the_detail_has_a_note_form_for_every_member() {
    for kind in ["HOME", "GUEST"] {
        let html = render_detail(&member(kind));
        assert!(
            html.contains("/admin/members/11111111-1111-1111-1111-111111111111/note"),
            "{kind}: {html}"
        );
        assert!(html.contains("maxlength=\"2000\""), "{html}");
    }
    let mut m = member("HOME");
    m.note = Some(crate::admin_dto::AccountNoteView {
        text: "<b>経緯</b>".into(),
        updated_at: "2026-09-24T12:00:00Z".into(),
    });
    let html = render_detail(&m);
    assert!(
        !html.contains("<b>経緯</b>"),
        "the note must always be escaped: {html}"
    );
    assert!(html.contains("経緯"), "{html}");
    assert!(html.contains("datetime=\"2026-09-24T12:00:00Z\""), "{html}");
}

/// ADR-0063: the apps section is shown only when fetched (absent for admins without `idp.applications:read`).
#[test]
fn the_applications_card_is_hidden_without_the_permission() {
    let html = render_detail(&member("HOME"));
    let title = Messages::new(Locale::Ja).get("admin-member-applications-title");
    assert!(!html.contains(&title), "{html}");
}

/// ADR-0063: adding/removing assignments only for "individual" apps. Removing from an "everyone" app would still let them in.
#[test]
fn assignment_buttons_appear_only_for_individual_applications() {
    let apps = crate::admin_dto::AccountApplicationListView {
        applications: vec![
            app("everyone", "EVERYONE", "allowed", None),
            app(
                "assigned",
                "INDIVIDUAL",
                "allowed",
                Some("2026-09-01T00:00:00Z"),
            ),
            app("missing", "INDIVIDUAL", "not_assigned", None),
        ],
        enforcement: "enforce".into(),
    };
    let html = render_detail_with_applications(&member("HOME"), &apps);
    let base = "/admin/members/11111111-1111-1111-1111-111111111111/applications";
    assert!(!html.contains(&format!("{base}/everyone/")), "{html}");
    assert!(
        html.contains(&format!("{base}/assigned/unassign")),
        "{html}"
    );
    assert!(
        !html.contains(&format!("{base}/assigned/assign\"")),
        "{html}"
    );
    assert!(html.contains(&format!("{base}/missing/assign")), "{html}");
    let messages = Messages::new(Locale::Ja);
    assert!(html.contains(&messages.get("admin-member-applications-not-assigned")));
    assert!(!html.contains(&messages.get("admin-member-applications-record-only")));
}

/// "Available apps" can be filtered in place. Rows hold the name and availability; badges carry counts.
#[test]
fn the_applications_card_can_be_filtered_in_place() {
    let apps = crate::admin_dto::AccountApplicationListView {
        applications: vec![
            app("a1", "EVERYONE", "allowed", None),
            app("a2", "INDIVIDUAL", "not_assigned", None),
            app("a3", "INDIVIDUAL", "not_assigned", None),
        ],
        enforcement: "enforce".into(),
    };
    let html = render_detail_with_applications(&member("HOME"), &apps);
    assert!(html.contains("data-list-filter-input"), "{html}");
    assert!(html.contains("/assets/list-filter.js?v="), "{html}");
    assert!(
        html.contains("data-filter-state=\"not_assigned\" data-filter-text=\"app-a2\""),
        "{html}"
    );
    assert_eq!(apps.count("not_assigned"), 2);
    // If there are no suspended apps, that badge is not shown (pressing it would just give 0 rows).
    assert!(!html.contains("data-list-filter-state=\"application_disabled\""));
}

/// While record-only, it notes that assignments do not take effect yet.
#[test]
fn record_only_is_mentioned_on_the_applications_card() {
    let apps = crate::admin_dto::AccountApplicationListView {
        applications: vec![],
        enforcement: "record_only".into(),
    };
    let html = render_detail_with_applications(&member("HOME"), &apps);
    let messages = Messages::new(Locale::Ja);
    assert!(html.contains(&messages.get("admin-member-applications-record-only")));
    assert!(html.contains(&messages.get("admin-member-applications-none")));
}

/// The completion notice after removal distinguishes "removed" from "was not there".
#[test]
fn mfa_reset_notices_distinguish_removed_from_absent() {
    let removed = render_page(&[member("HOME")], notice_key_for("mfa-reset"));
    assert!(removed.contains(&Messages::new(Locale::Ja).get("admin-members-mfa-reset-done")));

    let absent = render_page(&[member("HOME")], notice_key_for("mfa-none"));
    assert!(absent.contains(&Messages::new(Locale::Ja).get("admin-members-mfa-reset-none")));

    // Unknown notice values are ignored (arbitrary strings arrive via the query).
    assert!(notice_key_for("../../etc/passwd").is_none());
}
