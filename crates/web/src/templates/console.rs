//! The admin console: its menu, and the pages for logs, users, accounts and invitations.

use super::*;

/// Admin session context shown in the header of the admin console's shared layout.
///
/// "Who I am acting as and which tenant I am operating on" must always be visible on every console screen
/// (prevents operating on the wrong tenant). Both come at once from the api's whoami response, so
/// nothing extra is fetched per screen.
#[derive(Debug, Clone, Copy)]
pub struct ConsoleAdmin<'a> {
    /// Admin's display label (display name -> login identifier -> internal ID).
    pub label: &'a str,
    /// Display name of the tenant being operated on. `None` only when the api did not return it (only the name is omitted).
    pub tenant_name: Option<&'a str>,
    /// Permission codes this admin can exercise (implications expanded by the api). Used to decide which menus to show.
    pub permissions: &'a [String],
    /// CSRF token for post-login state-changing forms (`console_csrf_token`). The header language
    /// dropdown posts to `POST /{tenant_id}/settings/display` (task #79). It lives here because every logged-in
    /// console screen passes this struct to the shared layout, so it reaches all screens without adding a field
    /// to each screen's template struct.
    pub csrf_token: &'a str,
}

impl ConsoleAdmin<'_> {
    /// Whether to show a link to a screen requiring the given permission (decides whether to show the menu).
    ///
    /// **Returns `true` when the list is empty.** It is empty when the api is too old to return this field
    /// (the few seconds of a rolling deploy); reading that as "no permission" would wipe out the menu.
    /// Anyone who got into the admin console holds at least `idp.tenant.admin`, so empty means
    /// "cannot filter". The api still returns 403 at the destination as before.
    pub fn can(&self, permission_code: &str) -> bool {
        self.permissions.is_empty() || self.permissions.iter().any(|code| code == permission_code)
    }
}

/// One admin console menu item.
///
/// The sidebar (`console/layout.html`) and home cards (`console/home.html`) **show the same thing
/// in different shapes**. ⚠ **Writing both by hand always drifts** -- in fact, the sidebar had only "External IdP"
/// and home only "Authentication policies" for a while. Neither was a subset of the other, so users could not
/// read it as "abbreviated" and were just left confused. Keeping the definition in this one place and
/// rendering both from it makes drift **impossible to write**.
#[derive(Debug, Clone, Copy)]
pub struct ConsoleNavItem {
    /// Path following `{{ tenant }}` (including the leading `/`).
    pub path: &'static str,
    /// Font Awesome class name (without `fa-solid`).
    pub icon: &'static str,
    /// Translation key of the display name.
    pub label: &'static str,
    /// Translation key of the one-line description. ⚠ **Shown only on home** -- the sidebar is for choosing a
    /// destination; listing descriptions there would make it tall and harder to pick from.
    pub description: &'static str,
    /// Permission code required to show this screen. `None` = shown to everyone who can enter the admin console.
    pub requires: Option<&'static str>,
}

/// A menu group (a sidebar heading = one card on home).
#[derive(Debug, Clone, Copy)]
pub struct ConsoleNavGroup {
    pub label: &'static str,
    /// Translation key of the group description. ⚠ **Shown on home as the heading's subtitle** -- placing it inside
    /// the item list gives it the same indent and width as items, so it looks like an "unclickable first row".
    pub description: &'static str,
    pub icon: &'static str,
    pub items: &'static [ConsoleNavItem],
}

impl ConsoleNavGroup {
    /// Returns only the items visible to this admin. Groups that become empty are omitted entirely on home.
    pub fn visible_items(&self, admin: &ConsoleAdmin<'_>) -> Vec<ConsoleNavItem> {
        self.items
            .iter()
            .filter(|item| item.requires.is_none_or(|code| admin.can(code)))
            .copied()
            .collect()
    }
}

impl ConsoleNavItem {
    /// Whether the currently open screen belongs to this item (the sidebar's `aria-current`).
    pub fn is_current(&self) -> bool {
        current_console_nav_item().is_some_and(|current| current.path == self.path)
    }
}

/// For screens not in the menu, which item they are opened from (path prefix -> item path).
///
/// Creating users, member details, service accounts and invitations open from "Accounts"; restart and
/// saving system settings are posted from "Settings". ⚠ Paths not listed here look up the item by their own path,
/// so merely adding a screen under an item needs no entry (`/admin/clients/new` -> `/admin/clients`).
pub(super) const CONSOLE_NAV_PARENTS: &[(&str, &str)] = &[
    ("/admin/users", "/admin/accounts"),
    ("/admin/members", "/admin/accounts"),
    ("/admin/service-accounts", "/admin/accounts"),
    ("/admin/invitations", "/admin/accounts"),
    ("/admin/system-settings", "/admin/settings"),
    ("/admin/restart", "/admin/settings"),
];

/// Whether `path` is `prefix` itself or below it (`prefix/…`).
///
/// Compares by segment -- a plain string prefix match would let `/admin/logs` capture `/admin/login`.
pub(super) fn path_is_under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Looks up the menu item a screen belongs to from its tenant-relative path (e.g. `/admin/users/new`).
/// Screens belonging to no item, such as home, login and tenant switch, give `None`.
pub fn console_nav_item_for(path: &str) -> Option<&'static ConsoleNavItem> {
    let mut section = path;
    for (prefix, parent) in CONSOLE_NAV_PARENTS {
        if path_is_under(path, prefix) {
            section = *parent;
        }
    }
    CONSOLE_NAV
        .iter()
        .flat_map(|group| group.items)
        .find(|item| path_is_under(section, item.path))
}

/// The menu item the currently open screen belongs to. The shared layout uses it for the sidebar marker and tab title.
pub fn current_console_nav_item() -> Option<&'static ConsoleNavItem> {
    crate::tenant::current_relative_path().and_then(|path| console_nav_item_for(&path))
}

/// Whether the currently open screen is the admin console home.
pub fn console_home_is_current() -> bool {
    crate::tenant::current_relative_path().is_some_and(|path| path == "/admin")
}

/// Upper limit of admin notes on accounts (people and service accounts) (the input's `maxlength`; the contract crate
/// is the single source of the value; ADR-0063 / ADR-0065).
pub const ACCOUNT_NOTE_MAX_LEN: usize = assay_contracts::admin::ACCOUNT_NOTE_MAX_LEN;

/// Admin console menu definition (the single source for the sidebar and home).
///
/// ⚠ **When adding a screen, add it here.** `console_menu_covers_every_admin_screen` is a test that checks it
/// against `/admin/*` in `crates/web/src/router.rs`.
pub const CONSOLE_NAV: &[ConsoleNavGroup] = &[
    // ⚠ **Order: "what you manage" first, "what happened" last.** When operations/audit were at the top,
    //    people coming to manage something skipped over them every time.
    ConsoleNavGroup {
        label: "admin-home-group-access",
        description: "admin-home-group-access-desc",
        icon: "fa-users",
        items: &[
            // ⚠ **People and service accounts share one entry** (ADR-0065). When they were separate items,
            //    things added on the people side (notes, usable apps) did not reach the service account side.
            ConsoleNavItem {
                path: "/admin/accounts",
                icon: "fa-address-book",
                label: "admin-nav-accounts",
                description: "admin-nav-accounts-desc",
                requires: None,
            },
            // ⚠ **External IdPs and authentication policies are the "incoming" side.** When they shared a box with
            //    connected apps (to which assay passes identities), opposite directions were mixed and could not be found.
            //    Authentication policies are "who may sign in with which factors", which is about accounts.
            ConsoleNavItem {
                path: "/admin/external-idps",
                icon: "fa-right-to-bracket",
                label: "admin-nav-external-idps",
                description: "admin-nav-external-idps-desc",
                requires: None,
            },
            ConsoleNavItem {
                path: "/admin/authentication-policies",
                icon: "fa-shield-halved",
                label: "admin-nav-auth-policies",
                description: "admin-nav-auth-policies-desc",
                requires: None,
            },
        ],
    },
    // The "outgoing" side -- parties assay passes identities to, and the keys they use to verify them.
    ConsoleNavGroup {
        label: "admin-home-group-integration",
        description: "admin-home-group-integration-desc",
        icon: "fa-cubes",
        items: &[
            // ⚠ **Apps come first.** "Connections" (OIDC / SAML) are merely **how** an app connects
            //    (ADR-0054). People coming to decide who may use something land here first.
            ConsoleNavItem {
                path: "/admin/applications",
                icon: "fa-layer-group",
                label: "admin-nav-applications",
                description: "admin-nav-applications-desc",
                requires: None,
            },
            ConsoleNavItem {
                path: "/admin/clients",
                icon: "fa-cubes",
                label: "admin-nav-clients",
                description: "admin-nav-clients-desc",
                requires: None,
            },
            ConsoleNavItem {
                path: "/admin/saml-clients",
                icon: "fa-cube",
                label: "admin-nav-saml-clients",
                description: "admin-nav-saml-clients-desc",
                requires: None,
            },
            ConsoleNavItem {
                path: "/admin/resources",
                icon: "fa-bullseye",
                label: "admin-nav-resources",
                description: "admin-nav-resources-desc",
                requires: None,
            },
            ConsoleNavItem {
                path: "/admin/signing-keys",
                icon: "fa-key",
                label: "admin-nav-signing-keys",
                description: "admin-nav-signing-keys-desc",
                // Signing keys are shared by all tenants and the endpoints are root-only (the api's `require_root_tenant`).
                // In child tenants the api drops this code from the exercisable list, so the item disappears too.
                requires: Some("idp.keys:read"),
            },
        ],
    },
    ConsoleNavGroup {
        label: "admin-home-group-operations",
        description: "admin-home-group-operations-desc",
        icon: "fa-heart-pulse",
        items: &[
            ConsoleNavItem {
                path: "/admin/status",
                icon: "fa-heart-pulse",
                label: "admin-nav-status",
                description: "admin-nav-status-desc",
                requires: None,
            },
            ConsoleNavItem {
                path: "/admin/audit-logs",
                icon: "fa-file-lines",
                label: "admin-nav-audit",
                description: "admin-nav-audit-desc",
                requires: None,
            },
            // Error/warning logs require `idp.system.admin` (`api::handlers::admin_application_logs`).
            // Shown to admins without it, the link leads to a 403 dead end.
            ConsoleNavItem {
                path: "/admin/logs",
                icon: "fa-triangle-exclamation",
                label: "admin-nav-applog",
                description: "admin-nav-applog-desc",
                requires: Some("idp.system.admin"),
            },
        ],
    },
    ConsoleNavGroup {
        label: "admin-home-group-settings",
        description: "admin-home-group-settings-desc",
        icon: "fa-gear",
        items: &[
            ConsoleNavItem {
                path: "/admin/settings",
                icon: "fa-gear",
                label: "admin-nav-settings",
                description: "admin-nav-settings-desc",
                requires: None,
            },
            // Tenant management also requires `idp.system.admin` (`api::handlers::admin_tenants`).
            ConsoleNavItem {
                path: "/admin/tenants",
                icon: "fa-building",
                label: "admin-nav-tenants",
                description: "admin-nav-tenants-desc",
                requires: Some("idp.system.admin"),
            },
        ],
    },
];

/// Header context of the shared layout (`None` when unauthenticated).
/// Held by each console screen template and referenced from `console/layout.html`.
pub type Admin<'a> = Option<ConsoleAdmin<'a>>;

/// Admin console home (`GET /{tenant_id}/admin`).
#[derive(Template)]
#[template(path = "console/home.html")]
pub struct ConsoleHome<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix (ADR-0009 §6).
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    /// Banner for `?error=csrf` (returned from a logout with a mismatching token; task #143).
    pub error_key: Option<&'a str>,
}

/// Admin console login screen (`GET /{tenant_id}/admin/login`). Not placed in the shared layout.
#[derive(Template)]
#[template(path = "console/login.html")]
pub struct ConsoleLogin<'a> {
    pub messages: &'a Messages,
    /// `/{tenant_id}` prefix. Used to build the forgotten-password link (`/forgot-password`).
    pub tenant_prefix: &'a str,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
}

/// Notice on the shared layout (error banner, 404, message with a back link). Reused by each console screen's
/// error responses. `is_error` toggles the error banner with `role="alert"`.
#[derive(Template)]
#[template(path = "console/notice.html")]
pub struct ConsoleNotice<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub heading: Option<&'a str>,
    pub message: &'a str,
    pub is_error: bool,
    pub back_href: Option<&'a str>,
    pub back_label: &'a str,
}

/// Audit log list (`GET /{tenant_id}/admin/audit-logs`). Filter values are passed as expanded strings for re-entry.
/// Pager prev/next links (with query strings already built) are `None` when not applicable.
#[derive(Template)]
#[template(path = "console/audit_logs.html")]
pub struct AuditLogs<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub date_error: bool,
    pub event_type: &'a str,
    pub result: &'a str,
    pub client_id: &'a str,
    pub correlation_id: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub entries: &'a [AuditLogView],
    pub prev_href: Option<String>,
    pub next_href: Option<String>,
}

/// Error/warning log list (`GET /{tenant_id}/admin/logs`). Filter values are passed as expanded strings for re-entry.
/// Pager prev/next links (with query strings already built) are `None` when not applicable.
#[derive(Template)]
#[template(path = "console/application_logs.html")]
pub struct ApplicationLogs<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub date_error: bool,
    pub level: &'a str,
    pub service: &'a str,
    pub target: &'a str,
    pub correlation_id: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub entries: &'a [ApplicationLogEntryResponse],
    pub prev_href: Option<String>,
    pub next_href: Option<String>,
}

/// Client status list (`GET /{tenant_id}/admin/status`).
#[derive(Template)]
#[template(path = "console/client_status.html")]
pub struct ClientStatus<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub views: &'a [ClientStatusResponse],
}

/// User permissions screen (`GET /{tenant_id}/admin/users/{id}/permissions`).
#[derive(Template)]
#[template(path = "console/users_permissions.html")]
pub struct UsersPermissions<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub user: &'a UserSummaryResponse,
    /// Permission codes this user currently holds.
    pub codes: &'a [String],
    /// Permission codes grantable now (grantable codes minus those held). Shown as choices.
    pub grantable: &'a [String],
    /// Whether the list of grantable codes could not be fetched from the api. When `true` no choices can be shown,
    /// so say it is a fetch failure rather than letting it be mistaken for "no candidates".
    pub available_load_failed: bool,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
    /// Profile save completion notice (shows a success banner when returning via Post/Redirect/Get; MT25).
    pub saved: bool,
}

/// User creation form (`GET/POST /{tenant_id}/admin/users/new`, ADR-0009 §5, §6).
#[derive(Template)]
#[template(path = "console/user_form.html")]
pub struct UserForm<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub email: &'a str,
    pub preferred_username: &'a str,
    pub name: &'a str,
    /// Admin note (ADR-0063).
    pub note: &'a str,
}

/// User creation result (on success of `POST /{tenant_id}/admin/users/new`). Shows the setup link only once.
#[derive(Template)]
#[template(path = "console/user_created.html")]
pub struct UserCreated<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub email: &'a str,
    /// One-time link to hand to the person (ADR-0062). Shown only on this screen.
    pub setup_url: &'a str,
    /// When the link expires (RFC3339; redrawn in the viewer's time on screen).
    pub setup_expires_at: &'a str,
}

/// Account list (`GET /{tenant_id}/admin/accounts`; people and service accounts; ADR-0065).
#[derive(Template)]
#[template(path = "console/accounts_list.html")]
pub struct AccountsList<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    /// Accounts on the current page (not all of them).
    pub accounts: &'a [crate::admin_dto::AccountView],
    /// Total count after filtering (before paging).
    pub total: i64,
    /// Current filter term (to redisplay in the search box; empty means unfiltered).
    pub query: &'a str,
    /// Current kind (`user` / `service_account`; empty means "all"). Carried by the search form.
    pub kind: &'a str,
    /// Kind filter (shown only when two or more kinds are readable).
    pub kind_tabs: Vec<AccountKindTab>,
    /// Where to go when the search term is cleared (keeps the kind).
    pub clear_href: String,
    /// Whether people are readable (shows "Create user" and "Invite guest").
    pub can_read_users: bool,
    /// Whether service accounts are readable (shows "Add service account").
    pub can_read_service_accounts: bool,
    pub error_key: Option<&'a str>,
    pub notice_key: Option<&'a str>,
    /// Pager prev/next links (with query strings already built). `None` when not applicable.
    pub prev_href: Option<String>,
    pub next_href: Option<String>,
}

/// One kind filter.
#[derive(Debug, Clone)]
pub struct AccountKindTab {
    /// Translation key.
    pub label: &'static str,
    pub href: String,
    pub active: bool,
}

/// Screen for one service account (`GET /{tenant_id}/admin/service-accounts/{client_id}`; ADR-0065).
///
/// Same skeleton as the person screen ([`MemberDetail`]) (basics -> note -> usable apps -> admin permissions -> edit -> danger).
#[derive(Template)]
#[template(path = "console/service_account_detail.html")]
pub struct ServiceAccountDetail<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    /// Facts as an account (status, identity, note).
    pub account: &'a crate::admin_dto::ServiceAccountView,
    /// Connection settings (authentication method, kind).
    pub client: &'a ClientView,
    /// Usable apps. Admins without `idp.applications:read` cannot look them up, so `None` (section hidden).
    pub applications: Option<&'a crate::admin_dto::AccountApplicationListView>,
    /// Admin permission codes held (ADR-0037).
    pub permission_codes: &'a [String],
    /// Permission codes grantable now (excluding held ones).
    pub grantable_permissions: &'a [String],
    /// Whether grantable codes could not be fetched from the api (so it is not mistaken for "no candidates").
    pub permissions_load_failed: bool,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
    pub notice_key: Option<&'a str>,
}

impl ServiceAccountDetail<'_> {
    /// Translation key of the note field's example text (shows an example matching the kind).
    pub fn note_placeholder_key(&self) -> &'static str {
        "admin-service-account-note-placeholder"
    }

    /// URL of this service account's screen. Targets of the shared note/app sections (`account_*_card.html`) are built from it.
    pub fn account_href(&self) -> String {
        format!(
            "{}/admin/service-accounts/{}",
            self.tenant, self.account.client_id
        )
    }

    /// Target of the admin note.
    pub fn note_action(&self) -> String {
        format!("{}/note", self.account_href())
    }

    /// Target for assigning/unassigning apps (`verb` is `assign` / `unassign`).
    pub fn assignment_action(&self, application_id: &str, verb: &str) -> String {
        format!(
            "{}/applications/{application_id}/{verb}",
            self.account_href()
        )
    }
}

/// Screen for one member (`GET /{tenant_id}/admin/members/{user_id}`).
///
/// ⚠ **The list is only for "finding and viewing state"; operations are gathered here.** When one list cell
/// held 7 buttons, they stacked 7 high in the 168px action column and wide ones were cut off at the right
/// (row height 282px). **The very premise of fitting 7 into one cell was impossible.**
///
/// Here operations are split into 3 tiers by weight -- view (just navigates) / edit (can be redone) /
/// ⚠ **irreversible** (delete, remove). In the list everything was the same size, and
/// "View permissions" looked as weighty as "Delete".
#[derive(Template)]
#[template(path = "console/member_detail.html")]
pub struct MemberDetail<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub member: &'a crate::admin_dto::MemberView,
    /// Apps this member can use (ADR-0063). Admins without `idp.applications:read` cannot
    /// look them up, so `None` (section hidden).
    pub applications: Option<&'a crate::admin_dto::AccountApplicationListView>,
    /// Number of currently valid refresh tokens (task #83). `None` for guests and when not fetched (hidden).
    pub active_tokens: Option<&'a crate::admin_dto::UserActiveTokensView>,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
    pub notice_key: Option<&'a str>,
}

impl MemberDetail<'_> {
    /// Translation key of the note field's example text (shows an example matching the kind).
    pub fn note_placeholder_key(&self) -> &'static str {
        "admin-member-note-placeholder"
    }

    /// URL of this person's screen. Targets of the shared note/app sections (`account_*_card.html`) are built from it.
    pub fn account_href(&self) -> String {
        format!("{}/admin/members/{}", self.tenant, self.member.user_id)
    }

    /// Target of the admin note.
    pub fn note_action(&self) -> String {
        format!("{}/note", self.account_href())
    }

    /// Target for assigning/unassigning apps (`verb` is `assign` / `unassign`).
    pub fn assignment_action(&self, application_id: &str, verb: &str) -> String {
        format!(
            "{}/applications/{application_id}/{verb}",
            self.account_href()
        )
    }
}

/// Result screen of an admin password reissue (shows the one-time generated password; ADR-0009 §5).
/// Used from both the member list (HOME users) and tenant management (child tenant admins).
#[derive(Template)]
#[template(path = "console/password_reset_result.html")]
pub struct PasswordResetResult<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    /// Display of the target (email address etc.).
    pub subject: &'a str,
    /// One-time link to hand to the person (ADR-0062).
    pub setup_url: &'a str,
    pub setup_expires_at: &'a str,
    pub back_href: &'a str,
    /// Message key of the back link.
    pub back_label_key: &'a str,
}

/// Guest invitation form (`GET/POST /{tenant_id}/admin/invitations`, ADR-0009 §3).
#[derive(Template)]
#[template(path = "console/invitation_form.html")]
pub struct InvitationForm<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    /// The entered invitee (email address or internal ID). Returned on failure so it need not be retyped.
    pub invitee: &'a str,
}

/// Guest invitation result (on success of `POST /{tenant_id}/admin/invitations`). Shows the invitation token only once.
#[derive(Template)]
#[template(path = "console/invitation_created.html")]
pub struct InvitationCreated<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub token: &'a str,
    pub expires_at: &'a str,
    /// Whether the invitation email (accept link) could be sent (MT17). If false, prompts manual delivery of the token.
    pub email_sent: bool,
    /// Only when invited by email address (not shown when invited by internal ID; task #591).
    pub invitee_email: Option<&'a str>,
}

/// Password reset request screen (`GET/POST /{tenant_id}/forgot-password`; MT18). Logged-out route.
/// After accepting a request, the same completion text is shown whether or not the account exists (prevents enumeration).
#[derive(Template)]
#[template(path = "forgot_password.html")]
pub struct ForgotPassword<'a> {
    pub messages: &'a Messages,
    /// Completion display after the request is accepted.
    pub accepted: bool,
    pub error_key: Option<&'a str>,
}

/// Password reset screen (`GET/POST /{tenant_id}/password-reset?token=...`; MT18).
/// Opened from the link in the reset email.
#[derive(Template)]
#[template(path = "password_reset.html")]
pub struct PasswordReset<'a> {
    pub messages: &'a Messages,
    pub tenant_prefix: &'a str,
    pub show_form: bool,
    pub token: &'a str,
    pub success: bool,
    pub error_key: Option<&'a str>,
}

/// Invitation acceptance screen (`GET/POST /{tenant_id}/invitations/accept`; MT17). Opened by the invitee from
/// the link in the invitation email. Not placed in the shared (admin console) layout.
#[derive(Template)]
#[template(path = "invitation_accept.html")]
pub struct InvitationAccept<'a> {
    pub messages: &'a Messages,
    /// Whether to show the acceptance form (true only when signed in via SSO).
    pub show_form: bool,
    pub token: &'a str,
    pub csrf: &'a str,
    /// Whether acceptance succeeded (shows the success screen).
    pub success: bool,
    pub error_key: Option<&'a str>,
}

/// Email verification screen (`GET/POST /{tenant_id}/verify-email?token=...`; SEC6b). Opened from the link in
/// the self-registration confirmation email. GET shows a confirm button (POST consumes the token) so that
/// link prefetching does not consume the token. Logged-out route (no SSO needed).
#[derive(Template)]
#[template(path = "verify_email.html")]
pub struct VerifyEmail<'a> {
    pub messages: &'a Messages,
    /// Whether to show the confirmation form (POST button) (true when there is a token).
    pub show_form: bool,
    pub token: &'a str,
    /// Whether verification succeeded (shows the success screen).
    pub success: bool,
    pub error_key: Option<&'a str>,
}
