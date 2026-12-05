//! Console pages for clients, external IdPs, login identifiers, applications, keys and tenants.

use super::*;

/// Input values of the client registration/edit form (used for both new and redisplay). Fed as is into the
/// template's re-entry fields. `redirect_uris` is one URI per line; `scopes` is a raw space-separated string.
pub struct ClientFormValues {
    pub app_name: String,
    pub client_type: String,
    pub redirect_uris: String,
    pub scopes: String,
    pub client_status: String,
    /// The client's usage (one of `client_usage`). The screen asks for this first and switches the following
    /// fields. The api has no such value; it expresses the same thing with two values: whether there are
    /// `redirect_uris` and whether `client_credentials` is allowed (ADR-0032).
    pub usage: String,
    /// Client authentication method (G3). Selectable only for confidential; public is always `none`.
    pub token_endpoint_auth_method: String,
    /// Verification keys for `private_key_jwt` (JWK Set JSON; ADR-0030). Contains only public keys, so
    /// showing the current value in the edit form is fine (needed to check during rotation).
    pub jwks: String,
    /// Admin note (ADR-0065). Rendered **only when registering a new service account**. Connected apps are not
    /// accounts and have no note; notes after registration are written on the single-item screen.
    pub note: String,
}

/// The client's usage. A console input unit, not part of the api's model (ADR-0032).
///
/// "Has a redirect_uri" and "allows `client_credentials`" are two independent values, but what admins actually
/// want to decide is one thing: "what is this client for". Exposing the two values yields clients with both
/// empty that can do nothing, or registrations with fabricated URIs that are never used from a browser.
pub mod client_usage {
    /// Signs users in via a browser (authorization_code).
    pub const USER_LOGIN: &str = "user_login";
    /// A system calls the API (client_credentials). No user is present, so no redirect_uri.
    pub const SYSTEM: &str = "system";
}

impl ClientFormValues {
    /// Whether this scope is selected (the template's checked state).
    ///
    /// Matches against the split space-separated stored form. No substring match, because `profile`
    /// would match a future value like `profile_extended`, making an unselected field
    /// appear selected.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.split_whitespace().any(|s| s == scope)
    }

    /// Initial values of the new registration form (confidential, PKCE required, openid scope).
    ///
    /// The default authentication method is `private_key_jwt`. A shared secret is stored on the IdP side, placed in
    /// the client's config file, and travels over the network on every request (ADR-0030). **The default is
    /// the value set when the chooser did not think about it**, so keep it on the safe side.
    pub fn default_new() -> Self {
        Self {
            app_name: String::new(),
            client_type: "confidential".to_string(),
            redirect_uris: String::new(),
            scopes: "openid".to_string(),
            client_status: "ACTIVE".to_string(),
            usage: client_usage::USER_LOGIN.to_string(),
            token_endpoint_auth_method: "private_key_jwt".to_string(),
            jwks: String::new(),
            note: String::new(),
        }
    }

    /// Builds the edit form's initial values from an existing client (URIs newline-separated, scopes space-separated).
    pub fn from_client(c: &ClientView) -> Self {
        Self {
            app_name: c.app_name.clone(),
            client_type: c.client_type.clone(),
            redirect_uris: c.redirect_uris.join("\n"),
            scopes: c.scopes.join(" "),
            client_status: c.client_status.clone(),
            // The true source of the usage is the registration returned by the api (G4). The form shows a copy of it.
            usage: usage_from_registration(&c.grant_types, &c.redirect_uris),
            token_endpoint_auth_method: c.token_endpoint_auth_method.clone(),
            jwks: c.jwks.clone().unwrap_or_default(),
            note: String::new(),
        }
    }
}

/// Decides the on-screen usage from the registered content.
///
/// System means "has `client_credentials` and has no redirect_uri".
/// Not deciding by `client_credentials` alone **leans registrations not expressible as a usage toward keeping URIs**.
/// The "both" shape (`authorization_code` + `client_credentials` + redirect_uri) cannot be created because the api
/// rejects it on both create and update (ADR-0032 Revised), but if it existed (e.g. via direct DB edits),
/// reading it as system would let it be saved with the redirect_uri field hidden, silently erasing all
/// registered redirect targets not even shown (= running logins stop with `unauthorized_client`).
/// With this reading, saving merely gets refused by the api with `api-client-usage-conflict`.
pub(super) fn usage_from_registration(grant_types: &[String], redirect_uris: &[String]) -> String {
    if grant_types.iter().any(|g| g == "client_credentials") && redirect_uris.is_empty() {
        client_usage::SYSTEM
    } else {
        client_usage::USER_LOGIN
    }
    .to_string()
}

/// External IdP list (`GET /{tenant_id}/admin/external-idps`; AP16; the API is AP10).
///
/// **The registration form is not on this screen.** The fields required differ completely by protocol (OIDC / SAML),
/// and putting both in one form makes "what am I registering now" unreadable. The entry point asks for the
/// protocol, and from then on only that protocol's screen is shown (same shape as ADR-0038 splitting registration by usage).
#[derive(Template)]
#[template(path = "console/external_idps.html")]
pub struct ExternalIdpsConsole<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    pub providers: &'a [crate::admin_dto::ExternalIdpView],
    pub saved: bool,
    pub deleted: bool,
    pub error_key: Option<&'a str>,
}

/// Choosing the protocol to register (`GET /{tenant_id}/admin/external-idps/new`).
///
/// This is the registration entry point. OIDC and SAML are not "different settings of the same thing": what is
/// received from the counterpart and how authenticity is checked differ, so this is decided first.
#[derive(Template)]
#[template(path = "console/external_idp_choose.html")]
pub struct ExternalIdpProtocolChoice<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
}

/// External IdP registration/edit form (`GET /{tenant_id}/admin/external-idps/new/{protocol}` and
/// `GET /{tenant_id}/admin/external-idps/{id}/edit`).
///
/// **The protocol is decided before entering the screen.** For new ones the URL decides, for edits the registered
/// value, so there is no choice in the form (the api also rejects changing the protocol after registration).
#[derive(Template)]
#[template(path = "console/external_idp_form.html")]
pub struct ExternalIdpFormPage<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    /// id of the edit target (`None` means new registration).
    pub editing: Option<&'a str>,
    /// Initial form values (the target's current values when editing, defaults when new).
    pub values: &'a ExternalIdpFormValues,
    /// Whether initial values were just filled in by metadata import (AP12).
    pub imported: bool,
    pub error_key: Option<&'a str>,
}

/// Values of the external IdP settings form (round-tripped). Variable-length values (`scopes`, SAML certificates)
/// are held as one string (scopes space-separated, certificates separated by blank lines).
///
/// **Fields used vary by protocol, but there is one struct.** Splitting into OIDC and SAML structs would not
/// change the shape of the values the screen carries (the protocol is fixed before the screen, so no mix-up
/// occurs). The api (`ExternalIdpConfig`) is the single source for judging valid combinations.
#[derive(Debug, Clone)]
pub struct ExternalIdpFormValues {
    pub provider_code: String,
    pub display_name: String,
    /// `oidc` / `saml`. Cannot be changed after registration (the api rejects it, because existing links would
    /// keep pointing at identifiers of another protocol).
    pub protocol: String,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub client_id: String,
    /// The api does not return secrets, so no value is held. Only **whether it is set** is passed to the screen;
    /// a blank field on edit means "unchanged" (interpreting blank as delete would break the link merely
    /// by fixing another field).
    pub has_client_secret: bool,
    pub scopes: String,
    /// SAML: the IdP's `SingleSignOnService` URL.
    pub saml_sso_url: String,
    /// SAML: certificates for signature verification. Several can be written separated by blank lines (during rotation old and new are both valid).
    pub saml_certificates: String,
    pub saml_name_id_format: String,
    pub enabled: bool,
    pub allow_auto_link: bool,
}

/// Scopes chosen via checkboxes. `openid` is always required to get an ID Token (cannot be removed), so it is
/// not included -- listing an unchoosable item as a choice makes it look removable.
///
/// **Adding here alone does not add a choice.** The checkbox `name` (`scope_*`) is written directly in
/// `console/external_idp_form.html`, and building the submitted value in
/// `handlers::admin_external_idps_console::selected_scopes`. Adding to only one
/// removes the scope from the free-text field without a checkbox, so it is **silently dropped on every
/// save**. When adding, align all 3 places.
pub const EXTERNAL_IDP_OPTIONAL_SCOPES: [&str; 2] = ["profile", "email"];

impl ExternalIdpFormValues {
    pub fn is_saml(&self) -> bool {
        self.protocol == "saml"
    }

    /// Whether this scope is selected (the template's checked state). Matches against the split
    /// space-separated stored form. No substring match, because `email` would match the counterpart's
    /// values like `email_verified`, making an unselected field appear selected.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.split_whitespace().any(|s| s == scope)
    }

    /// Scopes not in the checkboxes (space-separated).
    ///
    /// **Scopes requested from an external IdP are defined by the counterpart**, so choices must not be closed to fixed
    /// values (there are counterpart-specific values like `groups`, `User.Read`). The two common ones are
    /// checkboxes; the rest go in this field. `openid` is always added, so it is not shown here.
    pub fn extra_scopes(&self) -> String {
        self.scopes
            .split_whitespace()
            .filter(|s| *s != "openid" && !EXTERNAL_IDP_OPTIONAL_SCOPES.contains(s))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl Default for ExternalIdpFormValues {
    fn default() -> Self {
        Self {
            provider_code: String::new(),
            display_name: String::new(),
            protocol: "oidc".to_string(),
            issuer: String::new(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            jwks_uri: String::new(),
            client_id: String::new(),
            has_client_secret: false,
            // Minimal OIDC configuration. Same as the api defaults.
            scopes: "openid profile email".to_string(),
            saml_sso_url: String::new(),
            saml_certificates: String::new(),
            saml_name_id_format: String::new(),
            enabled: true,
            // Auto-linking is OFF by default (it lets a verified-email match alone enter an existing account).
            allow_auto_link: false,
        }
    }
}

/// Login identifier management screen (`GET /{tenant_id}/admin/users/{user_id}/login-identifiers`; AP16; the API is AP8).
#[derive(Template)]
#[template(path = "console/login_identifiers.html")]
pub struct LoginIdentifiersConsole<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    pub user_id: &'a str,
    pub identifiers: &'a [LoginIdentifierRow<'a>],
    pub type_options: &'a [LoginIdentifierTypeOption<'a>],
    pub error_key: Option<&'a str>,
    pub notice_key: Option<&'a str>,
}

/// One list row. The kind's translated label is resolved by the handler (templates do not build translation keys).
pub struct LoginIdentifierRow<'a> {
    /// Registry row id. `None` is the primary identifier (synthetic row), which has no per-identifier operations.
    pub id: Option<&'a str>,
    /// Kind code (`email` etc.). Held separately from the label so the promote-to-primary-email button is shown
    /// **only on email-type rows**. Deciding by the label would make the button vanish when the language changes.
    pub identifier_type: &'a str,
    pub type_label: String,
    pub display_value: &'a str,
    pub normalized_value: &'a str,
    pub is_active: bool,
    pub is_primary: bool,
    /// Whether this is the primary email address row (ADR-0050). Like the primary identifier, not subject to individual operations.
    pub is_primary_email: bool,
}

/// Choices of the kind dropdown in the add form.
pub struct LoginIdentifierTypeOption<'a> {
    pub code: &'a str,
    pub label: String,
}

/// Authorization response page for `response_mode=form_post` (G12). Passes the authorization code to the RP in the
/// form body instead of the URL. Rendering decisions are consolidated in [`crate::authorization_response`].
#[derive(Template)]
#[template(path = "authorization_post.html")]
pub struct AuthorizationPost<'a> {
    pub messages: &'a Messages,
    /// Form target (`redirect_uri`; it carries no authorization response parameters).
    pub action: &'a str,
    /// Hidden fields (`code` / `state`, or an error). Values are auto-escaped by the template.
    pub fields: &'a [(String, String)],
}

/// Client list (`GET /{tenant_id}/admin/clients`).
#[derive(Template)]
#[template(path = "console/clients_list.html")]
pub struct ClientsList<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    /// List heading. The same template serves connected apps (OIDC) and service accounts (ADR-0038).
    pub title: String,
    /// Text and target of the "New" button. The usage is decided at this entry.
    pub new_label: String,
    pub new_href: String,
    /// Text when there are none. "Nothing registered yet" means different things per family.
    pub none_label: String,
    /// Clients on the current page (paging introduced in G7; not all of them).
    pub clients: &'a [ClientView],
    /// Total count before paging. Used for the "N total" display.
    pub total: i64,
    /// Pager prev/next links (with query strings already built). `None` when not applicable.
    pub prev_href: Option<String>,
    pub next_href: Option<String>,
}

/// Client registration/edit form (`is_new` switches new/edit).
#[derive(Template)]
#[template(path = "console/client_form.html")]
pub struct ClientForm<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
    pub heading: &'a str,
    pub action: &'a str,
    pub is_new: bool,
    pub values: &'a ClientFormValues,
    /// The list to return to (since ADR-0038 split the client list per family, it cannot be fixed).
    pub list_href: String,
}

/// Client detail (`GET /{tenant_id}/admin/clients/{id}`).
#[derive(Template)]
#[template(path = "console/client_detail.html")]
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub struct ClientDetail<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub client: &'a ClientView,
    pub csrf: &'a str,
    /// Admin permission codes this client currently holds (ADR-0037).
    pub permission_codes: &'a [String],
    /// Permission codes grantable now (codes grantable to clients minus those held).
    pub grantable_permissions: &'a [String],
    /// Whether grantable codes could not be fetched from the api. When `true` no choices can be shown,
    /// so say it is a fetch failure rather than letting it be mistaken for "no candidates".
    pub permissions_load_failed: bool,
    /// Whether to show the admin permissions section. Shown **only for system clients (able to use `client_credentials`)
    /// or when permissions are already held**. Granting to a browser-login client is useless since it has
    /// no way to obtain an admin token, so it would show operations that have no effect (ADR-0037).
    pub shows_permissions: bool,
    /// Whether to show the grant form. true **only for system clients**. Separated from revocation (`shows_permissions`)
    /// to prevent newly adding ineffective permissions to a browser-login client that merely has
    /// leftover permissions (ADR-0037).
    pub shows_grant_form: bool,
    pub error_key: Option<&'a str>,
    /// The list to return to (ADR-0038). Returns to the family's list determined by the registration.
    pub list_href: String,
    /// Whether to show audience (`aud`) guidance. **Only for system clients.** Which audience's tokens may be
    /// taken is decided by the "users" of the app claiming that audience (ADR-0059 decision 6).
    pub shows_resources: bool,
}

/// Secret display screen (right after creation/reissue; if `secret` is `None`, it is public with no secret).
#[derive(Template)]
#[template(path = "console/client_secret.html")]
pub struct ClientSecret<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub heading: &'a str,
    pub client_id: &'a str,
    pub secret: Option<&'a str>,
    /// The list to return to (ADR-0038).
    pub list_href: String,
}

/// App list and registration screen (`GET /{tenant_id}/admin/applications`; ADR-0054).
#[derive(Template)]
#[template(path = "console/applications.html")]
pub struct ApplicationsList<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub applications: &'a [ApplicationView],
    /// Whether the check is still "record only". ⚠ **If true, assignments are not refusing anyone yet.**
    /// Without showing this, whoever curated the roster assumes "it is already in effect".
    pub record_only: bool,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
}

/// Screen for one app (`GET /{tenant_id}/admin/applications/{id}`; ADR-0054).
#[derive(Template)]
#[template(path = "console/application_detail.html")]
pub struct ApplicationDetail<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub application: &'a ApplicationView,
    pub assigned: &'a [ApplicationAssignmentView],
    /// Assigned service accounts (ADR-0059). Listed with their kind in the same list as people.
    pub assigned_service_accounts: &'a [ApplicationServiceAccountAssignmentView],
    /// For "everyone": **the people currently signing in** (can be copied into the roster as is).
    /// Empty for "individual".
    pub current_users: &'a [ApplicationCurrentUserView],
    /// Whether "people currently signing in" was cut off at the limit. ⚠ If true, the screen says so.
    pub current_users_truncated: bool,
    pub current_users_total: i64,
    /// Identity candidates grouped by kind (ADR-0067). Counterparts are chosen from here rather than typing IDs.
    pub candidate_groups: &'a [BindingCandidateGroup],
    /// Whether candidates could not be read (the screen still renders and says so instead of the binding field).
    pub candidates_unavailable: bool,
    /// Confirmation when the chosen counterpart is another app's identity ("move from X").
    pub pending_move: Option<&'a ApplicationBindingCandidateView>,
    /// Summary of what "Delete this app" detaches (counts of identities and users; same as the api's delete
    /// behaviour -- detach both, then delete).
    pub delete_summary: &'a str,
    pub record_only: bool,
    pub csrf: &'a str,
    pub error: Option<&'a str>,
}

/// Protected resources (audiences in `aud`) list/management screen (`GET /{tenant_id}/admin/resources`; ADR-0042).
#[derive(Template)]
#[template(path = "console/resources.html")]
pub struct ResourcesList<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub resources: &'a [ResourceView],
    pub csrf: &'a str,
    pub error: Option<&'a str>,
}

/// Signing key list/management screen (`GET /{tenant_id}/admin/signing-keys`, K1).
#[derive(Template)]
#[template(path = "console/signing_keys.html")]
pub struct SigningKeysList<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub keys: &'a [SigningKeyView],
    pub csrf: &'a str,
    pub error: Option<&'a str>,
}

/// Tenant list/registration screen for root admins (`GET /{tenant_id}/admin/tenants`).
#[derive(Template)]
#[template(path = "console/tenants.html")]
pub struct TenantsConsole<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    /// Child tenants on the current page (paging introduced in G7; not all of them).
    pub tenants: &'a [TenantView],
    /// Total count before paging. Used for the "N total" display.
    pub total: i64,
    pub csrf: &'a str,
    pub error_key: Option<&'a str>,
    /// Update completion notice (shows a success banner when returning via Post/Redirect/Get; MT23).
    pub saved: bool,
    /// Pager prev/next links (with query strings already built). `None` when not applicable.
    pub prev_href: Option<String>,
    pub next_href: Option<String>,
}

/// Tenant switch screen (`GET /{tenant_id}/admin/switch-tenant`). Lists tenants where the logged-in user has an
/// `ACTIVE` membership and navigates to the target tenant's admin console. SSO is shared per host,
/// so no re-login is needed (ADR-0009 §8).
#[derive(Template)]
#[template(path = "console/switch_tenant.html")]
pub struct SwitchTenant<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    /// Switchable tenants.
    pub tenants: &'a [assay_contracts::auth::AccountTenantSummary],
    /// Internal ID of the currently open tenant (used to highlight the current location).
    pub current_tenant_id: &'a str,
    /// Whether fetching the list from the api failed (a caution is shown on failure).
    pub load_failed: bool,
}

/// Tenant creation result (on success of `POST /{tenant_id}/admin/tenants`).
#[derive(Template)]
#[template(path = "console/tenant_created.html")]
pub struct TenantCreated<'a> {
    pub messages: &'a Messages,
    pub tenant: &'a str,
    pub admin: Admin<'a>,
    pub created: &'a TenantCreatedView,
}
