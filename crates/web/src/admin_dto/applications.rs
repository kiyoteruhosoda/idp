//! Views of applications: bindings, candidates, assignments and current users.

use super::*;

/// Public representation of an app (response element of `GET /admin/applications`; ADR-0054).
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationView {
    pub id: String,
    pub display_name: String,
    /// `ACTIVE` / `DISABLED`.
    pub status: String,
    /// `EVERYONE` / `INDIVIDUAL`.
    pub assignment_mode: String,
    #[serde(default)]
    pub bindings: Vec<ApplicationBindingView>,
    #[serde(default)]
    pub assigned_count: i64,
    /// Codes for this app are issued only on registered devices or app approval (ADR-0083). Old apis don't return it.
    #[serde(default)]
    pub registered_device_required: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl ApplicationView {
    /// Whether it is usable (a predicate so templates don't compare status strings).
    pub fn is_active(&self) -> bool {
        self.status == "ACTIVE"
    }

    /// Whether only assigned users can use it.
    pub fn is_individual(&self) -> bool {
        self.assignment_mode == "INDIVIDUAL"
    }

    /// Whether it has login bindings (OIDC, SAML). ⚠ Removing them takes that integration outside the decision (anyone can get in)
    /// (a consequence of ADR-0054), so warn before removing.
    pub fn has_login_binding(&self) -> bool {
        self.bindings
            .iter()
            .any(|b| b.kind == "oidc" || b.kind == "saml")
    }

    /// ⚠ **The state where nobody can get in** ("individual" with an empty roster).
    /// Mixing it up with "everyone" cuts everyone off, so it is highlighted in the list.
    pub fn admits_nobody(&self) -> bool {
        self.is_active() && self.is_individual() && self.assigned_count == 0
    }
}

/// Translation key for the binding kind's display name (so templates don't compare kind strings).
/// Unknown kinds are shown as spelled (screens don't break even with a new api and an old web).
pub fn binding_kind_label_key(kind: &str) -> &str {
    match kind {
        "oidc" => "admin-applications-kind-oidc",
        "saml" => "admin-applications-kind-saml",
        "service_account" => "admin-applications-kind-service-account",
        "resource" => "admin-applications-kind-resource",
        other => other,
    }
}

/// Public representation of one binding (ADR-0059).
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationBindingView {
    pub id: String,
    /// `oidc` / `saml` / `service_account` / `resource`.
    pub kind: String,
    /// `client_id` for login and service accounts, `entity_id` for SAML, and
    /// `resource_uri` for audiences. `None` if the counterpart is gone.
    #[serde(default)]
    pub identifier: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
}

impl ApplicationBindingView {
    /// Translation key for the kind's display name (so templates don't compare kind strings).
    /// Unknown kinds are shown as spelled (screens don't break even with a new api and an old web).
    pub fn kind_label_key(&self) -> &str {
        binding_kind_label_key(&self.kind)
    }

    /// Whether it is a service account binding (shows the server icon).
    pub fn is_service_account(&self) -> bool {
        self.kind == "service_account"
    }
}

/// Response with binding candidates (`GET /admin/applications/{id}/binding-candidates`; ADR-0067).
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationBindingCandidateListView {
    #[serde(default)]
    pub candidates: Vec<ApplicationBindingCandidateView>,
}

/// One binding candidate.
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationBindingCandidateView {
    /// `oidc` / `saml` / `service_account` / `resource`.
    pub kind: String,
    /// Value sent when binding (`client_id`, the SP's internal ID, the audience URI).
    pub reference: String,
    /// Value humans tell apart (`client_id`, `entity_id`, the audience URI).
    pub identifier: String,
    pub display_name: String,
    /// The app that currently has this counterpart as a binding.
    #[serde(default)]
    pub application_id: Option<String>,
    #[serde(default)]
    pub application_name: Option<String>,
}

impl ApplicationBindingCandidateView {
    /// The choice value (`<kind>:<counterpart>`). Kinds contain no `:`, so splitting at the first `:` restores it
    /// (audience URIs and SAML entityIDs contain `:`, but only on the counterpart side).
    pub fn choice_value(&self) -> String {
        format!("{}:{}", self.kind, self.reference)
    }

    /// Translation key for the kind's display name.
    pub fn kind_label_key(&self) -> &str {
        binding_kind_label_key(&self.kind)
    }
}

/// Turns a choice value ([`ApplicationBindingCandidateView::choice_value`]) back into kind and counterpart.
/// `None` if the shape doesn't match.
pub fn parse_binding_choice(value: &str) -> Option<(&str, &str)> {
    let (kind, reference) = value.trim().split_once(':')?;
    let reference = reference.trim();
    if kind.is_empty() || reference.is_empty() {
        return None;
    }
    Some((kind, reference))
}

/// Candidates grouped by kind (one `<optgroup>` on screen).
#[derive(Debug, Clone)]
pub struct BindingCandidateGroup {
    /// Translation key for the kind's display name.
    pub label_key: &'static str,
    pub candidates: Vec<ApplicationBindingCandidateView>,
}

/// Groups candidates in kind order (login OIDC, SAML, service account, audience). Empty kinds are omitted.
/// Unknown kinds (new api, old web) are discarded -- even if chosen, this web wouldn't know how to send them.
pub fn group_binding_candidates(
    candidates: Vec<ApplicationBindingCandidateView>,
) -> Vec<BindingCandidateGroup> {
    const KINDS: [(&str, &str); 4] = [
        ("oidc", "admin-applications-kind-oidc"),
        ("saml", "admin-applications-kind-saml"),
        ("service_account", "admin-applications-kind-service-account"),
        ("resource", "admin-applications-kind-resource"),
    ];
    KINDS
        .into_iter()
        .filter_map(|(kind, label_key)| {
            let members: Vec<_> = candidates
                .iter()
                .filter(|c| c.kind == kind)
                .cloned()
                .collect();
            (!members.is_empty()).then_some(BindingCandidateGroup {
                label_key,
                candidates: members,
            })
        })
        .collect()
}

/// App list response.
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationListView {
    pub applications: Vec<ApplicationView>,
    /// `record_only` / `enforce`.
    #[serde(default)]
    pub enforcement: String,
}

impl ApplicationListView {
    /// Whether the decision has not yet reached the point of refusing (= assignments not in effect).
    pub fn is_record_only(&self) -> bool {
        self.enforcement != "enforce"
    }
}

/// App detail response (one list item + roster).
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationDetailView {
    #[serde(flatten)]
    pub application: ApplicationView,
    #[serde(default)]
    pub assigned: Vec<ApplicationAssignmentView>,
    /// Assigned service accounts (ADR-0059). Old apis don't return it, so it defaults to empty.
    #[serde(default)]
    pub assigned_service_accounts: Vec<ApplicationServiceAccountAssignmentView>,
    /// `record_only` / `enforce`.
    #[serde(default)]
    pub enforcement: String,
}

impl ApplicationDetailView {
    /// Whether the decision has not yet reached the point of refusing (= assignments not in effect).
    pub fn is_record_only(&self) -> bool {
        self.enforcement != "enforce"
    }
}

/// One assigned user row.
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationAssignmentView {
    pub user_id: String,
    pub sub: String,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Status of the user account itself (`ACTIVE` / `DISABLED` / `LOCKED`).
    pub status: String,
    pub assigned_at: String,
}

impl ApplicationAssignmentView {
    /// Whether the user account itself is stopped. ⚠ The assignment remains, so the roster shows it separately.
    pub fn is_user_active(&self) -> bool {
        self.status == "ACTIVE"
    }
}

/// One assigned service account row.
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationServiceAccountAssignmentView {
    pub client_id: String,
    pub app_name: String,
    /// Client status (`ACTIVE` / `DISABLED` / `DELETED`).
    pub status: String,
    pub assigned_at: String,
}

impl ApplicationServiceAccountAssignmentView {
    /// Whether the client is running. ⚠ The assignment remains, so the list shows it separately.
    pub fn is_client_active(&self) -> bool {
        self.status == "ACTIVE"
    }
}

/// Response with "people who can get in now" (the copy source before switching from "everyone" to "individual").
#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationCurrentUsersView {
    #[serde(default)]
    pub users: Vec<ApplicationCurrentUserView>,
    #[serde(default)]
    pub total: i64,
    /// ⚠ If true, "not everyone could be listed". The screen says exactly that.
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApplicationCurrentUserView {
    pub user_id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}
