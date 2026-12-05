//! The two kinds of client and what differs between their screens.

use super::*;

/// Registration lineage (ADR-0038). **Rows of the same `clients` table are routed to two screens by purpose.**
///
/// Integrations go in the `/admin/clients` list and single-item screen; service accounts go in the account list
/// (`/admin/accounts?kind=service_account`) and the `/admin/service-accounts/{client_id}` screen
/// (ADR-0065). Edit, secret reissue, delete and permission paths share `/admin/clients/{client_id}/*`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientKind {
    /// Integration (OIDC RP). Has `authorization_code`.
    RelyingParty,
    /// Service account (a machine principal). Has `client_credentials`.
    ServiceAccount,
}

impl ClientKind {
    pub(super) fn usage(self) -> &'static str {
        match self {
            Self::RelyingParty => client_usage::USER_LOGIN,
            Self::ServiceAccount => client_usage::SYSTEM,
        }
    }

    pub(super) fn new_key(self) -> &'static str {
        match self {
            Self::RelyingParty => "admin-clients-new",
            Self::ServiceAccount => "admin-service-accounts-new",
        }
    }

    /// Which lineage a registered client belongs to. The presence of `client_credentials` alone decides it.
    pub(super) fn of(client: &ClientView) -> Self {
        if is_system_client(client) {
            Self::ServiceAccount
        } else {
            Self::RelyingParty
        }
    }

    /// Reverse lookup from the purpose string (the form's hidden value). Unknown values fall back to integration.
    pub(super) fn from_usage(usage: &str) -> Self {
        if usage == client_usage::SYSTEM {
            Self::ServiceAccount
        } else {
            Self::RelyingParty
        }
    }

    /// The new registration screen (also the form's submit target).
    pub(super) fn new_href(self, tenant: &WebTenant) -> String {
        match self {
            Self::RelyingParty => format!("{}{CLIENTS_SEGMENT}/new", tenant.prefix()),
            Self::ServiceAccount => format!("{}/admin/service-accounts/new", tenant.prefix()),
        }
    }

    /// The list to return to. Service accounts are listed in the account list (ADR-0065).
    pub(super) fn list_href(self, tenant: &WebTenant) -> String {
        match self {
            Self::RelyingParty => format!("{}{CLIENTS_SEGMENT}", tenant.prefix()),
            Self::ServiceAccount => {
                format!("{}/admin/accounts?kind=service_account", tenant.prefix())
            }
        }
    }
}
