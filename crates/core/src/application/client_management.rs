//! Client (RP) registration and management use case (design spec §9.3, Progress A1).
//!
//! Only tenant admins (`idp.tenant.admin`; `idp.system.admin` accepted as an alternative) run it. `client_id` is assigned automatically; `client_secret` is issued
//! for confidential clients and **the plaintext is returned only the first time (and on reissue)**. The DB stores only an argon2 hash
//! (reusing the existing `PasswordHasher`). Every change is recorded in `audit_log`.
//!
//! Redirect URIs support exact matching and multiple registrations; fragments and wildcards are forbidden (§2.3).
//! `Clients.scopes`, used for the subset check of requested scopes, is limited to the set of supported OIDC scopes.

use crate::application::admin_request::AdminRequest;
use crate::application::audit::{AuditService, RequestContext};
use crate::domain::account::AccountRef;
use crate::domain::account_note::normalize_account_note;
use crate::domain::admin_actor::AdminActor;
use crate::domain::application::{
    Application, ApplicationAssignment, ApplicationBinding, BindingTarget,
};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::client::Client;
use crate::domain::client_jwks::{parse_registration_jwks, ClientJwks};
use crate::domain::clock::Clock;
use crate::domain::error::DomainError;
use crate::domain::id_generator::IdGenerator;
use crate::domain::message::MessageKey;
use crate::domain::outbound_uri::is_internal_destination;
use crate::domain::paging::{PageRequest, PagedResult};
use crate::domain::password::PasswordHasher;
use crate::domain::repositories::{AccountNoteRepository, ApplicationRepository, ClientRepository};
use crate::domain::tenant_context::TenantContext;
use crate::domain::values::{
    ApplicationStatus, AssignmentMode, ClientStatus, ClientType, GrantType, Scope,
    TokenEndpointAuthMethod,
};
use std::sync::Arc;

mod validation;

use validation::*;

/// Byte length of an issued client_id (twice as many characters in lowercase hex).
const CLIENT_ID_BYTES: usize = 16;
/// Byte length of an issued client_secret (256 bits).
const CLIENT_SECRET_BYTES: usize = 32;
/// Default number of items per page of the client list (G7).
pub const DEFAULT_PAGE_LIMIT: i64 = 50;
/// Maximum number of items per page of the client list (prevents oversized fetches).
pub const MAX_PAGE_LIMIT: i64 = 200;

#[derive(Debug, Clone)]
pub struct RegisterClientCommand {
    pub app_name: String,
    pub client_type: ClientType,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    /// Defaults to true when omitted. Public clients require PKCE, so false is coerced to true.
    /// Whether server-to-server (M2M) integration may use the `client_credentials` grant (G4. default false).
    /// Public clients can't keep credentials secret, so it stays disabled even if requested.
    pub allow_client_credentials: bool,
    /// Client authentication method for confidential clients (G3). `None` means the default `private_key_jwt`
    /// (ADR-0036). However, a request with `jwks` also `None` would be "a client with no means of authentication",
    /// so it is stopped with a 400 instead of falling back to the default. Not applied to public clients (always `none`).
    pub token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
    /// Verification keys for `private_key_jwt` (JWK Set JSON. ADR-0030). Required when choosing that method,
    /// and cannot be specified with other methods.
    pub jwks: Option<String>,
    /// Redirect destinations after RP-initiated logout (optional). F4.
    pub post_logout_redirect_uris: Vec<String>,
    /// front-channel logout URI (optional). F4.
    pub frontchannel_logout_uri: Option<String>,
    /// back-channel logout URI (optional). F4.
    pub backchannel_logout_uri: Option<String>,
    /// Admin note (optional. ADR-0065). ⚠ **Only service accounts can have one** ——a note is the account's
    /// history, not a setting of the integration. Empty (whitespace only) means no note.
    pub note: Option<String>,
}

/// Partial update command. Fields that are `None` are not changed.
#[derive(Debug, Clone, Default)]
pub struct UpdateClientCommand {
    pub app_name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub scopes: Option<Vec<String>>,
    pub status: Option<ClientStatus>,
    /// Redirect destinations after RP-initiated logout (`Some(vec![])` deletes). F4.
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// front-channel logout URI (`Some(None)` deletes). F4.
    pub frontchannel_logout_uri: Option<Option<String>>,
    /// back-channel logout URI (`Some(None)` deletes). F4.
    pub backchannel_logout_uri: Option<Option<String>>,
    /// Allowing the `client_credentials` grant (G4). Not applied to public clients.
    pub allow_client_credentials: Option<bool>,
    /// Change of client authentication method (G3). Confidential clients only.
    pub token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
    /// Replacement of the `private_key_jwt` verification keys (ADR-0030). Key rotation is done by listing
    /// old and new in this set.
    pub jwks: Option<String>,
}

/// Registration result. `client_secret` is returned in plaintext only for confidential clients (only the hash is stored).
pub struct RegisteredClient {
    pub client: Client,
    pub client_secret: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientManagementError {
    #[error("validation error: {0}")]
    Validation(MessageKey),
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(MessageKey),
    #[error("internal error: {0}")]
    Internal(String),
}

pub struct ClientManagementService {
    clients: Arc<dyn ClientRepository>,
    /// Used to open the registered RP as an application (ADR-0054).
    applications: Arc<dyn ApplicationRepository>,
    /// Writes the admin note at the same time as creating the service account (ADR-0065).
    notes: Arc<dyn AccountNoteRepository>,
    hasher: Arc<dyn PasswordHasher>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
}

impl ClientManagementService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        clients: Arc<dyn ClientRepository>,
        applications: Arc<dyn ApplicationRepository>,
        notes: Arc<dyn AccountNoteRepository>,
        hasher: Arc<dyn PasswordHasher>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGenerator>,
    ) -> Self {
        Self {
            clients,
            applications,
            notes,
            hasher,
            audit,
            clock,
            ids,
        }
    }

    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn register(
        &self,
        request: AdminRequest<'_>,
        cmd: RegisterClientCommand,
    ) -> Result<RegisteredClient, ClientManagementError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let app_name = validate_app_name(cmd.app_name)?;
        // Only system clients (no user) can register without a redirect_uri (ADR-0032). This exception exists so a
        // caller with no browser redirect destination isn't forced to make up a URL it never uses.
        let system_client =
            cmd.allow_client_credentials && cmd.client_type == ClientType::Confidential;
        let redirect_uris = validate_redirect_uris(&cmd.redirect_uris, system_client)?;
        validate_single_usage(system_client, &redirect_uris)?;
        let scopes = validate_scopes(&cmd.scopes)?;
        // Logout URIs go through the same checks as redirect URIs (SEC2).
        let post_logout_redirect_uris =
            validate_post_logout_redirect_uris(&cmd.post_logout_redirect_uris)?;
        let frontchannel_logout_uri =
            validate_frontchannel_logout_uri(cmd.frontchannel_logout_uri)?;
        let backchannel_logout_uri = validate_backchannel_logout_uri(cmd.backchannel_logout_uri)?;
        // The note is validated **before** creating the client (if too long, nothing is created; same as user creation. ADR-0063).
        let note = match cmd.note.as_deref() {
            Some(raw) => normalize_account_note(raw).map_err(ClientManagementError::Validation)?,
            None => None,
        };
        if note.is_some() && !system_client {
            return Err(ClientManagementError::Validation(MessageKey::new(
                "api-account-note-needs-service-account",
            )));
        }

        // Decide the authentication method and secret according to the client type.
        // public: no authentication, no secret. confidential: issue a secret + choose how it is presented (G3).
        // PKCE (S256) is required unconditionally by `/authorize` and `/token` regardless of type (there's no per-client
        // setting; SEC12 removed "settings that are never actually read").
        // `private_key_jwt` has no shared secret (ADR-0030). Not issuing a secret both avoids keeping an unused
        // secret in the DB and avoids the coexistence of "registered as private_key_jwt but a secret also
        // works".
        let (auth_method, secret_plain, secret_hash, jwks) = match cmd.client_type {
            ClientType::Public => {
                if cmd.jwks.is_some() {
                    return Err(ClientManagementError::Validation(MessageKey::new(
                        "api-client-jwks-not-applicable",
                    )));
                }
                (TokenEndpointAuthMethod::None, None, None, None)
            }
            ClientType::Confidential => {
                // A request with neither method nor verification keys would, with the default `private_key_jwt`, become a client
                // with no means of authentication. Returning only "verification keys required" here wouldn't explain the reason to a
                // caller who never wrote `private_key_jwt`, so the default is included in the response (ADR-0036).
                if cmd.token_endpoint_auth_method.is_none() && cmd.jwks.is_none() {
                    return Err(ClientManagementError::Validation(MessageKey::new(
                        "api-client-auth-method-unspecified",
                    )));
                }
                let method = validate_confidential_auth_method(cmd.token_endpoint_auth_method)?;
                let jwks = validate_jwks_for_method(method, cmd.jwks.as_deref())?;
                if method == TokenEndpointAuthMethod::PrivateKeyJwt {
                    (method, None, None, jwks)
                } else {
                    let plain = crate::domain::crypto::random_token(CLIENT_SECRET_BYTES);
                    let hash = self
                        .hasher
                        .hash(&plain)
                        .map_err(|e| ClientManagementError::Internal(e.to_string()))?;
                    (method, Some(plain), Some(hash), jwks)
                }
            }
        };

        let now = self.clock.now();
        let client = Client {
            id: self.ids.new_id(),
            tenant_id: tenant.tenant_id(),
            client_id: crate::domain::crypto::random_hex(CLIENT_ID_BYTES),
            client_secret_hash: secret_hash,
            client_type: cmd.client_type,
            client_status: ClientStatus::Active,
            app_name,
            // User login via the browser is Authorization Code Flow only (design spec §5).
            // `client_credentials` is an additional permission for M2M, accepted only for confidential clients (G4).
            grant_types: grant_types_for(
                cmd.client_type,
                cmd.allow_client_credentials,
                !redirect_uris.is_empty(),
            ),
            redirect_uris,
            response_types: vec!["code".to_string()],
            scopes,
            token_endpoint_auth_method: auth_method,
            jwks,
            post_logout_redirect_uris,
            frontchannel_logout_uri,
            backchannel_logout_uri,
            created_at: now,
            updated_at: now,
        };

        self.clients.create(&client).await.map_err(|e| match e {
            // The only DB unique constraint violation is a duplicate client_id within the tenant (no other unique keys).
            DomainError::Conflict(_) => {
                ClientManagementError::Conflict(MessageKey::new("api-client-id-conflict"))
            }
            other => ClientManagementError::Internal(other.to_string()),
        })?;

        self.audit
            .record(
                AuditEventType::ClientRegistered,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                Some(&client.client_id),
                actor.audit_note().as_deref(),
                ctx,
            )
            .await;

        // Admin note (ADR-0065). Same row and same audit shape as writing it from the account screen
        // (the content is not kept in the audit).
        if let Some(text) = note.as_deref() {
            self.notes
                .save(
                    tenant.tenant_id(),
                    AccountRef::ServiceAccount {
                        client_row_id: client.id,
                    },
                    text,
                    actor.user_id(),
                    now,
                )
                .await
                .map_err(|e| ClientManagementError::Internal(e.to_string()))?;
            self.audit
                .record(
                    AuditEventType::AccountNoteUpdated,
                    AuditResult::Success,
                    Some(tenant.tenant_id()),
                    actor.user_id(),
                    actor.client_id(),
                    Some(&format!("service_account={}", client.client_id)),
                    ctx,
                )
                .await;
        }

        self.open_as_application(request, &client).await;

        Ok(RegisteredClient {
            client,
            client_secret: secret_plain,
        })
    }

    /// Opens the registered RP as **one application + one OIDC binding** (ADR-0054). The same shape the migration
    /// (`0054_applications`) gave the existing 23 is applied to new RPs too.
    ///
    /// ⚠ **If not opened, the RP falls outside "who may use it".** The check lets clients without an application
    /// pass through, so a merely registered RP would stay **open to everyone**, and that it's open would show nowhere
    /// on screen ——the very shape ADR-0054 avoided even by making "individual" the default.
    ///
    /// Only **RPs that users enter through a browser** are opened. `client_credentials` service accounts
    /// (ADR-0038) have no users entering and the check never runs ——it would just add applications with empty rosters.
    ///
    /// ⚠ **Even on failure, registration is returned as successful.** The client is already created, and returning a failure
    /// here would mean "an error, yet the RP exists". The application can be created later from the screen.
    async fn open_as_application(&self, request: AdminRequest<'_>, client: &Client) {
        let AdminRequest { tenant, actor, ctx } = request;
        if !client.allows_grant_type(GrantType::AuthorizationCode) {
            return;
        }
        let now = self.clock.now();
        let application = Application {
            id: self.ids.new_id(),
            tenant_id: tenant.tenant_id(),
            display_name: client.app_name.clone(),
            status: ApplicationStatus::Active,
            // ⚠ The default is "individual" (ADR-0054 decision 3). So forgetting to restrict doesn't leave it open to everyone.
            assignment_mode: AssignmentMode::Individual,
            created_at: now,
            updated_at: now,
        };
        if let Err(e) = self.applications.create(&application).await {
            tracing::error!(error = %e, client_id = %client.client_id,
                "failed to open the registered client as an application");
            return;
        }
        if let Err(e) = self
            .applications
            .add_binding(&ApplicationBinding {
                id: self.ids.new_id(),
                application_id: application.id,
                target: BindingTarget::Oidc {
                    client_row_id: client.id,
                },
                created_at: now,
            })
            .await
        {
            tracing::error!(error = %e, client_id = %client.client_id,
                "failed to bind the registered client to its application");
            return;
        }
        // Assign the person who created it. ⚠ Without this, the application would admit **nobody** right after registration.
        // When a machine registers it, there's no one to assign, so nothing is done (the roster is filled from the screen).
        if let Some(user_id) = actor.user_id() {
            if let Err(e) = self
                .applications
                .assign(&ApplicationAssignment {
                    id: self.ids.new_id(),
                    application_id: application.id,
                    principal: AccountRef::User { user_id },
                    assigned_at: now,
                    assigned_by: Some(user_id),
                })
                .await
            {
                tracing::error!(error = %e, "failed to assign the creator to the new application");
            }
        }
        self.audit
            .record(
                AuditEventType::ApplicationRegistered,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                Some(&client.client_id),
                Some(&format!("application={}", application.id)),
                ctx,
            )
            .await;
    }

    pub async fn list(&self, tenant: TenantContext) -> Result<Vec<Client>, ClientManagementError> {
        self.clients
            .list(tenant.tenant_id())
            .await
            .map_err(|e| ClientManagementError::Internal(e.to_string()))
    }

    /// Returns one page of registered clients (G7). `limit` / `offset` take unvalidated requested values,
    /// clamp them into the allowed range and attach the **applied values** to the result.
    /// Returns one page and the total count. `grant_type` is a filter that splits the console list into
    /// "integrations" and "service accounts" (ADR-0038).
    ///
    /// The purpose itself isn't an argument, to keep ADR-0032's "the purpose is not in the api model".
    /// `authorization_code` and `client_credentials` never coexist in one client
    /// (ADR-0032 Revised), so a single grant splits them exclusively.
    pub async fn list_page(
        &self,
        tenant: TenantContext,
        grant_type: Option<GrantType>,
        limit: Option<i64>,
        offset: Option<i64>,
    ) -> Result<PagedResult<Client>, ClientManagementError> {
        let request = PageRequest::clamped(limit, offset, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT);
        let page = self
            .clients
            .list_page(tenant.tenant_id(), grant_type, request)
            .await
            .map_err(|e| ClientManagementError::Internal(e.to_string()))?;
        Ok(PagedResult::new(page, request))
    }

    pub async fn get(
        &self,
        tenant: TenantContext,
        client_id: &str,
    ) -> Result<Client, ClientManagementError> {
        self.load(tenant, client_id).await
    }

    /// Logically deletes a client (ADR-0035).
    ///
    /// The entity is kept and its state set to `DELETED`. Issued authorization codes, tokens, consents and audit logs are
    /// linked by `client_id`, so deleting the entity would make it impossible to trace "which app it was" in the audit.
    /// **The purpose of deletion is to make it unusable, not to erase records.**
    ///
    /// It becomes unusable immediately when the state changes —— authorization, tokens and introspection are
    /// gated by `is_active()`, so `DELETED` is rejected just like `DISABLED`.
    pub async fn delete(
        &self,
        request: AdminRequest<'_>,
        client_id: &str,
    ) -> Result<(), ClientManagementError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let mut client = self.load(tenant, client_id).await?;
        client.client_status = ClientStatus::Deleted;
        self.clients
            .update(&client)
            .await
            .map_err(|e| ClientManagementError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::ClientDeleted,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                Some(&client.client_id),
                actor.audit_note().as_deref(),
                ctx,
            )
            .await;
        Ok(())
    }

    #[expect(clippy::too_many_lines, clippy::too_many_arguments, reason = "legacy")]
    pub async fn update(
        &self,
        request: AdminRequest<'_>,
        client_id: &str,
        cmd: UpdateClientCommand,
    ) -> Result<Client, ClientManagementError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let mut client = self.load(tenant, client_id).await?;
        // Remember this to check the preconditions (secret / verification keys present) imposed only on **switching** the method.
        // Also so updates that don't change the method (fixing app_name etc.) don't rewrite credentials.
        let method_before = client.token_endpoint_auth_method;

        if let Some(app_name) = cmd.app_name {
            client.app_name = validate_app_name(app_name)?;
        }
        // Whether redirect_uri may be empty depends on whether `client_credentials` is allowed, so judge by the post-update shape
        // (so the combination of removing the permission and also clearing the URIs in this update doesn't pass). ADR-0032.
        let allows_client_credentials = cmd
            .allow_client_credentials
            .unwrap_or_else(|| client.allows_client_credentials())
            && client.client_type == ClientType::Confidential;
        if let Some(redirect_uris) = cmd.redirect_uris {
            client.redirect_uris =
                validate_redirect_uris(&redirect_uris, allows_client_credentials)?;
        } else {
            // Even updates that don't touch URIs check whether the post-update shape holds. So an update that only removes
            // `client_credentials` doesn't leave "a client that can do nothing" without a redirect_uri either
            // (grant_types would become empty). ADR-0032 decision 2.
            validate_redirect_uris(&client.redirect_uris, allows_client_credentials)?;
        }
        validate_single_usage(allows_client_credentials, &client.redirect_uris)?;
        if let Some(scopes) = cmd.scopes {
            client.scopes = validate_scopes(&scopes)?;
        }
        if let Some(status) = cmd.status {
            // Logical deletion is only done by the dedicated delete path (`delete`) (ADR-0035). Passing it through here
            // would allow an irreversible deletion without leaving the `client.deleted` audit record
            // (deleted clients are dropped by `load`, so this update path couldn't come back to them either).
            if status == ClientStatus::Deleted {
                return Err(ClientManagementError::Validation(MessageKey::new(
                    "api-client-status-invalid",
                )));
            }
            client.client_status = status;
        }
        // Updates go through the same checks as registration (SEC2; passing registration is pointless if an update can replace it).
        if let Some(uris) = cmd.post_logout_redirect_uris {
            client.post_logout_redirect_uris = validate_post_logout_redirect_uris(&uris)?;
        }
        if let Some(uri) = cmd.frontchannel_logout_uri {
            client.frontchannel_logout_uri = validate_frontchannel_logout_uri(uri)?;
        }
        if let Some(uri) = cmd.backchannel_logout_uri {
            client.backchannel_logout_uri = validate_backchannel_logout_uri(uri)?;
        }
        // grant_types is a value derived from the registration, not an independent setting (ADR-0032).
        // Recomputing it on every update prevents combinations that don't match reality, such as
        // `authorization_code` remaining after redirect_uri was cleared.
        client.grant_types = grant_types_for(
            client.client_type,
            allows_client_credentials,
            !client.redirect_uris.is_empty(),
        );
        // Changing the authentication method is confidential-only (G3). Public clients have no secret, so it is fixed to `none`,
        // and a request is refused rather than silently ignored (no "thought I changed it but it didn't" state).
        if let Some(method) = cmd.token_endpoint_auth_method {
            if client.client_type != ClientType::Confidential {
                return Err(ClientManagementError::Validation(MessageKey::new(
                    "api-client-auth-method-public",
                )));
            }
            client.token_endpoint_auth_method = validate_confidential_auth_method(Some(method))?;
        }
        // Replacing verification keys (ADR-0030). Checked after applying the method so it can be specified together with a method change.
        if let Some(raw) = cmd.jwks.as_deref() {
            if client.token_endpoint_auth_method != TokenEndpointAuthMethod::PrivateKeyJwt {
                return Err(ClientManagementError::Validation(MessageKey::new(
                    "api-client-jwks-not-applicable",
                )));
            }
            client.jwks = Some(parse_jwks(raw)?);
        }
        let switched = client.token_endpoint_auth_method != method_before;
        match client.token_endpoint_auth_method {
            TokenEndpointAuthMethod::PrivateKeyJwt => {
                // Switching to `private_key_jwt` without verification keys would leave the client unable to authenticate
                // with any credential. The keys may be existing ones or the ones specified now.
                if client.jwks.is_none() {
                    return Err(ClientManagementError::Validation(MessageKey::new(
                        "api-client-jwks-required",
                    )));
                }
                // On switching, drop the shared secret that will no longer be read. To go back to a secret method,
                // reissue with `rotate_secret`. Updates that don't change the method don't touch it
                // (so a secret reissued in preparation for switching isn't erased by an unrelated update).
                if switched {
                    client.client_secret_hash = None;
                }
            }
            // Switching to a secret method needs a secret to check against. Switching without one would make authentication
            // impossible, so they must reissue (`rotate_secret`) first and then switch.
            TokenEndpointAuthMethod::ClientSecretBasic
            | TokenEndpointAuthMethod::ClientSecretPost => {
                if switched && client.client_secret_hash.is_none() {
                    return Err(ClientManagementError::Validation(MessageKey::new(
                        "api-client-auth-method-needs-secret",
                    )));
                }
                // Secret methods hold no verification keys (don't leave keys that are never read).
                client.jwks = None;
            }
            // public (`none`). Holds no credentials.
            TokenEndpointAuthMethod::None => client.jwks = None,
        }

        self.clients
            .update(&client)
            .await
            .map_err(|e| ClientManagementError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::ClientUpdated,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                Some(&client.client_id),
                actor.audit_note().as_deref(),
                ctx,
            )
            .await;

        Ok(client)
    }

    /// Reissues client_secret (confidential only). Returns the new plaintext; the DB only updates the hash.
    pub async fn rotate_secret(
        &self,
        request: AdminRequest<'_>,
        client_id: &str,
    ) -> Result<(Client, String), ClientManagementError> {
        let AdminRequest { tenant, actor, ctx } = request;
        let mut client = self.load(tenant, client_id).await?;
        if client.client_type != ClientType::Confidential {
            return Err(ClientManagementError::Validation(MessageKey::new(
                "api-client-secret-public",
            )));
        }

        let plain = crate::domain::crypto::random_token(CLIENT_SECRET_BYTES);
        client.client_secret_hash = Some(
            self.hasher
                .hash(&plain)
                .map_err(|e| ClientManagementError::Internal(e.to_string()))?,
        );

        self.clients
            .update(&client)
            .await
            .map_err(|e| ClientManagementError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::ClientSecretRotated,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                actor.user_id(),
                Some(&client.client_id),
                actor.audit_note().as_deref(),
                ctx,
            )
            .await;

        Ok((client, plain))
    }

    /// Reads the target of an admin operation. **Logically deleted ones are treated as absent** (ADR-0035).
    ///
    /// Dropping them once here makes get, update, secret reissue and delete all return 404.
    /// Writing `is_deleted()` per path would let only the paths that forgot it operate on deleted clients.
    async fn load(
        &self,
        tenant: TenantContext,
        client_id: &str,
    ) -> Result<Client, ClientManagementError> {
        self.clients
            .find_by_client_id(tenant.tenant_id(), client_id)
            .await
            .map_err(|e| ClientManagementError::Internal(e.to_string()))?
            .filter(|c| !c.is_deleted())
            .ok_or(ClientManagementError::NotFound)
    }
}

#[cfg(test)]
mod tests;
