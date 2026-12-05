//! SSH public keys users register themselves, and the list for the machines that distribute them (task #885. ADR-0072).
//!
//! # Flow
//!
//! 1. **Registration**: the user calls [`SshKeyRegistryService::register`] from "SSH keys" in "Account security".
//!    Allowed **only within 5 minutes of verifying oneself with a passkey** (same check as device registration. ADR-0071).
//!    Only sk-type keys are accepted ([`SshPublicKey::parse`]).
//! 2. **Revocation**: [`SshKeyRegistryService::revoke`]. Also only within 5 minutes of a passkey check.
//! 3. **Distribution**: a **machine client** holding `idp.ssh-keys:read` reads the organization's valid keys via
//!    [`SshKeyRegistryService::distributable`] and writes them to each host's authorized_keys (deploy-repo's host/sshkeys).
//!
//! All of this works only when the organization setting `SSH_KEYS_ENABLED` (default false) is on. In disabled organizations
//! it is not shown on screen and the distribution list is empty (registered rows are not deleted. Re-enabling distributes the original keys as is).
//!
//! Registration and revocation are always recorded in the audit log and sent to security notifications ([`SecurityAlertSink`]).
//! Only organizations that enabled the feature can register keys, so notifications have no separate on/off.

use crate::application::audit::{AuditService, RequestContext};
use crate::domain::admin_actor::AdminActor;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::error::DomainError;
use crate::domain::repositories::{SsoSessionRepository, UserRepository, UserSshKeyRepository};
use crate::domain::security_alert::{SecurityAlert, SecurityAlertKind, SecurityAlertSink};
use crate::domain::ssh_key::{
    normalize_ssh_key_name, DistributedSshKey, SshKeyRejection, SshPublicKey, UserSshKey,
    MAX_SSH_KEYS_PER_USER,
};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::user_device::passkey_verified_recently;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// What is shown in the "SSH keys" section.
#[derive(Debug, Clone)]
pub struct SshKeyOverview {
    /// Whether this organization uses SSH keys (if disabled, the section is not shown on screen).
    pub enabled: bool,
    /// Whether the passkey verification is still valid (if so, registration and revocation pass as is).
    pub passkey_fresh: bool,
    pub keys: Vec<UserSshKey>,
}

#[derive(Debug)]
pub enum SshKeyOverviewOutcome {
    Ok(Box<SshKeyOverview>),
    SessionExpired,
    Internal(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterSshKeyOutcome {
    Registered {
        fingerprint: String,
    },
    /// This organization does not use SSH keys.
    Disabled,
    /// More than 5 minutes have passed since verifying with a passkey (or not verified with a passkey).
    PasskeyRequired,
    /// Name is empty, too long, or contains control characters.
    InvalidName,
    /// The public key was refused (looks like a private key, not sk type, or broken).
    Rejected(SshKeyRejection),
    /// The same key is already registered in this organization.
    AlreadyRegistered,
    /// Exceeds the number one person can register.
    TooMany,
    SessionExpired,
    Internal(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum RevokeSshKeyOutcome {
    Revoked,
    PasskeyRequired,
    NotFound,
    SessionExpired,
    Internal(String),
}

/// Why the distribution list could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum SshKeyDistributionError {
    /// The caller is not a machine client (a person's admin token).
    NotAMachine,
    Internal(String),
}

pub struct SshKeyRegistryService {
    keys: Arc<dyn UserSshKeyRepository>,
    sso_sessions: Arc<dyn SsoSessionRepository>,
    users: Arc<dyn UserRepository>,
    settings: Arc<dyn EffectiveTenantSettings>,
    alerts: Arc<dyn SecurityAlertSink>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
}

/// The authenticated current session and user.
struct ActiveSession {
    session: SsoSession,
    user: User,
}

impl SshKeyRegistryService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        keys: Arc<dyn UserSshKeyRepository>,
        sso_sessions: Arc<dyn SsoSessionRepository>,
        users: Arc<dyn UserRepository>,
        settings: Arc<dyn EffectiveTenantSettings>,
        alerts: Arc<dyn SecurityAlertSink>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            keys,
            sso_sessions,
            users,
            settings,
            alerts,
            audit,
            clock,
        }
    }

    /// Contents of the "SSH keys" section.
    pub async fn overview(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
    ) -> SshKeyOverviewOutcome {
        let now = self.clock.now();
        let active = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return SshKeyOverviewOutcome::SessionExpired,
            Err(e) => return SshKeyOverviewOutcome::Internal(e),
        };
        let enabled = match self.settings.ssh_keys_enabled(tenant.tenant_id()).await {
            Ok(enabled) => enabled,
            Err(e) => return SshKeyOverviewOutcome::Internal(e.to_string()),
        };
        if !enabled {
            return SshKeyOverviewOutcome::Ok(Box::new(SshKeyOverview {
                enabled: false,
                passkey_fresh: false,
                keys: Vec::new(),
            }));
        }
        let keys = match self
            .keys
            .list_for_user(tenant.tenant_id(), active.user.id)
            .await
        {
            Ok(keys) => keys,
            Err(e) => return SshKeyOverviewOutcome::Internal(e.to_string()),
        };
        let passkey_fresh = match self.passkey_is_fresh(&active.session, now).await {
            Ok(fresh) => fresh,
            Err(e) => return SshKeyOverviewOutcome::Internal(e.to_string()),
        };
        SshKeyOverviewOutcome::Ok(Box::new(SshKeyOverview {
            enabled: true,
            passkey_fresh,
            keys,
        }))
    }

    /// Registers an SSH public key.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn register(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        public_key: &str,
        name: &str,
        ctx: &RequestContext,
    ) -> RegisterSshKeyOutcome {
        let now = self.clock.now();
        let active = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return RegisterSshKeyOutcome::SessionExpired,
            Err(e) => return RegisterSshKeyOutcome::Internal(e),
        };
        match self.settings.ssh_keys_enabled(tenant.tenant_id()).await {
            Ok(true) => {}
            Ok(false) => return RegisterSshKeyOutcome::Disabled,
            Err(e) => return RegisterSshKeyOutcome::Internal(e.to_string()),
        }
        // Check the key's shape before identity verification (do not send every mis-paste to the passkey). Private keys
        // are refused here and kept nowhere.
        let key = match SshPublicKey::parse(public_key) {
            Ok(key) => key,
            Err(rejection) => return RegisterSshKeyOutcome::Rejected(rejection),
        };
        let Some(name) = normalize_ssh_key_name(name) else {
            return RegisterSshKeyOutcome::InvalidName;
        };
        match self.passkey_is_fresh(&active.session, now).await {
            Ok(true) => {}
            Ok(false) => return RegisterSshKeyOutcome::PasskeyRequired,
            Err(e) => return RegisterSshKeyOutcome::Internal(e.to_string()),
        }
        match self
            .keys
            .list_for_user(tenant.tenant_id(), active.user.id)
            .await
        {
            Ok(existing) if existing.len() >= MAX_SSH_KEYS_PER_USER => {
                return RegisterSshKeyOutcome::TooMany;
            }
            Ok(_) => {}
            Err(e) => return RegisterSshKeyOutcome::Internal(e.to_string()),
        }
        let registered = UserSshKey {
            id: Uuid::now_v7(),
            tenant_id: tenant.tenant_id(),
            user_id: active.user.id,
            name: name.clone(),
            key,
            created_at: now,
        };
        match self.keys.insert(&registered).await {
            Ok(()) => {}
            Err(DomainError::Conflict(_)) => return RegisterSshKeyOutcome::AlreadyRegistered,
            Err(e) => return RegisterSshKeyOutcome::Internal(e.to_string()),
        }
        let fingerprint = registered.key.fingerprint().to_string();
        self.audit
            .record(
                AuditEventType::SshKeyRegistered,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(active.user.id),
                None,
                Some(&format!(
                    "ssh_key_id={} fingerprint={fingerprint}",
                    registered.id
                )),
                ctx,
            )
            .await;
        self.alert(
            &active.user,
            &tenant,
            SecurityAlertKind::SshKeyRegistered {
                key_name: name,
                fingerprint: fingerprint.clone(),
            },
            &fingerprint,
            now,
            ctx,
        )
        .await;
        RegisterSshKeyOutcome::Registered { fingerprint }
    }

    /// Revokes an SSH public key.
    pub async fn revoke(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        key_id: Uuid,
        ctx: &RequestContext,
    ) -> RevokeSshKeyOutcome {
        let now = self.clock.now();
        let active = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return RevokeSshKeyOutcome::SessionExpired,
            Err(e) => return RevokeSshKeyOutcome::Internal(e),
        };
        match self.passkey_is_fresh(&active.session, now).await {
            Ok(true) => {}
            Ok(false) => return RevokeSshKeyOutcome::PasskeyRequired,
            Err(e) => return RevokeSshKeyOutcome::Internal(e.to_string()),
        }
        let removed = match self
            .keys
            .delete(tenant.tenant_id(), active.user.id, key_id)
            .await
        {
            Ok(Some(key)) => key,
            Ok(None) => return RevokeSshKeyOutcome::NotFound,
            Err(e) => return RevokeSshKeyOutcome::Internal(e.to_string()),
        };
        let fingerprint = removed.key.fingerprint().to_string();
        self.audit
            .record(
                AuditEventType::SshKeyRevoked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(active.user.id),
                None,
                Some(&format!(
                    "ssh_key_id={} fingerprint={fingerprint}",
                    removed.id
                )),
                ctx,
            )
            .await;
        self.alert(
            &active.user,
            &tenant,
            SecurityAlertKind::SshKeyRevoked {
                key_name: removed.name.clone(),
                fingerprint: fingerprint.clone(),
            },
            &fingerprint,
            now,
            ctx,
        )
        .await;
        RevokeSshKeyOutcome::Revoked
    }

    /// The list of the organization's valid keys, handed to the distributing machines.
    ///
    /// ⚠ Returned **only to machine clients**. A person's admin token is refused even if it implies `idp.ssh-keys:read`
    /// (even if a tenant admin's browser is hijacked, do not let it gather "whose key gets into what" from here:
    /// the list itself is public keys, but it becomes a map of which user gets into which host).
    pub async fn distributable(
        &self,
        tenant: TenantContext,
        caller: &AdminActor,
    ) -> Result<Vec<DistributedSshKey>, SshKeyDistributionError> {
        if !caller.is_client() {
            return Err(SshKeyDistributionError::NotAMachine);
        }
        let enabled = self
            .settings
            .ssh_keys_enabled(tenant.tenant_id())
            .await
            .map_err(|e| SshKeyDistributionError::Internal(e.to_string()))?;
        if !enabled {
            return Ok(Vec::new());
        }
        self.keys
            .list_distributable(tenant.tenant_id())
            .await
            .map_err(|e| SshKeyDistributionError::Internal(e.to_string()))
    }

    /// Whether within 5 minutes of verifying oneself with a passkey (same check as device registration. ADR-0071).
    async fn passkey_is_fresh(
        &self,
        session: &SsoSession,
        now: OffsetDateTime,
    ) -> Result<bool, DomainError> {
        let verified_at = self
            .sso_sessions
            .passkey_verified_at(&session.session_hash)
            .await?;
        Ok(passkey_verified_recently(session, verified_at, now))
    }

    async fn active_session(
        &self,
        sso_session_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<ActiveSession>, String> {
        let hash = crypto::sha256_hex(sso_session_id);
        let session = match self.sso_sessions.find_by_hash(&hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        match self.users.find_by_id(session.user_id).await {
            Ok(Some(user)) if user.is_active() => Ok(Some(ActiveSession { session, user })),
            Ok(_) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn alert(
        &self,
        user: &User,
        tenant: &TenantContext,
        kind: SecurityAlertKind,
        fingerprint: &str,
        now: OffsetDateTime,
        ctx: &RequestContext,
    ) {
        let username = user
            .preferred_username
            .clone()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("利用者 {}", &user.sub.simple().to_string()[..8]));
        self.alerts
            .send(SecurityAlert {
                kind,
                tenant_id: tenant.tenant_id(),
                user_id: user.id,
                username,
                occurred_at: now,
                country: None,
                ip_address: ctx.ip_address.clone(),
                user_agent: ctx.user_agent.clone(),
                // Bundle notifications for the same key (fingerprint prefix. Anyone can compute the fingerprint from the public key).
                group_key: crypto::sha256_hex(fingerprint)[..16].to_string(),
            })
            .await;
    }
}

#[cfg(test)]
mod tests;
