//! Verification of WebAuthn assertions (discoverable credentials).
//!
//! A passkey "login" has two layers: the **ceremony** (issue a challenge, verify the assertion the
//! browser returns, and settle "which user this is"), followed by **per-login-path handling**
//! (continuing the OIDC authorization flow, checking admin console permissions, issuing portal SSO).
//!
//! This module owns only the former. There are three screens that accept passkeys:
//! [`crate::application::passkey_authentication`] (OIDC authorization flow),
//! [`crate::application::admin_login`] (admin console), and
//! [`crate::application::portal_login`] (portal), and **the ceremony is identical for all of them**.
//! Copying it into three places would let dangerous-to-miss steps such as the authenticator registry
//! suspension check (AP9) and the signature counter update drift per path, so this is the single source.
//!
//! Challenges are separated by purpose via [`PasskeyFlow`]. OIDC-path challenges are bound to
//! `auth_session_id` ([`PasskeyFlow::Oidc`]); direct-login (admin console, portal) challenges carry no
//! binding ([`PasskeyFlow::Direct`]). Re-authentication right before a sensitive operation (AP5) is
//! neither, and is separated by the type itself ([`PasskeyFlow::StepUp`]) — it creates no session, so
//! `auth_session_id_hash` cannot express the purpose. A challenge that does not match the flow expected
//! at completion is rejected with [`PasskeyAssertionError::WrongFlow`], preventing cross-path reuse.

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authenticator_management::is_blocked_in_registry;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::auth_session::AuthSessionIdHash;
use crate::domain::clock::Clock;
use crate::domain::passkey_challenge::{PasskeyChallenge, PasskeyChallengeType};
use crate::domain::repositories::{
    PasskeyChallengeRepository, TenantMembershipRepository, UserAuthenticatorRepository,
    UserRepository, WebAuthnCredentialRepository,
};
use crate::domain::tenant::TenantId;
use crate::domain::user_authenticator::AuthenticatorType;
use crate::domain::webauthn_port::WebAuthnPort;
use std::sync::Arc;
use time::Duration;
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableAuthentication, Passkey, PublicKeyCredential};

/// Challenge lifetime (5 minutes).
const CHALLENGE_TTL: Duration = Duration::minutes(5);

/// The path trying to use the passkey. Must match between challenge issuance and completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyFlow {
    /// Login inside the OIDC authorization flow. Bound to `auth_session_id`.
    Oidc,
    /// Direct login outside the authorization flow (admin console, portal). No `auth_session_id`.
    Direct,
    /// Re-authentication right before a sensitive operation (AP5). **Creates no session; elevates an existing one.**
    /// Separated from the two login flows by `challenge_type`.
    StepUp,
}

impl PasskeyFlow {
    /// Challenge type this path issues and consumes.
    fn challenge_type(self) -> PasskeyChallengeType {
        match self {
            Self::Oidc | Self::Direct => PasskeyChallengeType::Authenticate,
            Self::StepUp => PasskeyChallengeType::StepUp,
        }
    }
}

/// Assertion verification failure. Callers map it to their own path's outcome.
#[derive(Debug)]
pub enum PasskeyAssertionError {
    /// Challenge not found, expired, or already used.
    ChallengeNotFound,
    /// The challenge's purpose differs from the expected path.
    WrongFlow,
    /// Invalid credential (missing, verification failed, suspended, not a tenant member, account disabled).
    /// Reasons are not distinguished, to avoid enumeration.
    InvalidCredential,
    Internal(String),
}

/// Owner of a passkey that passed verification.
#[derive(Debug)]
pub struct VerifiedPasskeyUser {
    pub user_id: Uuid,
    /// The user's home tenant. The SSO session lifetime is determined by this tenant's values (ADR-0058),
    /// so callers need not look the user up again.
    pub home_tenant_id: TenantId,
    /// `auth_sessions.id_hash` carried by an OIDC-path challenge (always `None` for `Direct`).
    pub auth_session_id_hash: Option<String>,
}

pub struct PasskeyAssertionService {
    webauthn_credentials: Arc<dyn WebAuthnCredentialRepository>,
    /// Authenticator registry (AP9). Suspension and revocation live only here, so it is always checked at authentication.
    authenticators: Arc<dyn UserAuthenticatorRepository>,
    passkey_challenges: Arc<dyn PasskeyChallengeRepository>,
    users: Arc<dyn UserRepository>,
    memberships: Arc<dyn TenantMembershipRepository>,
    webauthn: Arc<dyn WebAuthnPort>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
}

impl PasskeyAssertionService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        webauthn_credentials: Arc<dyn WebAuthnCredentialRepository>,
        authenticators: Arc<dyn UserAuthenticatorRepository>,
        passkey_challenges: Arc<dyn PasskeyChallengeRepository>,
        users: Arc<dyn UserRepository>,
        memberships: Arc<dyn TenantMembershipRepository>,
        webauthn: Arc<dyn WebAuthnPort>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            webauthn_credentials,
            authenticators,
            passkey_challenges,
            users,
            memberships,
            webauthn,
            audit,
            clock,
        }
    }

    /// Start authentication. Passing `auth_session_id` yields a challenge for continuing the OIDC flow;
    /// omitting it yields a challenge for direct login.
    ///
    /// Returns: `(challenge_id, options_json)`
    pub async fn begin(
        &self,
        auth_session_id: Option<&str>,
    ) -> Result<(Uuid, serde_json::Value), String> {
        self.begin_for(PasskeyFlow::Direct, auth_session_id).await
    }

    /// Start re-authentication (AP5). Separated from login challenges by type, so **a challenge issued on
    /// this path cannot be used to log in** (and vice versa).
    ///
    /// Returns: `(challenge_id, options_json)`
    pub async fn begin_step_up(&self) -> Result<(Uuid, serde_json::Value), String> {
        self.begin_for(PasskeyFlow::StepUp, None).await
    }

    /// Create one challenge for the given purpose. `Oidc` vs `Direct` is expressed by the presence of
    /// `auth_session_id`, so the login paths get the same result whichever they pass.
    async fn begin_for(
        &self,
        flow: PasskeyFlow,
        auth_session_id: Option<&str>,
    ) -> Result<(Uuid, serde_json::Value), String> {
        let now = self.clock.now();

        let (crc, state) = self
            .webauthn
            .begin_authentication()
            .map_err(|e| format!("begin_authentication failed: {e}"))?;

        let state_json =
            serde_json::to_string(&state).map_err(|e| format!("serialize state: {e}"))?;

        let challenge_id = Uuid::new_v4();
        let challenge = PasskeyChallenge {
            id: challenge_id,
            user_id: None,
            challenge_type: flow.challenge_type(),
            state_json,
            auth_session_id_hash: auth_session_id
                .map(|id| AuthSessionIdHash::of_plain(id).into_string()),
            expires_at: now + CHALLENGE_TTL,
            created_at: now,
        };
        self.passkey_challenges
            .create(&challenge)
            .await
            .map_err(|e| e.to_string())?;

        let options_json =
            serde_json::to_value(&crc).map_err(|e| format!("serialize options: {e}"))?;

        Ok((challenge_id, options_json))
    }

    /// Verify an assertion and settle its owner. The challenge is used up in one go (success or not).
    #[expect(clippy::too_many_lines, clippy::too_many_arguments, reason = "legacy")]
    pub async fn verify(
        &self,
        tenant_id: TenantId,
        challenge_id: Uuid,
        credential_value: serde_json::Value,
        flow: PasskeyFlow,
        ctx: &RequestContext,
    ) -> Result<VerifiedPasskeyUser, PasskeyAssertionError> {
        let now = self.clock.now();

        // 1. Fetch and consume the challenge.
        let challenge = match self.passkey_challenges.find_by_id(challenge_id).await {
            Ok(Some(c)) => c,
            Ok(None) => return Err(PasskeyAssertionError::ChallengeNotFound),
            Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
        };
        if challenge.expires_at <= now {
            let _ = self.passkey_challenges.delete(challenge_id).await;
            return Err(PasskeyAssertionError::ChallengeNotFound);
        }
        // Delete the challenge first (replay protection). ⚠ **Only the side that deleted it proceeds** (task #586).
        // If two requests arrive concurrently with the same challenge, both pass the fetch above. The side that
        // failed to delete is reusing a challenge the other already used (synced passkeys keep the counter at 0,
        // so the counter cannot stop a resent signature).
        match self.passkey_challenges.delete(challenge_id).await {
            Ok(true) => {}
            Ok(false) => return Err(PasskeyAssertionError::ChallengeNotFound),
            Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
        }

        // 1.5. Check that the purpose matches. Login and re-authentication are split by `challenge_type`; the two
        //      login paths (authorization flow, direct) are split by presence of `auth_session_id_hash`.
        let flow_matches = challenge.challenge_type == flow.challenge_type()
            && match flow {
                PasskeyFlow::Oidc => challenge.auth_session_id_hash.is_some(),
                PasskeyFlow::Direct | PasskeyFlow::StepUp => {
                    challenge.auth_session_id_hash.is_none()
                }
            };
        if !flow_matches {
            return Err(PasskeyAssertionError::WrongFlow);
        }

        // 2. Restore the DiscoverableAuthentication state.
        let auth_state: DiscoverableAuthentication =
            match serde_json::from_str(&challenge.state_json) {
                Ok(s) => s,
                Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
            };

        // 3. Deserialize the credential from the browser.
        let public_key_credential: PublicKeyCredential =
            match serde_json::from_value(credential_value) {
                Ok(c) => c,
                Err(_) => return Err(PasskeyAssertionError::InvalidCredential),
            };

        // 4. Look up the registered credential by credential_id.
        let stored_cred = match self
            .webauthn_credentials
            .find_by_credential_id(public_key_credential.id.as_str())
            .await
        {
            Ok(Some(c)) => c,
            Ok(None) => return Err(PasskeyAssertionError::InvalidCredential),
            Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
        };

        let passkey: Passkey = match serde_json::from_str(&stored_cred.passkey_json) {
            Ok(p) => p,
            Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
        };

        let user_id = stored_cred.user_id;
        let cred_row_id = stored_cred.id;

        // Check that this particular credential is not stopped in the registry (AP9). The public-key lookup only
        // sees "non-revoked rows", so this check is the only thing that enforces **suspension**. A user can
        // have several passkeys, so only the stopped one is blocked.
        match is_blocked_in_registry(
            self.authenticators.as_ref(),
            user_id,
            AuthenticatorType::WebAuthn,
            Some(cred_row_id),
        )
        .await
        {
            Ok(true) => return Err(PasskeyAssertionError::InvalidCredential),
            Ok(false) => {}
            Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
        }

        // 5. WebAuthn verification.
        let auth_result =
            match self
                .webauthn
                .finish_authentication(&public_key_credential, auth_state, &passkey)
            {
                Ok(r) => r,
                Err(_) => {
                    self.audit
                        .record(
                            AuditEventType::LoginFailed,
                            AuditResult::Failure,
                            Some(tenant_id),
                            Some(user_id),
                            None,
                            Some("invalid_passkey"),
                            ctx,
                        )
                        .await;
                    return Err(PasskeyAssertionError::InvalidCredential);
                }
            };

        // 6. Update sign_count and save passkey_json (persist to the DB if anything changed).
        let mut updated_passkey = passkey;
        if updated_passkey
            .update_credential(&auth_result)
            .unwrap_or(false)
        {
            let new_json = match serde_json::to_string(&updated_passkey) {
                Ok(j) => j,
                Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
            };
            if let Err(e) = self
                .webauthn_credentials
                .update_passkey(cred_row_id, &new_json, now)
                .await
            {
                return Err(PasskeyAssertionError::Internal(e.to_string()));
            }
        }

        // 7. Check that the user is active and has an ACTIVE membership (HOME or GUEST) in the flow's tenant.
        //    WebAuthn credentials have no tenant column and are resolved per host, so the tenant boundary
        //    is enforced by this application-layer link (ADR-0009 §8; same check as SSO restore in `authorize`).
        //    Non-member, inactive, and unknown all fall to `InvalidCredential` (reasons not split, to avoid enumeration).
        let home_tenant_id = ensure_active_member(
            self.users.as_ref(),
            self.memberships.as_ref(),
            tenant_id,
            user_id,
        )
        .await?;

        Ok(VerifiedPasskeyUser {
            user_id,
            home_tenant_id,
            auth_session_id_hash: challenge.auth_session_id_hash,
        })
    }
}

/// What re-authentication (AP5) requires of passkeys.
///
/// [`StepUpService`](crate::application::step_up::StepUpService) looks only at these two rather than the
/// whole ceremony implementation **so that testing the re-authentication decision does not require
/// assembling the full ceremony** (four repositories — credentials, challenges, registry, tenant membership —
/// plus a WebAuthn implementation). The only implementation is [`PasskeyAssertionService`], so the ceremony
/// itself stays in one place along with the three login paths (ADR-0040 decision 1).
#[async_trait::async_trait]
pub trait PasskeyStepUpCeremony: Send + Sync {
    /// Issue one challenge for re-authentication.
    async fn begin(&self) -> Result<(Uuid, serde_json::Value), String>;

    /// Verify an assertion and settle its owner. **Whether the owner is the session's user is checked by the caller**
    /// (the ceremony answers only "whose passkey is this").
    async fn verify(
        &self,
        tenant_id: TenantId,
        challenge_id: Uuid,
        credential: serde_json::Value,
        ctx: &RequestContext,
    ) -> Result<VerifiedPasskeyUser, PasskeyAssertionError>;
}

#[async_trait::async_trait]
impl PasskeyStepUpCeremony for PasskeyAssertionService {
    async fn begin(&self) -> Result<(Uuid, serde_json::Value), String> {
        self.begin_step_up().await
    }

    async fn verify(
        &self,
        tenant_id: TenantId,
        challenge_id: Uuid,
        credential: serde_json::Value,
        ctx: &RequestContext,
    ) -> Result<VerifiedPasskeyUser, PasskeyAssertionError> {
        PasskeyAssertionService::verify(
            self,
            tenant_id,
            challenge_id,
            credential,
            PasskeyFlow::StepUp,
            ctx,
        )
        .await
    }
}

/// Verify that the credential owner is an ACTIVE member (HOME or GUEST) of the flow's tenant and an active
/// account. Not a member, inactive, unknown, or failure all fall to `InvalidCredential` / `Internal`
/// (tenant boundary enforcement, ADR-0009 §8). Split out of the service so it can be unit tested.
async fn ensure_active_member(
    users: &dyn UserRepository,
    memberships: &dyn TenantMembershipRepository,
    tenant_id: TenantId,
    user_id: Uuid,
) -> Result<TenantId, PasskeyAssertionError> {
    let home_tenant_id = match users.find_by_id(user_id).await {
        Ok(Some(u)) if u.is_active() => u.tenant_id,
        Ok(_) => return Err(PasskeyAssertionError::InvalidCredential),
        Err(e) => return Err(PasskeyAssertionError::Internal(e.to_string())),
    };
    match memberships.is_active_member(tenant_id, user_id).await {
        Ok(true) => Ok(home_tenant_id),
        Ok(false) => Err(PasskeyAssertionError::InvalidCredential),
        Err(e) => Err(PasskeyAssertionError::Internal(e.to_string())),
    }
}

#[cfg(test)]
mod tests;
