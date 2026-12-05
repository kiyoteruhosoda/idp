//! TOTP, external identity providers, authenticators, passkeys, settings and approver keys.

use super::*;

/// Users' TOTP secrets (MFA self-enrollment).
///
/// `confirmed_at IS NULL` = provisionally registered (QR confirmation not done).
/// `confirmed_at IS NOT NULL` = enabled (TOTP verification required at login).
#[async_trait]
pub trait TotpSecretRepository: Send + Sync {
    /// Stores a TOTP secret. Overwrites if one exists (UPSERT).
    async fn upsert(&self, secret: &TotpSecret) -> Result<()>;
    /// Returns the user's TOTP secret (whether provisional or enabled).
    async fn find_by_user_id(&self, user_id: Uuid) -> Result<Option<TotpSecret>>;
    /// After verifying the confirmation code, sets `confirmed_at` to enable it.
    async fn confirm(&self, user_id: Uuid, confirmed_at: OffsetDateTime) -> Result<()>;
    /// Deletes the user's TOTP secret (idempotent: no error if it does not exist).
    async fn delete(&self, user_id: Uuid) -> Result<()>;

    /// Records the accepted TOTP time-step. Writes **only when newer than the recorded step**,
    /// returning `true` if written, or `false` if the same or a newer step is already recorded
    /// (replay detection; RFC 6238 §5.2). The check and write happen atomically in one statement,
    /// letting only one of two requests racing with the same code through.
    ///
    /// The default implementation always returns `true` (records nothing, passes through). Only the
    /// real DB implementation needs TOTP replay prevention; test fakes need not have this guard.
    async fn record_totp_step_if_newer(
        &self,
        _user_id: Uuid,
        _step: i64,
        _at: OffsetDateTime,
    ) -> Result<bool> {
        Ok(true)
    }
}

/// Persistence of external IdP settings (AP10; spec §13). The tenant boundary is enforced by
/// `tenant_id`.
#[async_trait]
pub trait ExternalIdentityProviderRepository: Send + Sync {
    async fn create(&self, provider: &ExternalIdentityProvider) -> Result<()>;
    /// Returns all providers of the tenant in ascending `provider_code` (for the admin screen).
    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<ExternalIdentityProvider>>;
    /// Returns only **enabled** providers of the tenant (for the login screen buttons).
    async fn list_enabled_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<ExternalIdentityProvider>>;
    /// Resolves `provider_code` within the tenant boundary (bringing another tenant's code does not
    /// resolve).
    async fn find_by_code(
        &self,
        tenant_id: TenantId,
        provider_code: &str,
    ) -> Result<Option<ExternalIdentityProvider>>;
    /// Resolves by id within the tenant boundary.
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<ExternalIdentityProvider>>;
    /// Updates an existing provider. `true` if updated, `false` if there is no target.
    async fn update(&self, provider: &ExternalIdentityProvider) -> Result<bool>;
    /// Deletes within the tenant boundary. `true` if deleted.
    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool>;
}

/// Persistence of the mapping between identities at external IdPs and assay users (AP10; spec
/// §13.2).
///
/// The lookup key is `(provider_id, external_subject)`, the only basis for linking. No `tenant_id`
/// is taken because the provider itself belongs to a tenant (= the boundary is decided via the
/// provider).
#[async_trait]
pub trait ExternalIdentityRepository: Send + Sync {
    /// Creates a link. Linking the same external account twice gives `Conflict`.
    async fn create(&self, identity: &ExternalIdentity) -> Result<()>;
    /// Looks up a link from verified `iss` + `sub`.
    ///
    /// The condition includes `external_issuer`, not just `provider_id`. Admins can change a
    /// provider's `issuer` later, so looking up by `provider_id` + `sub` alone would let **an
    /// account with the same `sub` at a different issuer pass as the previously linked user**. It
    /// is correct that it cannot be found unless it matches the issuer at link time (= treated as
    /// unlinked).
    async fn find_by_subject(
        &self,
        provider_id: Uuid,
        external_issuer: &str,
        external_subject: &str,
    ) -> Result<Option<ExternalIdentity>>;
    /// Returns all links of the user (for self-service display and unlinking).
    async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<ExternalIdentity>>;
    /// Records the time of use.
    async fn touch_last_used(&self, id: Uuid, at: OffsetDateTime) -> Result<()>;
    /// Removes a link (including the owner check). `true` if deleted.
    async fn delete(&self, id: Uuid, user_id: Uuid) -> Result<bool>;
}

/// Persistence of the progress state from the redirect to an external IdP until the callback
/// (AP10).
///
/// `state` is single-use. Consumption is an atomic claim, "whoever deletes it wins" (the same
/// approach as `saml_sso_requests`; reading then deleting would let two simultaneous presentations
/// of the same `state` both pass).
#[async_trait]
pub trait ExternalLoginRequestRepository: Send + Sync {
    async fn create(&self, request: &ExternalLoginRequest) -> Result<()>;
    /// Looks up by the hash of `state` (with the tenant boundary).
    async fn find_by_state(
        &self,
        tenant_id: TenantId,
        state_hash: &str,
    ) -> Result<Option<ExternalLoginRequest>>;
    /// Deletes the progress state. **`true` only if it deleted** (doubles as the single-use claim).
    async fn consume(&self, id: Uuid) -> Result<bool>;
    /// Deletes expired progress states in bulk and returns the count (GC).
    async fn delete_expired(&self, now: OffsetDateTime) -> Result<u64>;
}

/// Unified registry of authenticators (AP9; spec §5).
///
/// A port that answers in one place "which authenticators this user can use", regardless of type
/// (TOTP, WebAuthn, recovery code, email OTP). Type-specific secrets stay in the existing tables
/// (expand phase). The table has no tenant column, so no `tenant_id` is taken (see the module
/// comment; the use case enforces the boundary by matching `users.tenant_id`).
///
/// Read and consume methods have default implementations ("not found"). This keeps test fakes
/// short, and **every default falls on the fail-closed side** (not found = authentication with that
/// authenticator does not pass). Only the write `create` has no default (a silent success would
/// lose the registration). The production sqlx implementation overrides every method.
#[async_trait]
pub trait UserAuthenticatorRepository: Send + Sync {
    /// Registers an authenticator (`pending` or `active`).
    async fn create(&self, authenticator: &UserAuthenticator) -> Result<()>;
    /// Looks up by internal ID.
    async fn find_by_id(&self, _id: Uuid) -> Result<Option<UserAuthenticator>> {
        Ok(None)
    }
    /// Returns all authenticators of the user, newest first (including revoked; for admin and
    /// display).
    async fn list_for_user(&self, _user_id: Uuid) -> Result<Vec<UserAuthenticator>> {
        Ok(Vec::new())
    }
    /// Returns the user's **usable** authenticators (`active` and unexpired), filtered by type
    /// (login hot path). If `authenticator_type` is `None`, all types.
    async fn list_usable_for_user(
        &self,
        _user_id: Uuid,
        _authenticator_type: Option<AuthenticatorType>,
        _now: OffsetDateTime,
    ) -> Result<Vec<UserAuthenticator>> {
        Ok(Vec::new())
    }
    /// Updates the status (the Application layer checks whether the transition is allowed with
    /// [`AuthenticatorStatus::can_transition_to`] before calling).
    /// `false` if there is no target.
    async fn update_status(
        &self,
        _id: Uuid,
        _user_id: Uuid,
        _status: AuthenticatorStatus,
        _at: OffsetDateTime,
    ) -> Result<bool> {
        Ok(false)
    }
    /// Updates the display name. `false` if there is no target.
    async fn update_label(&self, _id: Uuid, _user_id: Uuid, _label: &str) -> Result<bool> {
        Ok(false)
    }
    /// Records the time of use (on successful authentication).
    async fn touch_last_used(&self, _id: Uuid, _at: OffsetDateTime) -> Result<()> {
        Ok(())
    }
    /// **Atomically consumes** a single-use authenticator (recovery code, OTP).
    ///
    /// Sets only `active`, unexpired rows to `revoked` and returns them. If already used, expired,
    /// or nonexistent, `None`. With "look up, check the state, then update", the same code
    /// presented twice at once would pass both times (done atomically for the same reason as
    /// authorization codes).
    async fn consume_single_use(
        &self,
        _user_id: Uuid,
        _authenticator_type: AuthenticatorType,
        _secret_hash: &str,
        _now: OffsetDateTime,
    ) -> Result<Option<UserAuthenticator>> {
        Ok(None)
    }
    /// Revokes in bulk the unrevoked rows of the given type and returns the count (invalidates the
    /// old batch when recovery codes are reissued).
    async fn revoke_all_of_type(
        &self,
        _user_id: Uuid,
        _authenticator_type: AuthenticatorType,
        _at: OffsetDateTime,
    ) -> Result<u64> {
        Ok(0)
    }
    /// Revokes only rows with an expiry (= issued one-time codes) and returns the count (AP13).
    ///
    /// It is separate from [`Self::revoke_all_of_type`] because the same type mixes **registrations
    /// without a lifetime** (SMS OTP registered phone numbers) and **codes with a lifetime**. Using
    /// `revoke_all_of_type` merely to revoke old codes before issuing a new one would delete the
    /// registration itself.
    async fn revoke_issued_codes_of_type(
        &self,
        _user_id: Uuid,
        _authenticator_type: AuthenticatorType,
        _at: OffsetDateTime,
    ) -> Result<u64> {
        Ok(0)
    }
    /// Marks a `pending` row **confirmed** by matching it against the presented secret (its
    /// SHA-256) (AP13).
    ///
    /// On success sets `status = active` and clears the confirmation code and expiry. The expiry is
    /// cleared because rows with an expiry are deletion targets of GC ([`ExpiringRecordStore`]);
    /// keeping it would delete the confirmed registration. Update and re-read are one statement so
    /// the same code presented at once is not confirmed twice.
    async fn confirm_pending(
        &self,
        _user_id: Uuid,
        _authenticator_type: AuthenticatorType,
        _secret_hash: &str,
        _now: OffsetDateTime,
    ) -> Result<Option<UserAuthenticator>> {
        Ok(None)
    }
    /// Deletes expired single-use rows and returns the count (GC).
    async fn delete_expired(&self, _now: OffsetDateTime) -> Result<u64> {
        Ok(0)
    }
}

/// Users' WebAuthn (FIDO2 passkey) credentials.
///
/// One user can register several devices (user × device, 1:N). At authentication the credential is
/// identified by `credential_id`, and `passkey_json` is passed to `webauthn-rs`.
#[async_trait]
pub trait WebAuthnCredentialRepository: Send + Sync {
    /// Registers a new credential. A duplicate `credential_id` gives `Conflict`.
    async fn create(&self, cred: &WebAuthnCredential) -> Result<()>;
    /// Finds by internal UUID.
    async fn find_by_id(&self, id: Uuid) -> Result<Option<WebAuthnCredential>>;
    /// Finds by WebAuthn credential ID (base64url) (for reverse lookup from authentication
    /// responses).
    async fn find_by_credential_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<WebAuthnCredential>>;
    /// Returns all credentials of the user in ascending creation order.
    async fn list_by_user_id(&self, user_id: Uuid) -> Result<Vec<WebAuthnCredential>>;
    /// Updates sign_count and last_used_at, and also stores passkey_json (the whole, as updated by
    /// webauthn-rs).
    async fn update_passkey(
        &self,
        id: Uuid,
        passkey_json: &str,
        last_used_at: OffsetDateTime,
    ) -> Result<()>;
    /// Deletes a credential, also checking the owner (`user_id` match). Nonexistence is
    /// idempotently ignored.
    async fn delete(&self, id: Uuid, user_id: Uuid) -> Result<()>;
    /// Deletes all credentials of the user and returns the count (MFA removal by an admin; MT21). A
    /// recovery measure for lost devices, so they are deleted together, not one by one (leftovers
    /// would mean failed recovery).
    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64>;
}

/// Persistence of system settings (assay-wide settings managed by root/idp.system.admin; ADR-0009
/// §5, MT14).
///
/// No tenant column; applied uniformly to all of assay (only root can manage it; the check is done
/// by the Presentation layer's `RequirePerms<IdpSystemAdmin>`). Encrypting / decrypting secrets is
/// the Application layer's job; this trait passes stored-form strings (including ciphertext)
/// through.
#[async_trait]
pub trait SystemSettingsRepository: Send + Sync {
    /// Returns all system settings (values in stored form; `is_secret` ones are ciphertext).
    async fn load_all(&self) -> Result<Vec<SystemSetting>>;
    /// UPSERTs a setting (per key; `is_secret` is stored too).
    async fn upsert(&self, setting: &SystemSetting) -> Result<()>;
}

/// Persistence of tenant settings (ADR-0058).
///
/// ⚠ **A tenant having no row means "follow the global value".** No copies of defaults are made —
/// do not add to this trait an entry point that "distributes defaults to every tenant". Encrypting
/// / decrypting secrets is the Application layer's job; stored-form strings (including ciphertext)
/// are passed through (same as `SystemSettingsRepository`).
#[async_trait]
pub trait TenantSettingsRepository: Send + Sync {
    /// Returns all overrides of the tenant (values in stored form). Empty if there are no rows.
    async fn load_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<TenantSetting>>;
    /// UPSERTs an override (per `(tenant_id, key)`; `is_secret` is stored too).
    async fn upsert(&self, setting: &TenantSetting) -> Result<()>;
    /// Deletes an override (= back to following the global value). Nonexistence is idempotently
    /// ignored.
    async fn delete(&self, tenant_id: TenantId, key: &str) -> Result<()>;
    /// ⚠ **The only entry point that reads across tenants.** Used only by the global settings
    /// screen (`idp.system.admin`) to show "tenants deviating from default" and "the number of
    /// tenants following" (ADR-0058 §6). Secrets and empty rows are not included.
    async fn list_overrides_across_tenants(&self) -> Result<TenantOverridesAcrossTenants>;
}

/// Temporary passkey challenge table (WebAuthn begin → complete intermediate state).
///
/// The application layer deletes records past `expires_at`.
#[async_trait]
pub trait PasskeyChallengeRepository: Send + Sync {
    /// Stores a challenge.
    async fn create(&self, challenge: &PasskeyChallenge) -> Result<()>;
    /// Gets a challenge by ID. Nonexistent gives `None`.
    async fn find_by_id(&self, id: Uuid) -> Result<Option<PasskeyChallenge>>;
    /// Consumes (deletes) a challenge (called after use in the complete step). **`true` if it
    /// deleted.** When two arrive at once with the same challenge, only one gets `true` (task #586;
    /// the crux of single use).
    async fn delete(&self, id: Uuid) -> Result<bool>;
    /// Deletes expired challenges in bulk and returns the count (called from G2's bulk GC).
    async fn delete_expired(&self, now: OffsetDateTime) -> Result<u64>;
}

/// Port for tables that can clean up their own expired rows (G2).
///
/// Tables of progress states and single-use tokens "lose meaning once expired", but deleting them
/// belongs to no use case. Growing a separate background loop per table would create missed
/// cleanups (= tables that grow forever) every time one is added, so **being cleanable is declared
/// through one port** and bundled into one task at startup.
///
/// For tables on the matching hot path, such as `revoked_access_tokens`, bloat turns directly into
/// latency.
#[async_trait]
pub trait ExpiringRecordStore: Send + Sync {
    /// Identifier of the cleanup target (the table name printed in logs).
    fn table_name(&self) -> &'static str;
    /// Deletes rows expired as of `now` and returns the count.
    async fn purge_expired(&self, now: OffsetDateTime) -> Result<u64>;
}

/// Users' authenticator app keys (task #892; ADR-0077) and the sign-in states approved with those
/// keys.
#[async_trait]
pub trait ApproverKeyRepository: Send + Sync {
    /// Registers one. If the same `key_id` already exists, `Conflict`.
    async fn insert(&self, key: &crate::domain::app_approver::ApproverKey) -> Result<()>;
    /// Looks up by the `key_id` the app presents.
    async fn find_by_key_id(
        &self,
        key_id: &str,
    ) -> Result<Option<crate::domain::app_approver::ApproverKey>>;
    /// Returns the user's keys, newest registration first.
    async fn list_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<crate::domain::app_approver::ApproverKey>>;
    /// Deletes one of the user's keys and returns the deleted row (`None` if it is someone else's
    /// key).
    async fn delete(
        &self,
        user_id: Uuid,
        id: Uuid,
    ) -> Result<Option<crate::domain::app_approver::ApproverKey>>;
    /// Records that it was used for approval.
    async fn touch(&self, id: Uuid, used_at: OffsetDateTime) -> Result<()>;
    /// Records that a sign-in state was approved with this key (creates the context row if absent).
    async fn link_session(&self, session_hash: &str, id: Uuid) -> Result<()>;
    /// Sign-in states approved with this key (their SHA-256).
    async fn approved_sessions(&self, id: Uuid) -> Result<Vec<String>>;
}

/// Intake of key registration (10 minutes). Each stage transition happens once via "write only when
/// in the previous stage".
#[async_trait]
pub trait ApproverEnrollmentRepository: Send + Sync {
    async fn insert(
        &self,
        enrollment: &crate::domain::app_approver::ApproverEnrollment,
    ) -> Result<()>;
    async fn find(
        &self,
        tenant_id: Uuid,
        id: &str,
    ) -> Result<Option<crate::domain::app_approver::ApproverEnrollment>>;
    /// Rewrites the stage. Writes only when the current stage is `expected` (the name of `stage`),
    /// returning `true` if written.
    async fn advance(
        &self,
        enrollment: &crate::domain::app_approver::ApproverEnrollment,
        expected: &str,
    ) -> Result<bool>;
    /// Deletes the intake (enabled or cancelled). `true` if deleted.
    async fn delete(&self, id: &str) -> Result<bool>;
}

/// A "continue with the app" request (5 minutes). Each state transition happens once via "write
/// only when in the previous state".
#[expect(clippy::too_many_arguments, reason = "legacy")]
#[async_trait]
pub trait ApprovalRequestRepository: Send + Sync {
    async fn insert(&self, request: &crate::domain::app_approver::ApprovalRequest) -> Result<()>;
    async fn find(
        &self,
        tenant_id: Uuid,
        id: &str,
    ) -> Result<Option<crate::domain::app_approver::ApprovalRequest>>;
    /// Writes the approval (only when `pending`). `true` if written.
    async fn approve(
        &self,
        id: &str,
        approver_key: Uuid,
        user_id: Uuid,
        code_hash: &str,
        code_expires_at: OffsetDateTime,
    ) -> Result<bool>;
    /// Moves the state from `from` to `to` (only when `from`). `true` if written.
    async fn transition(
        &self,
        id: &str,
        from: crate::domain::app_approver::ApprovalState,
        to: crate::domain::app_approver::ApprovalState,
    ) -> Result<bool>;
}
