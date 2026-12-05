//! Authorization sessions, policies, SSO sessions, devices, sign-in history and SSH keys.

use super::*;

/// Persistence of the AuthSession aggregate (temporary state from `/authorize` to code issuance).
///
/// **This trait never receives the plaintext `auth_session_id`.** It receives only
/// [`AuthSessionIdHash`]; the plaintext exists only above the Application layer (web's cookie,
/// handoff) (SEC6). Having no entry point for plaintext blocks, at the type level, any path that
/// "accidentally stores the raw value".
///
/// State changes take the change returned by the aggregate ([`HandoffExchange`] etc.) and are
/// written **in one statement**. Every change includes re-keying the id (SEC7), so splitting it
/// into separate statements would create "a moment where the state has advanced but the old id can
/// still be looked up".
#[async_trait]
pub trait AuthSessionRepository: Send + Sync {
    async fn create(&self, session: &AuthSession) -> Result<()>;
    /// Returns only auth sessions of the tenant that started the flow (bringing another tenant's
    /// session id does not resolve).
    async fn find(
        &self,
        tenant_id: TenantId,
        id: &AuthSessionIdHash,
    ) -> Result<Option<AuthSession>>;
    /// Looks up an auth session by the web handoff handle (ADR-0018 decision 2). Like
    /// [`Self::find`], limited to the flow's tenant. Expiry / already-exchanged checks are done by
    /// the aggregate ([`AuthSession::exchange_handoff`]).
    async fn find_by_handoff(
        &self,
        tenant_id: TenantId,
        handle: &HandoffHandleHash,
    ) -> Result<Option<AuthSession>>;
    /// Consumes the handle as single-use and re-keys the id in the same statement. If already
    /// consumed (lost a concurrent exchange, or reuse), returns `false` (only the winner gets the
    /// new id).
    async fn save_handoff_exchange(&self, exchange: &HandoffExchange) -> Result<bool>;
    /// Records password verification (awaiting the second step) and re-keys the id in the same
    /// statement.
    ///
    /// ⚠ Previously recorded authentication (`auth_time`, `sid`, methods) is **erased**
    /// ([`AuthSession::record_password_verification`]).
    async fn save_password_verification(&self, verification: &PasswordVerification) -> Result<()>;
    /// Records completion of authentication and re-keys the id in the same statement (e.g. on
    /// `/login` success; SEC7).
    ///
    /// `sid` and the methods are read at code issuance by the path that goes through the consent
    /// screen (`ConsentService::approve`) (G5, ADR-0043). Authentication and code issuance are
    /// separate requests, and at that point neither the SSO cookie nor "what was used to
    /// authenticate" is at hand, so they are stashed in the auth_session here.
    async fn save_authentication(&self, completion: &AuthenticationCompletion) -> Result<()>;
    async fn delete(&self, id: &AuthSessionIdHash) -> Result<()>;
    /// Deletes expired rows and returns the count (called from G2's bulk GC).
    async fn delete_expired(&self, now: OffsetDateTime) -> Result<u64>;
}

/// Persistence of authentication policies (user authentication / auth policy spec §7). The tenant
/// boundary is enforced by `tenant_id`.
///
/// Evaluation ([`crate::domain::authentication_policy::evaluate_policies`]) is done by a pure
/// domain function; this trait only reads and writes rows. The login hot path uses
/// `list_enabled_for_tenant`.
#[async_trait]
pub trait AuthenticationPolicyRepository: Send + Sync {
    /// Creates a policy. A duplicate `(tenant_id, policy_code)` gives `Conflict`.
    async fn create(&self, policy: &AuthenticationPolicy) -> Result<()>;
    /// Returns all policies of the tenant (including disabled) in ascending priority (ties by
    /// ascending policy_code) (for the admin screen).
    async fn list_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<AuthenticationPolicy>>;
    /// Returns only **enabled** policies of the tenant in ascending priority (for evaluation at
    /// login).
    async fn list_enabled_for_tenant(
        &self,
        tenant_id: TenantId,
    ) -> Result<Vec<AuthenticationPolicy>>;
    /// Resolves by id within the tenant boundary (bringing another tenant's id does not resolve).
    async fn find_by_id(
        &self,
        tenant_id: TenantId,
        id: Uuid,
    ) -> Result<Option<AuthenticationPolicy>>;
    /// Updates an existing policy (only the row with the same tenant and id; a duplicate
    /// policy_code gives `Conflict`). `true` if updated, `false` if there is no target.
    async fn update(&self, policy: &AuthenticationPolicy) -> Result<bool>;
    /// Deletes a policy within the tenant boundary. `true` if deleted, `false` if there is no
    /// target.
    async fn delete(&self, tenant_id: TenantId, id: Uuid) -> Result<bool>;
}

#[async_trait]
pub trait SsoSessionRepository: Send + Sync {
    async fn create(&self, session: &SsoSession) -> Result<()>;
    async fn find_by_hash(&self, session_hash: &str) -> Result<Option<SsoSession>>;
    /// Returns all SSO sessions of the given user, newest first (self-service session list; G10).
    /// Excluding expired rows is done by the caller (Application layer) with `is_valid_at`. The
    /// default implementation is empty (test fakes are not called; only the production sqlx
    /// implementation overrides it).
    async fn list_for_user(&self, _user_id: Uuid) -> Result<Vec<SsoSession>> {
        Ok(Vec::new())
    }
    /// Extends the idle expiry on SSO restore (absolute is not changed; design spec §3.4).
    async fn extend_idle(&self, session_hash: &str, idle_expires_at: OffsetDateTime) -> Result<()>;
    /// Resets the expiries (when binding to a device key changed the length; task #887, ADR-0074).
    /// The default implementation is an unsupported error (only the production sqlx implementation
    /// overrides it).
    async fn set_lifetime(
        &self,
        _session_hash: &str,
        _idle_expires_at: OffsetDateTime,
        _absolute_expires_at: OffsetDateTime,
    ) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "set_lifetime is not supported by this repository".to_string(),
        ))
    }
    /// Records completion of second-factor verification (AP4, AP5; the path where step-up elevates
    /// an existing session). `methods` is the full set of methods after elevation, and the
    /// implementation derives the strength with [`AuthenticationStrength::from_methods`] (callers
    /// do not pass strength, keeping the single source of the derivation rule in the domain). The
    /// default implementation is an unsupported error (only the production sqlx implementation
    /// overrides it).
    async fn record_second_factor(
        &self,
        _session_hash: &str,
        _methods: &[AuthenticationMethod],
        _completed_at: OffsetDateTime,
    ) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "record_second_factor is not supported by this repository".to_string(),
        ))
    }
    /// Records completion of step-up authentication (AP5). `methods` are the methods verified in
    /// this step-up; `mfa_completed_at` and the strength are updated only if they include a second
    /// factor (the implementation must not downgrade a multi-factor session or restore MFA
    /// freshness with single-factor re-verification). The default implementation is an unsupported
    /// error (only the production sqlx implementation overrides it).
    async fn record_step_up(
        &self,
        _session_hash: &str,
        _methods: &[AuthenticationMethod],
        _verified_at: OffsetDateTime,
    ) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "record_step_up is not supported by this repository".to_string(),
        ))
    }
    /// Time a passkey re-verification last passed in this session (task #872; a condition for
    /// device registration).
    ///
    /// A login made with a passkey itself is known from `auth_time` and `authentication_methods`,
    /// so what this returns is the time verified with a passkey **afterwards** (step-up). The
    /// default implementation is `None` (keeps no record).
    async fn passkey_verified_at(&self, _session_hash: &str) -> Result<Option<OffsetDateTime>> {
        Ok(None)
    }
    async fn delete(&self, session_hash: &str) -> Result<()>;
    /// Deletes all SSO sessions of the given user (invalidating all sessions per user; F5).
    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<()>;

    /// Deletes the given user's SSO sessions **except one**, returning the count deleted
    /// (ADR-0045).
    ///
    /// Used when the user changes their own password.
    /// [`delete_all_for_user`](Self::delete_all_for_user) would **lock out the very user who
    /// changed it on the spot**. The reset-link path (`password_reset`) may delete everything
    /// because it is the path for "people who forgot the password", who have no session at hand to
    /// begin with. The two cannot be treated alike.
    ///
    /// The default implementation is an unsupported error (only the production sqlx implementation
    /// overrides it).
    async fn delete_all_for_user_except(
        &self,
        _user_id: Uuid,
        _keep_session_hash: &str,
    ) -> Result<u64> {
        Err(unsupported("delete_all_for_user_except"))
    }
    /// Deletes expired sessions (idle or absolute exceeded) in bulk and returns the count (GC).
    /// The default implementation does nothing (test fakes are not called).
    async fn delete_expired(&self, _now: OffsetDateTime) -> Result<u64> {
        Ok(0)
    }
}

/// Users' devices (task #872; ADR-0071) and which device an SSO session was created on.
#[async_trait]
pub trait UserDeviceRepository: Send + Sync {
    /// The user's registration of that device (`None` if absent).
    async fn find(&self, user_id: Uuid, device: &DeviceRef) -> Result<Option<UserDevice>>;
    /// Returns the user's registered devices in order of last use (newest first).
    async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<UserDevice>>;
    /// Registers one. If the same user already has the same mark, `Conflict`.
    async fn insert(&self, device: &UserDevice) -> Result<()>;
    /// Deletes one of the user's devices and returns the deleted row (`None` if the id is someone
    /// else's device).
    async fn delete(&self, user_id: Uuid, device_id: Uuid) -> Result<Option<UserDevice>>;
    /// Records a sign-in on this device (last used time, country, source).
    async fn touch(
        &self,
        device_id: Uuid,
        used_at: OffsetDateTime,
        country: Option<&CountryCode>,
        ip: Option<&str>,
    ) -> Result<()>;
    /// Deletes devices unused since before `cutoff` and returns the deleted rows (expiry).
    async fn delete_unused_before(&self, cutoff: OffsetDateTime) -> Result<Vec<UserDevice>>;

    /// Binds a device to an SSO session. Writes **only when not yet bound**, returning `true` if it
    /// wrote.
    async fn link_session(
        &self,
        session_hash: &str,
        device: &DeviceRef,
        country: Option<&CountryCode>,
        observed_at: OffsetDateTime,
    ) -> Result<bool>;
    /// The device bound to the SSO session (`None` if none).
    async fn session_device(&self, session_hash: &str) -> Result<Option<DeviceRef>>;
    /// Whether the user has signed in on this device before (excluding the current session, judged
    /// by remaining sessions).
    async fn seen_before(
        &self,
        user_id: Uuid,
        device: &DeviceRef,
        except_session_hash: &str,
    ) -> Result<bool>;
    /// `session_hash` of SSO sessions created on this device of the user (cut as collateral of
    /// revocation).
    async fn sessions_for_device(&self, user_id: Uuid, device: &DeviceRef) -> Result<Vec<String>>;
    /// Login names of active people in this tenant who have neither a registered device nor an
    /// authenticator app key (task #916; people who could not get in once the
    /// registered-devices-only setting is enabled). Sorted by name, at most 50.
    async fn home_members_without_trusted_device(&self, tenant_id: TenantId)
        -> Result<Vec<String>>;
}

/// Sign-in history the user sees (task #879; ADR-0073).
///
/// Every write is "a copy for the history", and failures never stop sign-in or token issuance
/// (callers log and continue).
#[expect(clippy::too_many_arguments, reason = "legacy")]
#[async_trait]
pub trait SignInHistoryRepository: Send + Sync {
    /// Writes a successful sign-in. If the same `sid` already exists, does nothing and returns
    /// `false` (a duplicate request).
    async fn record_success(&self, sign_in: &SignInSuccess) -> Result<bool>;
    /// Writes a refused sign-in.
    async fn record_failure(&self, failure: &SignInFailure) -> Result<()>;
    /// Writes that a token was issued to an app for a sign-in (`sid`) (from the second time on,
    /// advances the last time).
    async fn record_app_issue(
        &self,
        user_id: Uuid,
        tenant_id: TenantId,
        sid: &str,
        client_id: &str,
        issued_at: OffsetDateTime,
        refresh_issued: bool,
    ) -> Result<()>;
    /// Writes that a refresh token was used to refresh. Source and self-identification are those of
    /// **whoever sent the refresh**.
    async fn record_refresh_use(
        &self,
        sid: &str,
        client_id: &str,
        used_at: OffsetDateTime,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<()>;
    /// Writes that a used-up refresh token came again.
    async fn record_refresh_reuse(
        &self,
        sid: &str,
        client_id: &str,
        detected_at: OffsetDateTime,
    ) -> Result<()>;
    /// Returns the user's history, newest first (passing `before` returns only entries older than
    /// that id).
    async fn list_for_user(
        &self,
        user_id: Uuid,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<SignInRecord>>;
    /// How each sign-in (`sids`) was used by apps. The refresh state is decided at `now`.
    async fn app_usage(
        &self,
        user_id: Uuid,
        sids: &[String],
        now: OffsetDateTime,
    ) -> Result<Vec<SignInAppUse>>;
}

/// SSH public keys registered by users (task #885; ADR-0072). Keys are held per organization where
/// registered.
#[async_trait]
pub trait UserSshKeyRepository: Send + Sync {
    /// Returns the keys the user registered in that organization, newest registration first.
    async fn list_for_user(&self, tenant_id: TenantId, user_id: Uuid) -> Result<Vec<UserSshKey>>;
    /// Registers one. If the same organization already has a key with the same fingerprint,
    /// `Conflict` (even another user's key).
    async fn insert(&self, key: &UserSshKey) -> Result<()>;
    /// Deletes one of the user's keys and returns the deleted row (`None` if the id is someone
    /// else's key or another organization's).
    async fn delete(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        key_id: Uuid,
    ) -> Result<Option<UserSshKey>>;
    /// The list handed to distributing machines. Only keys of **active users** who are **active
    /// members of that organization** (keys of stopped users or users removed from the organization
    /// are not output). Sorted by user name, then registration.
    async fn list_distributable(&self, tenant_id: TenantId) -> Result<Vec<DistributedSshKey>>;
}

/// Binding between SSO sessions and device keys (DBSC; task #887; ADR-0074). Stored in
/// `sso_session_contexts`.
#[async_trait]
pub trait SessionKeyBindingRepository: Send + Sync {
    /// The binding (`None` if none).
    async fn find(&self, session_hash: &str) -> Result<Option<SessionKeyBinding>>;
    /// Binds. Writes **only when not yet bound**, returning `true` if it wrote.
    async fn bind(&self, session_hash: &str, binding: &SessionKeyBinding) -> Result<bool>;
    /// Records a refresh signed with the key.
    async fn record_refresh(&self, session_hash: &str, at: OffsetDateTime) -> Result<()>;
}

/// Reads for the "status" the user sees (task #896; ADR-0078). Read-only; writes nothing.
#[async_trait]
pub trait SecurityStatusQuery: Send + Sync {
    /// Context per sign-in state of the user (sign-in states without a context row are not
    /// returned).
    async fn session_contexts(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<crate::domain::security_status::SessionContextStatus>>;
    /// Token kinds per app. Returns apps with consent, apps with valid refresh tokens, and
    /// apps issued tokens since `recent_since`, sorted by name.
    async fn app_tokens(
        &self,
        user_id: Uuid,
        now: OffsetDateTime,
        recent_since: OffsetDateTime,
    ) -> Result<Vec<crate::domain::security_status::AppTokenStatus>>;
    /// Warnings since `since`.
    async fn warnings(
        &self,
        user_id: Uuid,
        since: OffsetDateTime,
    ) -> Result<crate::domain::security_status::SecurityWarnings>;
}
