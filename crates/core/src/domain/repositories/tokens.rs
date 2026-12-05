//! Authorization codes, password reset and verification tokens, signing keys, refresh tokens, consents and revocation.

use super::*;

#[async_trait]
pub trait AuthorizationCodeRepository: Send + Sync {
    async fn create(&self, code: &AuthorizationCode) -> Result<()>;
    /// Atomically consumes it one-time. If the issuing tenant matches and it is unused and
    /// unexpired, sets `used_at` and returns that code. If already used, expired, nonexistent, or
    /// issued by another tenant, `None` (the caller treats it as reuse detection).
    async fn consume(
        &self,
        tenant_id: TenantId,
        hash: &AuthorizationCodeHash,
        used_at: OffsetDateTime,
    ) -> Result<Option<AuthorizationCode>>;
    /// Looks up an **already consumed** code by hash (SEC8). Used when `consume` returns `None` to
    /// distinguish "real reuse" from "nonexistent / expired". Unconsumed, nonexistent, deleted
    /// after expiry, and issued by another tenant all give `None`.
    async fn find_used(
        &self,
        tenant_id: TenantId,
        hash: &AuthorizationCodeHash,
    ) -> Result<Option<AuthorizationCode>>;
    /// On logout, immediately revokes all unconsumed, unexpired codes of the user (sets `used_at`).
    async fn revoke_all_active_for_user(&self, user_id: Uuid, now: OffsetDateTime) -> Result<()>;
}

/// Persistence of password reset tokens (MT18). The DB stores only the SHA-256 hash.
/// A per-user security operation, so no tenant_id is taken (see the module comment;
/// the use case enforces the tenant boundary by matching `users.tenant_id`).
#[async_trait]
pub trait PasswordResetTokenRepository: Send + Sync {
    async fn create(&self, token: &PasswordResetToken) -> Result<()>;
    /// Atomically consumes it one-time. If unused and unexpired, sets `used_at` and returns the
    /// row. Used, expired, or nonexistent gives `None`.
    async fn consume(
        &self,
        token_hash: &str,
        used_at: OffsetDateTime,
    ) -> Result<Option<PasswordResetToken>>;
    /// Looks up **without consuming** (only unused and unexpired ones; ADR-0062).
    ///
    /// Used by the screen opening the link to know "whose link, for what purpose". ⚠ **Merely
    /// opening it must not consume it** — a link pasted in a chat is fetched by a preview bot
    /// before the recipient. Deferring consumption to the POST (the operation that actually sets
    /// credentials) keeps the link alive even if it was fetched first.
    ///
    /// The default implementation is `Ok(None)` (fakes without this lookup do not reveal the link's
    /// contents).
    async fn find_active(
        &self,
        _token_hash: &str,
        _now: OffsetDateTime,
    ) -> Result<Option<PasswordResetToken>> {
        Ok(None)
    }
    /// Revokes all unused tokens of the user (sets `used_at`; used for replacement on reissue).
    async fn invalidate_all_for_user(&self, user_id: Uuid, now: OffsetDateTime) -> Result<()>;
}

/// History of retired password hashes (AP7's reuse prohibition).
///
/// The current password is in `users.password_hash`, so only **replaced hashes** are pushed here
/// (holding a copy would let history and current drift on a missed update). A per-user security
/// operation, so no tenant_id is taken (the use case enforces the tenant boundary by matching
/// `users.tenant_id`).
#[async_trait]
pub trait PasswordHistoryRepository: Send + Sync {
    /// Pushes one retired hash and deletes old rows, keeping only `retain`.
    ///
    /// Pushing and pruning are not separated because if only one ran, history would grow
    /// monotonically or, conversely, fall below the count needed for decisions (callers are not
    /// trusted to keep the order).
    async fn push(
        &self,
        user_id: Uuid,
        password_hash: &str,
        retired_at: OffsetDateTime,
        retain: u32,
    ) -> Result<()>;
    /// Returns up to `limit` retired hashes, newest first.
    async fn recent(&self, user_id: Uuid, limit: u32) -> Result<Vec<String>>;
}

/// Persistence of email verification tokens (SEC6b). The DB stores only the SHA-256 hash. The same
/// one-time pattern as `PasswordResetTokenRepository` (no tenant_id; the use case enforces the
/// tenant boundary by matching `users.tenant_id`).
#[async_trait]
pub trait EmailVerificationTokenRepository: Send + Sync {
    async fn create(&self, token: &EmailVerificationToken) -> Result<()>;
    /// Atomically consumes it one-time. If unused and unexpired, sets `used_at` and returns the
    /// row. Used, expired, or nonexistent gives `None`.
    async fn consume(
        &self,
        token_hash: &str,
        used_at: OffsetDateTime,
    ) -> Result<Option<EmailVerificationToken>>;
    /// Revokes all unused tokens of the user (used for replacement on resend).
    async fn invalidate_all_for_user(&self, user_id: Uuid, now: OffsetDateTime) -> Result<()>;
}

#[async_trait]
pub trait SigningKeyRepository: Send + Sync {
    async fn insert(&self, key: &SigningKey) -> Result<()>;
    /// Inserts `key` **only if there is no key that can sign right now** (an exclusive insert for
    /// bootstrap only). The condition is the same as `find_active` (ACTIVE and within validity) —
    /// successor keys that are merely published, or keys left ACTIVE after expiring, do not count
    /// as "a key exists". Returns `true` if inserted, `false` if a key that can sign already
    /// existed and nothing was done. "Check existence → insert" runs in an exclusive section, and
    /// the implementation guarantees keys are not generated twice even when several instances start
    /// at once (SEC5).
    async fn insert_if_no_active(&self, key: &SigningKey) -> Result<bool>;
    /// Returns the ACTIVE key used for new signatures.
    async fn find_active(&self) -> Result<Option<SigningKey>>;
    /// Returns the keys published in JWKS (ACTIVE + RETIRED with not_after in the future).
    async fn list_published(&self) -> Result<Vec<SigningKey>>;
    async fn find_by_kid(&self, kid: &str) -> Result<Option<SigningKey>>;
    /// Returns all keys in descending creation order (for the admin screen).
    async fn list_all(&self) -> Result<Vec<SigningKey>>;
    /// Updates the status (ACTIVE → RETIRED etc.). `NotFound` if there is no target.
    async fn update_status(&self, kid: &str, status: SigningKeyStatus) -> Result<()>;
    /// Deletes a key. Callers must forbid deleting ACTIVE keys.
    async fn delete(&self, kid: &str) -> Result<()>;
}

/// Persistence of refresh tokens (design spec §9.1). The DB stores the SHA-256 hash.
#[async_trait]
pub trait RefreshTokenRepository: Send + Sync {
    /// Stores a new refresh token (`token.tenant_id` = issuing tenant).
    async fn create(&self, token: &RefreshToken) -> Result<()>;
    /// Finds by hash the row whose issuing tenant matches. Nonexistent or issued by another tenant
    /// gives `None` (prevents tokens issued by tenant A from being used at tenant B; ADR-0009 §6).
    async fn find_by_hash(
        &self,
        tenant_id: TenantId,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>>;
    /// Revokes the token with the given hash (sets `revoked_at`). Returns the number of rows
    /// revoked. No error if nonexistent or already revoked (idempotent; `0` in that case).
    ///
    /// It returns the row count so `/revoke` can tell "whether it was revoked as a refresh_token"
    /// (RFC 7009 §2.1; if it could not be revoked, it must be retried as an access_token).
    async fn revoke(&self, token_hash: &str, revoked_at: OffsetDateTime) -> Result<u64>;
    /// Searches the chain by `parent_hash` and returns `true` if one exists (revoked or not).
    /// Used in reuse detection to check whether a double issuance from the same parent occurred.
    async fn exists_by_parent_hash(&self, parent_hash: &str) -> Result<bool>;
    /// Revokes in bulk the token family issued from the same authorization grant (SEC8).
    /// `family_hash` is the value of
    /// [`RefreshToken::family_hash`](crate::domain::refresh_token::RefreshToken::family_hash) or
    /// the SHA-256 of the authorization code. Returns the number of rows revoked (recorded in
    /// audit).
    ///
    /// Revoking only the token presented when reuse is detected would leave **descendants rotated
    /// from it still valid** (if the attacker exchanged first, the attacker's side survives). RFC
    /// 6819 §5.2.2.3 / OAuth 2.1 require revoking tokens from the same grant together.
    async fn revoke_family(
        &self,
        tenant_id: TenantId,
        family_hash: &str,
        revoked_at: OffsetDateTime,
    ) -> Result<u64>;
    /// Revokes all **currently usable** refresh tokens of the given user (unrevoked and
    /// `expires_at > revoked_at`) (invalidating all sessions per user; F5). Returns the number of
    /// rows revoked (shown in audit and on screen; for ADR-0047's reissue, the count is shown to
    /// users and admins as is so that "there were 0 targets" is not mistaken for "it did not
    /// work").
    ///
    /// **Expired rows are not touched.** They can no longer refresh, so dropping them changes
    /// nothing, and counting them would diverge from the number shown by
    /// [`count_active_for_user`](Self::count_active_for_user) (the screen would say "disabled" with
    /// 0 shown). The range uses the same condition as `count_active_for_user`.
    ///
    /// **Not filtered by tenant.** A refresh token is the user's credential, and one person may
    /// authorize apps in several tenants (same reason as `revoke_all_for_session`). To drop per
    /// tenant, use [`revoke_all_for_user_in_tenant`](Self::revoke_all_for_user_in_tenant).
    async fn revoke_all_for_user(&self, user_id: Uuid, revoked_at: OffsetDateTime) -> Result<u64>;

    /// Returns the number of **currently usable** refresh tokens of the given user (unrevoked and
    /// `expires_at > now`). Used by the admin console to show "whether there is anything to act on"
    /// before a reissue (ADR-0047).
    ///
    /// **Not filtered by tenant.** The counted range matches what
    /// [`revoke_all_for_user`](Self::revoke_all_for_user) drops (so the shown count and the result
    /// of pressing the button refer to the same range). Expired ones are not counted because they
    /// can no longer refresh and are not "live keys".
    async fn count_active_for_user(&self, user_id: Uuid, now: OffsetDateTime) -> Result<u64>;

    /// Revokes the refresh tokens born from **one SSO session** (ADR-0044).
    /// Returns the number of rows revoked (recorded in audit).
    ///
    /// `sid` is the value [`sid_of`](crate::domain::sso_session::sid_of) derives from
    /// `session_hash`; it is carried at issuance and inherited through rotation. So it points only
    /// at tokens from "that login on that device".
    ///
    /// **Not filtered by tenant.** `SsoSession` has no tenant (it is per user), so one session may
    /// authorize clients in several tenants. Adding the tenant as a condition would **miss some** —
    /// and missed tokens would keep refreshing while still pointing at the session that was
    /// supposedly cut. Filtering together with `user_id` is safe enough.
    async fn revoke_all_for_session(
        &self,
        user_id: Uuid,
        sid: &str,
        revoked_at: OffsetDateTime,
    ) -> Result<u64>;

    /// Revokes in bulk the refresh tokens issued in the given tenant (suspending a guest; MT24).
    ///
    /// Unlike revoking everything per user ([`revoke_all_for_user`](Self::revoke_all_for_user)), it
    /// **does not hinder use in other tenants**. Suspending a guest is a measure for one tenant and
    /// must not drag in the tokens that user uses in their home tenant.
    async fn revoke_all_for_user_in_tenant(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        revoked_at: OffsetDateTime,
    ) -> Result<()>;

    /// Revokes the refresh tokens issued to **one client** in the given tenant (unlinking; G10).
    ///
    /// The unit for when a user unlinks one app, so other apps in the same tenant are not dragged
    /// in. Revoking everything per tenant
    /// ([`revoke_all_for_user_in_tenant`](Self::revoke_all_for_user_in_tenant)) is a measure for
    /// admins suspending guests, a different purpose.
    async fn revoke_all_for_user_and_client(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        client_id: &str,
        revoked_at: OffsetDateTime,
    ) -> Result<()>;
}

/// Persistence of scopes a user consented to for a client (F3: Consent).
#[async_trait]
pub trait ClientConsentRepository: Send + Sync {
    /// Returns the consent record for `(user_id, tenant_id, client_id)`. `None` if it does not
    /// exist.
    async fn find(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<Option<ClientConsent>>;
    /// UPSERTs a consent record (overwrites if the scope changed).
    async fn upsert(&self, consent: &ClientConsent) -> Result<()>;
    /// Revokes consent (idempotently does nothing if it does not exist).
    async fn revoke(&self, tenant_id: TenantId, user_id: Uuid, client_id: &str) -> Result<()>;
    /// Returns all consent records of the user in the given tenant (for the consent revocation
    /// screen and admin).
    async fn list_for_user(&self, tenant_id: TenantId, user_id: Uuid)
        -> Result<Vec<ClientConsent>>;
}

/// Persistent queue of back-channel logout send requests (G5).
///
/// Logout handling (synchronous) only enqueues requests with [`enqueue`](Self::enqueue); a worker
/// takes them out with [`claim_due`](Self::claim_due) and sends them. A split that satisfies both
/// "HTTP send success or failure never delays the logout response" and "unsent requests are not
/// lost even if the process dies".
#[async_trait]
pub trait BackchannelLogoutDeliveryRepository: Send + Sync {
    /// Enqueues send requests in bulk (an empty slice does nothing).
    async fn enqueue(&self, deliveries: &[BackchannelLogoutDelivery]) -> Result<()>;

    /// Takes out requests due to be sent, **advancing the attempt count and pushing back the next
    /// time** (an atomic claim).
    ///
    /// Targets are rows that are "unsent", "`next_attempt_at <= now`", and
    /// "`attempts < max_attempts`". Splitting take-out and update would send the same row twice
    /// (duplicate delivery from the RP's view), so the implementation does it atomically. Returned
    /// rows reflect the updated state (`attempts` already incremented).
    async fn claim_due(
        &self,
        now: OffsetDateTime,
        max_attempts: i32,
        limit: u32,
    ) -> Result<Vec<BackchannelLogoutDelivery>>;

    /// Records a successful send (sets `delivered_at`).
    async fn mark_delivered(&self, id: Uuid, delivered_at: OffsetDateTime) -> Result<()>;

    /// Records a failed send (next attempt time and the latest failure reason). The attempt count
    /// was already incremented in [`claim_due`](Self::claim_due), so it is not advanced here.
    async fn mark_failed(
        &self,
        id: Uuid,
        next_attempt_at: OffsetDateTime,
        error: &str,
    ) -> Result<()>;

    /// Deletes old settled rows (sent successfully, or reached the attempt limit) and returns the
    /// count.
    async fn purge_settled(&self, older_than: OffsetDateTime, max_attempts: i32) -> Result<u64>;
}

/// jti revocation list of access tokens (F5: token management).
/// JWTs are self-contained, so managing jti in this table achieves immediate revocation.
#[async_trait]
pub trait RevokedAccessTokenRepository: Send + Sync {
    /// Adds a jti to the revocation list (idempotent).
    async fn revoke(&self, token: &RevokedAccessToken) -> Result<()>;
    /// Whether the given jti is in the revocation list.
    async fn is_revoked(&self, jti: &str) -> Result<bool>;
}
