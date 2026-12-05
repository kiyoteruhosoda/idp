//! Users and their login identifiers.

use super::*;

#[async_trait]
pub trait UserRepository: Send + Sync {
    /// Creates a user (`user.tenant_id` = home tenant). Creating the HOME membership at the same
    /// time is the use case's responsibility (ADR-0009 §3).
    async fn create(&self, user: &User) -> Result<()>;
    /// Resolves by the globally unique internal ID (the tenant boundary is enforced by the caller
    /// via the home check and membership checks; see the module comment).
    async fn find_by_id(&self, id: Uuid) -> Result<Option<User>>;
    /// Finds by the externally visible identifier `sub` (used by `/userinfo`; globally unique).
    async fn find_by_sub(&self, sub: Uuid) -> Result<Option<User>>;
    /// Finds a user whose home is `tenant_id` by email (the unique key is `(tenant_id, email)`).
    async fn find_by_email(&self, tenant_id: TenantId, email: &str) -> Result<Option<User>>;
    /// Finds a user whose home is `tenant_id` by preferred_username.
    async fn find_by_username(&self, tenant_id: TenantId, username: &str) -> Result<Option<User>>;
    /// Resolves a user from **a value entered in the login field** (AP8).
    ///
    /// Looks up active rows of the registry (`user_login_identifiers`) by per-type normalized keys,
    /// falling back to `users.preferred_username` if none. Multiple login identifiers are a change
    /// that "adds ways to read the input", not one that "adds ways to look up users", so each login
    /// path sees **only this one**, and where it looked is kept inside the implementation.
    ///
    /// The default implementation delegates to `find_by_username` (test fakes without a registry
    /// resolve only by `preferred_username`, as before).
    async fn find_by_login_identifier(
        &self,
        tenant_id: TenantId,
        input: &str,
    ) -> Result<LoginIdentifierMatch> {
        Ok(self.find_by_username(tenant_id, input.trim()).await?.into())
    }
    /// Resolves an ACTIVE GUEST of the tenant from a value entered on **the joined tenant's login
    /// screen** (ADR-0009 §8).
    ///
    /// Guest identifiers live in the home tenant's registry, so [`Self::find_by_login_identifier`],
    /// which searches the requested tenant's registry, does not find them. This looks up "valid
    /// identifiers **in the home tenant** of users with an ACTIVE GUEST membership in `tenant_id`".
    ///
    /// Called only from login paths, and **only when resolution in the home tenant found nothing**
    /// ([`crate::application::login_user_resolution::resolve_login_user`]). The home tenant is
    /// decided first so that merely having a guest with an identifier of the same value join does
    /// not make the tenant's HOME user "ambiguous" and lock them out.
    ///
    /// The default implementation is `NotFound` (test fakes without memberships resolve only in the
    /// home tenant, as before).
    async fn find_active_guest_by_login_identifier(
        &self,
        _tenant_id: TenantId,
        _input: &str,
    ) -> Result<LoginIdentifierMatch> {
        Ok(LoginIdentifierMatch::not_found())
    }
    /// From **the joined tenant's password reset** (`/{tenant_id}/forgot-password`), looks up an
    /// ACTIVE GUEST of that tenant by `users.email` (MT26).
    ///
    /// Unlike login, reset **looks up by `users.email`, not by the registry
    /// (`user_login_identifiers`)**. It is the mail destination itself, and must work even in
    /// tenants that have not enabled email login (ADR-0025 §5). So
    /// [`Self::find_active_guest_by_login_identifier`] cannot be used, and this lookup is needed
    /// separately.
    ///
    /// The condition is the same as guest resolution: "ACTIVE GUEST of the requested tenant × home
    /// tenant ACTIVE". **If several people match, no one is returned** — `users.email` is unique
    /// only within a tenant, and guests from different home tenants can share an address. Since it
    /// cannot be decided whom to send to, nothing is sent (the response is always `Accepted`, so
    /// from the user's view the behavior is the same: "no mail arrives").
    ///
    /// The default implementation is `Ok(None)` (test fakes without memberships resolve only in the
    /// home tenant).
    async fn find_active_guest_by_email(
        &self,
        _tenant_id: TenantId,
        _email: &str,
    ) -> Result<Option<User>> {
        Ok(None)
    }
    /// Looks up **the invitee of a guest invitation** by `users.email` (ADR-0061). Searches across
    /// tenants.
    ///
    /// The invitee is a user whose home is another tenant, so they are not within what the joined
    /// tenant's admin can see (their own tenant's roster). **What the inviter knows is the
    /// invitee's email address.**
    ///
    /// ⚠ **`users.email` is unique only within a tenant** (`(tenant_id, email)`). When users with
    /// the same address exist in two tenants, whom to invite cannot be decided, so **no one is
    /// returned** (the same judgment as password reset's [`Self::find_active_guest_by_email`];
    /// picking one while ambiguous would let index details decide the invitee). Callers guide
    /// toward specifying by internal ID.
    ///
    /// Only **ACTIVE users × home tenant ACTIVE** are counted. Someone who cannot get in even if
    /// invited is not a candidate, and counting them would mean "a single stopped user with the
    /// same address makes the only invitable person uninvitable" (MT26 imposes the state in SQL for
    /// the same reason).
    ///
    /// The default implementation is `Ok(None)` (with test fakes lacking this lookup, invitations
    /// pass only by internal ID).
    async fn find_active_user_by_email_across_tenants(&self, _email: &str) -> Result<Option<User>> {
        Ok(None)
    }
    /// **When the home tenant is known**, looks up only that tenant's registry (ADR-0029).
    ///
    /// Called from login paths only when the input has the form `local@domain` and that domain
    /// resolved to a single tenant via [`TenantDomainRepository::find_tenant_by_domain`]
    /// (home realm discovery). `home_tenant_id` is the home tenant determined that way.
    ///
    /// The resolution condition is the same as [`Self::find_active_guest_by_login_identifier`],
    /// "ACTIVE member in the requested tenant × home tenant ACTIVE", but **it does not filter by
    /// membership kind** (with the home tenant decided, HOME and GUEST can be treated alike). When
    /// the requested tenant itself owns the domain it also goes through this path, and that user is
    /// resolved as a HOME member.
    ///
    /// **Ambiguity cannot arise in principle on this path.** Only one tenant's registry is
    /// searched, and within it one normalized value belongs to one person (migration 0041). The
    /// cross scan of guests ([`Self::find_active_guest_by_login_identifier`]) is the cause of "two
    /// guests with the same name joining locks both out", so avoiding it is itself the purpose of
    /// this method.
    ///
    /// The default implementation is `NotFound` (test fakes without domains go through only the old
    /// resolution).
    async fn find_member_by_login_identifier(
        &self,
        _tenant_id: TenantId,
        _home_tenant_id: TenantId,
        _input: &str,
    ) -> Result<LoginIdentifierMatch> {
        Ok(LoginIdentifierMatch::not_found())
    }
    /// Updates the login failure count and lock expiry (lock policy, design spec §4.3).
    ///
    /// **Not used to record failures** (use [`Self::record_login_failure`]). Reading the value,
    /// adding 1, and writing it back would miss concurrent attempts. This is limited to writing
    /// absolute values, such as "reset on success" or "unlock by an admin".
    async fn update_login_state(
        &self,
        id: Uuid,
        failed_login_count: i32,
        locked_until: Option<OffsetDateTime>,
    ) -> Result<()>;
    /// Records one login failure and returns the state after recording (SEC13).
    ///
    /// Increments and decides the lock **in one statement**. With "read → +1 → write back", N
    /// attempts arriving concurrently read the same value, and N failures could advance the count
    /// by only 1, never reaching the lock threshold. The lock is one layer of defense in depth
    /// (separate from per-IP rate limiting), so nothing is missed.
    ///
    /// The lock decision is not left to the caller because the failure count compared against the
    /// threshold **is only correctly known inside this UPDATE**.
    async fn record_login_failure(
        &self,
        id: Uuid,
        lockout: LockoutPolicy,
        now: OffsetDateTime,
    ) -> Result<LoginFailureRecord>;
    /// Updates the password hash and clears `must_change_password` (password change, ADR-0009 §5).
    ///
    /// Rewrites **only if the current hash is still `expected_current_hash`**, returning `true` if
    /// it rewrote. `false` means "another request changed the password between the read and the
    /// write".
    ///
    /// It is conditional because history (AP7) is meaningful only with hashes that were **actually
    /// replaced**. With an unconditional UPDATE, two change requests arriving at once read the same
    /// current hash, the later one overwrites, and **both push the same old hash into history** —
    /// the password written first remains neither current nor in history, and could be reused right
    /// away.
    async fn update_password(
        &self,
        id: Uuid,
        expected_current_hash: &str,
        password_hash: &str,
    ) -> Result<bool>;
    /// Updates the password hash and **sets** `must_change_password` (reissue by an admin; the user
    /// is made to change it at next login; ADR-0009 §5). Condition and return value are the same as
    /// [`Self::update_password`].
    async fn reset_password_forced(
        &self,
        id: Uuid,
        expected_current_hash: &str,
        password_hash: &str,
    ) -> Result<bool>;
    /// Updates the user's status (ACTIVE / DISABLED / LOCKED) (enabling / disabling by an admin).
    async fn update_status(&self, id: Uuid, status: UserStatus) -> Result<()>;
    /// Clears provisional registration (the user set credentials via the setup link; ADR-0064).
    /// Idempotent.
    ///
    /// The default implementation is an unsupported error (same policy as `update_theme`; only the
    /// production sqlx implementation and test fakes exercising provisional registration override
    /// it). ⚠ Callers call it **only for provisional users**.
    async fn finish_setup(&self, _id: Uuid) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "finish_setup is not supported by this repository".to_string(),
        ))
    }
    /// Deletes a user (deletion by an admin; related rows are cleaned up by DB FK CASCADE / SET
    /// NULL).
    async fn delete(&self, id: Uuid) -> Result<()>;
    /// Sets the email-verified flag (when a self-registered account's confirmation link is
    /// consumed; SEC6b).
    async fn mark_email_verified(&self, id: Uuid) -> Result<()>;
    /// Updates the display language setting (MT20; `None` clears it).
    async fn update_language(&self, id: Uuid, language: Option<&str>) -> Result<()>;
    /// Updates the color scheme setting (`light` / `dark` / `system`; `None` clears it). The
    /// default implementation is an unsupported error (only the production sqlx implementation
    /// overrides it; test fakes are not called).
    async fn update_theme(&self, _id: Uuid, _theme: Option<&str>) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "update_theme is not supported by this repository".to_string(),
        ))
    }
    /// Updates the display name (`users.name`) (self-service; `None` clears the display name =
    /// `NULL`). The default implementation is an unsupported error (only the production sqlx
    /// implementation overrides it; test fakes are not called).
    async fn update_name(&self, _id: Uuid, _name: Option<&str>) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "update_name is not supported by this repository".to_string(),
        ))
    }
    /// Updates the profile (email, login identifier, display name) together (edit by an admin;
    /// MT25). `None` for `preferred_username` / `name` means "clear (`NULL`)". Violations of the
    /// in-tenant unique constraints `(tenant_id, email)` / `(tenant_id, preferred_username)` return
    /// `Conflict`. The default implementation is an unsupported error (same policy as
    /// `update_name`; only the production sqlx implementation overrides it).
    async fn update_profile(
        &self,
        _id: Uuid,
        _email: &str,
        _preferred_username: Option<&str>,
        _name: Option<&str>,
    ) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "update_profile is not supported by this repository".to_string(),
        ))
    }
    /// **Promotes** an alias email row in the registry **to the primary email row** (ADR-0052).
    ///
    /// Promotion is a swap: replacing `users.email`, demoting the current primary email row, and
    /// promoting the chosen row are done **in the same transaction**. Failing midway would leave
    /// zero primary email rows (losing the destination) or two (the UNIQUE on
    /// `primary_email_of_user` prevents that, so the write fails).
    ///
    /// When the target is not found, does not belong to the user, is not an email type, or is the
    /// primary login identifier, returns `false` (returns without writing anything).
    ///
    /// The default implementation is an unsupported error (same policy as `update_profile`; only
    /// the production sqlx implementation overrides it).
    async fn promote_primary_email(&self, _user_id: Uuid, _identifier_id: Uuid) -> Result<bool> {
        Err(crate::domain::error::DomainError::Repository(
            "promote_primary_email is not supported by this repository".to_string(),
        ))
    }
}

/// Persistence of the login identifier registry (AP8; `user_login_identifiers`).
///
/// Resolution (lookup at login) lives in [`UserRepository::find_by_login_identifier`]; only **admin
/// operations** (list, add, enable/disable, delete, profile sync) are here. The read hot path and
/// admin writes have different concerns; the same split as `AuditLogSink` and `AuditLogQuery`.
///
/// Default implementations behave as "the registry is empty" (for test fakes without a registry;
/// same policy as AP9's [`UserAuthenticatorRepository`]).
#[async_trait]
pub trait UserLoginIdentifierRepository: Send + Sync {
    /// Registers an identifier. A duplicate `normalized_value` within the tenant gives `Conflict`
    /// (**independent of type**; one normalized value belongs to one person; migration 0041).
    async fn create(&self, _identifier: &UserLoginIdentifier) -> Result<()> {
        Err(crate::domain::error::DomainError::Repository(
            "create is not supported by this repository".to_string(),
        ))
    }
    /// Lists a user's identifiers by type and registration order (including inactive rows; for the
    /// admin screen).
    async fn list_for_user(&self, _user_id: Uuid) -> Result<Vec<UserLoginIdentifier>> {
        Ok(Vec::new())
    }
    /// Looks up by internal ID (the caller checks the tenant boundary).
    async fn find_by_id(&self, _id: Uuid) -> Result<Option<UserLoginIdentifier>> {
        Ok(None)
    }
    /// Toggles enabled/disabled. `false` if the target (`(id, user_id)`) does not exist.
    async fn set_active(&self, _id: Uuid, _user_id: Uuid, _is_active: bool) -> Result<bool> {
        Ok(false)
    }
    /// Deletes an identifier. `false` if the target (`(id, user_id)`) does not exist.
    async fn delete(&self, _id: Uuid, _user_id: Uuid) -> Result<bool> {
        Ok(false)
    }
}
