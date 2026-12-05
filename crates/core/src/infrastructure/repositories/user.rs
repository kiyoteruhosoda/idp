//! sqlx implementation of `UserRepository`. UUIDs are read and written as canonical CHAR(36) strings.

use crate::domain::authentication_policy::LockoutPolicy;
use crate::domain::error::{DomainError, Result};
use crate::domain::login_identifier::LoginIdentifierMatch;
use crate::domain::repositories::UserRepository;
use crate::domain::tenant::TenantId;
use crate::domain::user::{LoginFailureRecord, User};
use crate::domain::values::{MembershipStatus, MembershipType, UserStatus};
use crate::infrastructure::db::Db;
use assay_contracts::utc::{from_naive_utc, UtcInstant};
use async_trait::async_trait;
use sqlx::mysql::MySqlRow;
use sqlx::{MySql, QueryBuilder, Row};
use time::{OffsetDateTime, PrimitiveDateTime};
use uuid::Uuid;

mod repository;

pub struct SqlxUserRepository {
    pool: Db,
}

impl SqlxUserRepository {
    pub fn new(pool: Db) -> Self {
        Self { pool }
    }

    /// Body shared by the 2 resolutions that look up the registry (`user_login_identifiers`) (AP8, ADR-0009 §8).
    ///
    /// **If it matches multiple users, nobody is returned** (`Ambiguous` of [`LoginIdentifierMatch::Unresolved`],
    /// distinguished from "absent"; MT25). Within a tenant one normalized value belongs to one person
    /// (migration 0041), but normalization differs per type, so one input expands to several normalized values,
    /// and an input may be "A as a username, B as a phone number" (guest resolution also crosses the owning
    /// tenant).
    /// Choosing one with `LIMIT 1` would let the index decide which is returned. Rather than letting
    /// an ambiguous input authenticate, we choose not to (candidate generation also makes it unlikely;
    /// [`crate::domain::login_identifier::lookup_candidates`]).
    async fn resolve_login_identifier(
        &self,
        scope: IdentifierScope,
        tenant_id: TenantId,
        input: &str,
    ) -> Result<LoginIdentifierMatch> {
        let candidates = crate::domain::login_identifier::lookup_candidates(input);
        if candidates.is_empty() {
            return Ok(LoginIdentifierMatch::not_found());
        }
        let sql = login_identifier_sql(scope, candidates.len());
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
        for bind in scope.binds(tenant_id) {
            query = query.bind(bind);
        }
        for (kind, normalized) in &candidates {
            query = query.bind(kind.as_str()).bind(normalized.clone());
        }
        let rows = query.fetch_all(&self.pool).await.map_err(repo_err)?;
        match rows.len() {
            0 => Ok(LoginIdentifierMatch::not_found()),
            1 => map_row(&rows[0]).map(LoginIdentifierMatch::Resolved),
            _ => {
                // Ambiguous. The login path also records it in the audit log (`UnresolvedReason::audit_code`), but registration/rename
                // availability checks pass through here without an audit entry, so it is also logged operationally (the value is PII and not output).
                tracing::warn!(
                    tenant_id = %tenant_id,
                    "login identifier resolved to multiple users; refusing to authenticate"
                );
                Ok(LoginIdentifierMatch::ambiguous())
            }
        }
    }
}

/// Range of the registry lookup (ADR-0009 §8, ADR-0029). The login path chooses "look up as the owning tenant, as a guest of
/// the joined tenant, or restricted to the owning tenant determined by domain". Expressing it as an enum instead of
/// passing SQL fragments around as arguments closes the buildable shapes to these 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentifierScope {
    /// Registry of the owning tenant (`user_login_identifiers.tenant_id` = requested tenant).
    /// Uses the index matching the lookup, `user_login_identifiers_lookup_idx (tenant_id, type, normalized value)`
    /// (migration 0041 removed the type from the unique key, so the index became separate).
    Home,
    /// Looks up users participating in the requested tenant as ACTIVE GUESTs in **that user's owning tenant's**
    /// registry.
    ActiveGuest,
    /// When the owning tenant **is known** (determined from the domain; ADR-0029), looks up only that tenant's
    /// registry. Being an ACTIVE member of the requested tenant (HOME or GUEST) is
    /// required, as with [`Self::ActiveGuest`].
    ///
    /// **Ambiguity cannot arise in this range by construction.** Only one tenant's registry is looked up, and within it
    /// one normalized value belongs to one person (migration 0041). Guests are not scanned across, so
    /// however many guests with the same name participate, they don't interfere with each other.
    MemberWithHomeTenant(TenantId),
}

impl IdentifierScope {
    /// JOINs and WHERE following `FROM user_login_identifiers i JOIN users u ...`. Filters other than the candidates' IN clause
    /// go here, and it ends with a condition (the IN clause is appended with ` AND`).
    ///
    /// `ActiveGuest`'s `i.tenant_id = u.tenant_id` makes explicit the registry invariant "identifiers are registered in the
    /// owning tenant"; without it, rows registered in other tenants could resolve.
    ///
    /// `home.status = 'ACTIVE'` (owning tenant active) is also required (ADR-0009 §8). Disabling the owning tenant is
    /// the operation "stop that organization's users", not something that leaves a back door via joined tenants.
    /// `Home` doesn't need the same condition because its requested tenant = owning tenant, and the middleware
    /// (`TenantResolutionService`) already stops `DISABLED` with a 404. The same rule seen
    /// from the membership side is `TenantMembershipRepository::is_active_member`.
    ///
    /// Unlike `Home`, `ActiveGuest` doesn't use the lookup index (`user_login_identifiers_lookup_idx`
    /// = `(tenant_id, type, normalized value)`); it goes
    /// from the tenant's ACTIVE GUEST memberships
    /// (`tenant_memberships_tenant_type_status_idx (tenant_id, membership_type, status)`,
    /// migration 0040) to the user's identifiers (index on `(user_id, identifier_type)`). The equality conditions
    /// follow the index column order, so the scan is proportional to **the number of guests**, not the tenant's member count.
    ///
    /// This path runs when resolution in the owning tenant comes up empty, i.e. on **every guest login from the
    /// joined tenant's screen** and on **every login attempt with a nonexistent username**. The former is ordinary
    /// login, and the latter is the shape brute force sends most, so neither should be
    /// proportional to the member count.
    fn sql(self) -> &'static str {
        match self {
            Self::Home => "WHERE i.tenant_id = ?",
            Self::ActiveGuest => {
                "JOIN tenant_memberships m ON m.user_id = u.id \
                 JOIN tenants home ON home.id = u.tenant_id AND home.status = 'ACTIVE' \
                 WHERE m.tenant_id = ? AND m.membership_type = ? AND m.status = ? \
                   AND i.tenant_id = u.tenant_id"
            }
            // The owning tenant is fixed, so don't filter by membership type (HOME or GUEST both fine).
            // Instead the owning tenant is pinned with `u.tenant_id = ?`. This shape also suffices when the requested tenant itself
            // has the domain (then owning tenant = requested tenant, which is the HOME side).
            Self::MemberWithHomeTenant(_) => {
                "JOIN tenant_memberships m ON m.user_id = u.id \
                 JOIN tenants home ON home.id = u.tenant_id AND home.status = 'ACTIVE' \
                 WHERE m.tenant_id = ? AND m.status = ? \
                   AND u.tenant_id = ? AND i.tenant_id = u.tenant_id"
            }
        }
    }

    /// Values filling [`Self::sql`]'s placeholders before the candidates (type x normalized value). Membership
    /// type and status come from the Rust enums rather than literals, staying with the single source of allowed values.
    fn binds(self, tenant_id: TenantId) -> Vec<String> {
        match self {
            Self::Home => vec![tenant_id.to_string()],
            Self::ActiveGuest => vec![
                tenant_id.to_string(),
                MembershipType::Guest.as_str().to_string(),
                MembershipStatus::Active.as_str().to_string(),
            ],
            Self::MemberWithHomeTenant(home_tenant_id) => vec![
                tenant_id.to_string(),
                MembershipStatus::Active.as_str().to_string(),
                home_tenant_id.to_string(),
            ],
        }
    }
}

/// Builds the registry resolution query. External input always goes through bind; all that goes into this string
/// is literals from this module and the number of `?` (split into a function so its shape can be verified without a DB).
/// The resolution query.
///
/// Only the `email` type looks at the switch of **the tenant where the identifier is registered** (= the user's owning tenant)
/// (ADR-0050 decision 3). The requesting tenant is not consulted so that the settings of a tenant joined as a guest
/// don't open or close the entrance of the owning tenant.
fn login_identifier_sql(scope: IdentifierScope, candidate_count: usize) -> String {
    let placeholders = vec!["(?, ?)"; candidate_count].join(", ");
    let scope = scope.sql();
    format!(
        "SELECT DISTINCT {SELECT_COLUMNS} \
         FROM user_login_identifiers i \
         JOIN users u ON u.id = i.user_id \
         {scope} \
           AND i.is_active = 1 \
           AND (i.identifier_type <> 'email' OR EXISTS ( \
                 SELECT 1 FROM tenants et \
                  WHERE et.id = i.tenant_id AND et.email_login_enabled = 1)) \
           AND (i.identifier_type, i.normalized_value) IN ({placeholders}) \
         LIMIT 2"
    )
}

/// `users` columns, plus **the primary login identifier brought in from the registry**.
///
/// AP15b removed `users.preferred_username`, so this one column is looked up from
/// the primary identifier row of `user_login_identifiers` (`primary_of_user`). It is a correlated subquery rather than a JOIN
/// so users without a primary identifier (accounts created by an admin without a username)
/// aren't dropped -- otherwise `find_by_id` would suddenly start returning `None`.
const SELECT_COLUMNS: &str = "u.id AS id, u.tenant_id AS tenant_id, u.sub AS sub, \
     u.email AS email, u.email_verified AS email_verified, \
     (SELECT p.display_value FROM user_login_identifiers p WHERE p.primary_of_user = u.id) \
        AS preferred_username, \
     u.name AS name, u.language AS language, u.theme AS theme, \
     u.password_hash AS password_hash, \
     u.must_change_password AS must_change_password, \
     u.password_changed_at AS password_changed_at, u.status AS status, \
     u.pending_setup AS pending_setup, \
     u.failed_login_count AS failed_login_count, u.locked_until AS locked_until, \
     u.created_at AS created_at, u.updated_at AS updated_at";

fn repo_err<E: std::fmt::Display>(e: E) -> DomainError {
    DomainError::Repository(e.to_string())
}

/// Returns a violation of the registry's unique constraint (tenant x normalized value; type-independent since migration 0041)
/// as `Conflict`. Concurrent executions that slipped past the pre-check are caught here
/// (since AP15b this constraint applies to primary identifiers too).
fn identifier_conflict(e: sqlx::Error) -> DomainError {
    match &e {
        sqlx::Error::Database(db) if db.is_unique_violation() => DomainError::Conflict(
            "preferred_username is already used as a login identifier by another user".to_string(),
        ),
        _ => DomainError::Repository(e.to_string()),
    }
}

fn to_utc(naive: PrimitiveDateTime) -> OffsetDateTime {
    from_naive_utc(naive)
}

fn parse_uuid(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s).map_err(|e| DomainError::Repository(format!("invalid UUID `{s}`: {e}")))
}

fn map_row(row: &MySqlRow) -> Result<User> {
    let id: String = row.try_get("id").map_err(repo_err)?;
    let tenant_id: String = row.try_get("tenant_id").map_err(repo_err)?;
    let sub: String = row.try_get("sub").map_err(repo_err)?;
    let status: String = row.try_get("status").map_err(repo_err)?;
    let locked_until: Option<PrimitiveDateTime> = row.try_get("locked_until").map_err(repo_err)?;
    let password_changed_at: Option<PrimitiveDateTime> =
        row.try_get("password_changed_at").map_err(repo_err)?;
    Ok(User {
        id: parse_uuid(&id)?,
        tenant_id: parse_uuid(&tenant_id)?.into(),
        sub: parse_uuid(&sub)?,
        email: row.try_get("email").map_err(repo_err)?,
        email_verified: row.try_get("email_verified").map_err(repo_err)?,
        preferred_username: row.try_get("preferred_username").map_err(repo_err)?,
        name: row.try_get("name").map_err(repo_err)?,
        language: row.try_get("language").map_err(repo_err)?,
        theme: row.try_get("theme").map_err(repo_err)?,
        password_hash: row.try_get("password_hash").map_err(repo_err)?,
        must_change_password: row.try_get("must_change_password").map_err(repo_err)?,
        password_changed_at: password_changed_at.map(to_utc),
        status: UserStatus::parse(&status)?,
        pending_setup: row.try_get("pending_setup").map_err(repo_err)?,
        failed_login_count: row.try_get("failed_login_count").map_err(repo_err)?,
        locked_until: locked_until.map(to_utc),
        created_at: to_utc(row.try_get("created_at").map_err(repo_err)?),
        updated_at: to_utc(row.try_get("updated_at").map_err(repo_err)?),
    })
}

/// Writes the primary login identifier into the registry (which became **the only place for it** in AP15b).
///
/// When `preferred_username` is `None` or empty, the primary identifier row is deleted (unset).
///
/// # When someone else holds the same value
///
/// **Fails with `Conflict`.** During the first half (expand) it was enough to "give up on the registry and treat `users` as
/// authoritative" -- the value was in both, and kept resolving via `users`. With the column dropped,
/// giving up would **silently create a user who cannot log in with that username**.
///
/// Conflicts are hit by 2 paths. A value equal to someone else's identifier is caught by the pre-check below (**regardless of type**,
/// looking at the same range as the unique key), and ones that slip through concurrently by the registry's unique constraint
/// (tenant x normalized value). With the migration done,
/// the concurrency window ADR-0025 listed as a "remaining limitation" is closed on the DB side.
async fn sync_primary_login_identifier(
    conn: &mut sqlx::MySqlConnection,
    user_id: Uuid,
    preferred_username: Option<&str>,
) -> Result<()> {
    use crate::domain::login_identifier::LoginIdentifierType;

    let Some(value) = preferred_username.map(str::trim).filter(|v| !v.is_empty()) else {
        sqlx::query(
            "DELETE FROM user_login_identifiers WHERE user_id = ? AND primary_of_user IS NOT NULL",
        )
        .bind(user_id.to_string())
        .execute(&mut *conn)
        .await
        .map_err(repo_err)?;
        return Ok(());
    };
    let normalized = LoginIdentifierType::Username.normalize(value);

    // Does someone else hold the same value (the tenant is taken from the user's row; letting callers pass it
    // leaves room for disagreeing with `users`).
    //
    // **Don't filter by type.** Migration 0041 removed `identifier_type` from the unique key, so filtering by type
    // makes the check narrower than the constraint -- someone holding the same normalized value under another type would slip through,
    // defeating the purpose of this pre-check ("look at what the constraint rejects, in the same range, before writing").
    // The response seen by users doesn't change (if it slipped through, the write fails on the unique constraint and both paths
    // give `Conflict`), but we don't leave a path relying on a DB error in the middle of the transaction.
    // Inactive rows are checked too (just as the unique key ignores `is_active`; a disabled identifier's value is not
    // handed to someone else). The condition is the same 2 columns as the unique key, so the index applies as is.
    let taken_by_someone_else: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM user_login_identifiers i \
         JOIN users u ON u.id = ? \
         WHERE i.tenant_id = u.tenant_id \
           AND i.normalized_value = ? AND i.user_id <> u.id \
         LIMIT 1",
    )
    .bind(user_id.to_string())
    .bind(&normalized)
    .fetch_optional(&mut *conn)
    .await
    .map_err(repo_err)?;
    if taken_by_someone_else.is_some() {
        // The value itself is PII, so it is not output (`CLAUDE.md` "Logging").
        return Err(DomainError::Conflict(
            "preferred_username is already used as a login identifier by another user".to_string(),
        ));
    }

    // One primary identifier row per user (guaranteed by the UNIQUE on `primary_of_user`). If a row exists,
    // replace its value; otherwise create one. It isn't "INSERT if the update affected 0 rows" because MariaDB's
    // affected rows counts **changed rows**, so updating with the same value gives 0 (falling through to INSERT
    // would then fail on the unique constraint).
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id FROM user_login_identifiers WHERE user_id = ? AND primary_of_user IS NOT NULL",
    )
    .bind(user_id.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(repo_err)?;

    match existing {
        Some(id) => {
            sqlx::query(
                "UPDATE user_login_identifiers \
                 SET identifier_type = 'username', display_value = ?, normalized_value = ?, \
                     is_active = 1 \
                 WHERE id = ?",
            )
            .bind(value)
            .bind(&normalized)
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(identifier_conflict)?;
        }
        None => {
            sqlx::query(
                "INSERT INTO user_login_identifiers \
                 (id, tenant_id, user_id, identifier_type, display_value, normalized_value, \
                  is_active, primary_of_user) \
                 SELECT ?, u.tenant_id, u.id, 'username', ?, ?, 1, u.id FROM users u WHERE u.id = ?",
            )
            .bind(uuid::Uuid::now_v7().to_string())
            .bind(value)
            .bind(&normalized)
            .bind(user_id.to_string())
            .execute(&mut *conn)
            .await
            .map_err(identifier_conflict)?;
        }
    }
    Ok(())
}

/// Writes the primary email address into the registry (ADR-0050 decision 1).
///
/// `users.email` is NOT NULL and can't be empty, so unlike the username there is no "unset" path.
///
/// # When **the user themself** holds the same value in another row
///
/// **No primary email row is created** (ADR-0050 decision 6). For users created without a username,
/// the username is the email address string (`unwrap_or_else(|| email.clone())`), and
/// creating a 2nd row with the same normalized value hits the unique constraint (0041). The value is already protected
/// by the registry as that person's, so there is no point adding a row.
///
/// In this case **the existing primary email row is deleted**. Otherwise, when the email is changed and then changed back,
/// the old row lingers and `users.email` and the registry split.
///
/// # When **someone else** holds the same value
///
/// Fails with `Conflict`. The check uses the same range as the unique key (tenant x normalized value, **not filtered by type**)
/// -- filtering makes it narrower than the constraint, letting someone holding the same value under another type slip through.
#[expect(clippy::too_many_lines, reason = "legacy")]
async fn sync_primary_email_identifier(
    conn: &mut sqlx::MySqlConnection,
    user_id: Uuid,
    email: &str,
) -> Result<()> {
    use crate::domain::login_identifier::LoginIdentifierType;

    let value = email.trim();
    if value.is_empty() {
        // `users.email` is NOT NULL. Reaching here is a caller assembly bug, so rather than
        // silently ignoring it, return without touching the row (the INSERT side would fail before the unique constraint).
        return Ok(());
    }
    let normalized = LoginIdentifierType::Email.normalize(value);

    // Does someone else hold the same normalized value (the tenant is taken from the user's row).
    let taken_by_someone_else: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM user_login_identifiers i \
         JOIN users u ON u.id = ? \
         WHERE i.tenant_id = u.tenant_id \
           AND i.normalized_value = ? AND i.user_id <> u.id \
         LIMIT 1",
    )
    .bind(user_id.to_string())
    .bind(&normalized)
    .fetch_optional(&mut *conn)
    .await
    .map_err(repo_err)?;
    if taken_by_someone_else.is_some() {
        // The value itself is PII, so it is not output (`CLAUDE.md` "Logging").
        return Err(DomainError::Conflict(
            "email is already used as a login identifier by another user".to_string(),
        ));
    }

    let existing: Option<String> = sqlx::query_scalar(
        "SELECT id FROM user_login_identifiers \
         WHERE user_id = ? AND primary_email_of_user IS NOT NULL",
    )
    .bind(user_id.to_string())
    .fetch_optional(&mut *conn)
    .await
    .map_err(repo_err)?;

    // Does another row of the same user (not the primary email row; usually the username) hold the same value?
    let held_by_self_elsewhere: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM user_login_identifiers i \
         JOIN users u ON u.id = ? \
         WHERE i.tenant_id = u.tenant_id \
           AND i.normalized_value = ? AND i.user_id = u.id \
           AND i.primary_email_of_user IS NULL \
         LIMIT 1",
    )
    .bind(user_id.to_string())
    .bind(&normalized)
    .fetch_optional(&mut *conn)
    .await
    .map_err(repo_err)?;

    if held_by_self_elsewhere.is_some() {
        if let Some(id) = existing {
            sqlx::query("DELETE FROM user_login_identifiers WHERE id = ?")
                .bind(id)
                .execute(&mut *conn)
                .await
                .map_err(repo_err)?;
        }
        return Ok(());
    }

    match existing {
        Some(id) => {
            sqlx::query(
                "UPDATE user_login_identifiers \
                 SET identifier_type = 'email', display_value = ?, normalized_value = ?, \
                     is_active = 1 \
                 WHERE id = ?",
            )
            .bind(value)
            .bind(&normalized)
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(identifier_conflict)?;
        }
        None => {
            // The tenant is taken from the user's row (letting callers pass it leaves room for disagreeing with `users`).
            // But **this is not an `INSERT ... SELECT`** -- it would take a shared lock on the source `users` row
            // and could deadlock with other transactions updating the same user.
            // Together with syncing the primary identifier it would happen twice per creation, so here the value is read and then
            // bound in (the read is a consistent read and takes no lock).
            let tenant_id: String = sqlx::query_scalar("SELECT tenant_id FROM users WHERE id = ?")
                .bind(user_id.to_string())
                .fetch_optional(&mut *conn)
                .await
                .map_err(repo_err)?
                .ok_or_else(|| DomainError::Repository("user not found".to_string()))?;
            sqlx::query(
                "INSERT INTO user_login_identifiers \
                 (id, tenant_id, user_id, identifier_type, display_value, normalized_value, \
                  is_active, primary_email_of_user) \
                 VALUES (?, ?, ?, 'email', ?, ?, 1, ?)",
            )
            .bind(uuid::Uuid::now_v7().to_string())
            .bind(tenant_id)
            .bind(user_id.to_string())
            .bind(value)
            .bind(&normalized)
            .bind(user_id.to_string())
            .execute(&mut *conn)
            .await
            .map_err(identifier_conflict)?;
        }
    }
    Ok(())
}

/// INSERT into users, and registration of the primary login identifier.
///
/// **Always done in the same transaction.** If the username collides with someone else's, the identifier side fails with `Conflict`
/// (AP15b), and if only the `users` row remained, "a user with no means to log in" would
/// be created. That is why the caller passes in the transaction.
async fn insert_user(conn: &mut sqlx::MySqlConnection, user: &User) -> Result<()> {
    sqlx::query(
        "INSERT INTO users \
         (id, tenant_id, sub, email, email_verified, name, language, theme, \
          password_hash, must_change_password, password_changed_at, status, pending_setup, \
          failed_login_count, locked_until) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user.id.to_string())
    .bind(user.tenant_id.to_string())
    .bind(user.sub.to_string())
    .bind(&user.email)
    .bind(user.email_verified)
    .bind(&user.name)
    .bind(&user.language)
    .bind(&user.theme)
    .bind(&user.password_hash)
    .bind(user.must_change_password)
    .bind(user.password_changed_at.map(|d| d.naive_utc()))
    .bind(user.status.as_str())
    .bind(user.pending_setup)
    .bind(user.failed_login_count)
    .bind(user.locked_until.map(|d| d.naive_utc()))
    .execute(&mut *conn)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            DomainError::Conflict("email already exists".to_string())
        }
        _ => DomainError::Repository(e.to_string()),
    })?;
    // The registry is the only place for the primary login identifier (AP15b). If the value collides with someone else's,
    // it becomes `Conflict` here and the whole user creation fails.
    sync_primary_login_identifier(conn, user.id, user.preferred_username.as_deref()).await?;
    // The email address is also placed under the registry's authoritative uniqueness (ADR-0050). For the same reason as the username
    // it is in the same transaction -- if only the `users` row remained, someone else could
    // take that email as a login identifier.
    sync_primary_email_identifier(conn, user.id, &user.email).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
