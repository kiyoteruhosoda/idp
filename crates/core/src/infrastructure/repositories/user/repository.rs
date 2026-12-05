//! The UserRepository implementation on SQL.

use super::*;

#[async_trait]
impl UserRepository for SqlxUserRepository {
    async fn create(&self, user: &User) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(repo_err)?;
        insert_user(&mut tx, user).await?;
        tx.commit().await.map_err(repo_err)?;
        Ok(())
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<User>> {
        let sql = format!("SELECT {SELECT_COLUMNS} FROM users u WHERE u.id = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(repo_err)?;
        row.as_ref().map(map_row).transpose()
    }

    async fn find_by_sub(&self, sub: Uuid) -> Result<Option<User>> {
        let sql = format!("SELECT {SELECT_COLUMNS} FROM users u WHERE u.sub = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(sub.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(repo_err)?;
        row.as_ref().map(map_row).transpose()
    }

    async fn find_by_email(&self, tenant_id: TenantId, email: &str) -> Result<Option<User>> {
        let sql =
            format!("SELECT {SELECT_COLUMNS} FROM users u WHERE u.tenant_id = ? AND u.email = ?");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant_id.to_string())
            .bind(email)
            .fetch_optional(&self.pool)
            .await
            .map_err(repo_err)?;
        row.as_ref().map(map_row).transpose()
    }

    /// Looks up an ACTIVE GUEST of the joined tenant by `users.email` (MT26).
    ///
    /// The shape is the same as guest identifier resolution ([`IdentifierScope::ActiveGuest`]); only the match target is
    /// `users.email` instead of the registry. The index follows the same path -- from the tenant's ACTIVE GUEST
    /// memberships (`tenant_memberships_tenant_type_status_idx`, migration 0040) to the user.
    ///
    /// `LIMIT 2` is for detecting ambiguity. `users.email` is only unique within a tenant, so guests with different owning
    /// tenants can share an address. If 2 are seen, nobody is returned (the index must not decide
    /// where it is sent).
    ///
    /// **`u.status = 'ACTIVE'` is also required in SQL.** Ambiguity must be judged by the number of "people who could be
    /// recipients" -- disabled or locked users are dropped by the caller (`find_resettable_user`)
    /// anyway, so they are not candidates. Counting them would mean that a single `DISABLED` guest with the same address
    /// prevents the only active guest from receiving the reset email.
    async fn find_active_guest_by_email(
        &self,
        tenant_id: TenantId,
        email: &str,
    ) -> Result<Option<User>> {
        let sql = format!(
            "SELECT DISTINCT {SELECT_COLUMNS} FROM users u \
             JOIN tenant_memberships m ON m.user_id = u.id \
             JOIN tenants home ON home.id = u.tenant_id AND home.status = 'ACTIVE' \
             WHERE m.tenant_id = ? AND m.membership_type = ? AND m.status = ? \
               AND u.status = ? AND u.email = ? \
             LIMIT 2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant_id.to_string())
            .bind(MembershipType::Guest.as_str())
            .bind(MembershipStatus::Active.as_str())
            .bind(UserStatus::Active.as_str())
            .bind(email)
            .fetch_all(&self.pool)
            .await
            .map_err(repo_err)?;
        match rows.len() {
            1 => map_row(&rows[0]).map(Some),
            0 => Ok(None),
            _ => {
                // The value (email address) is PII, so it is not output.
                tracing::warn!(
                    tenant_id = %tenant_id,
                    "password reset email matched multiple guests; refusing to choose one"
                );
                Ok(None)
            }
        }
    }

    /// Looks up the target of a guest invitation by `users.email` across tenants (ADR-0061).
    ///
    /// The shape is the same as the password reset above ([`find_active_guest_by_email`]), differing only in **not filtering
    /// by membership** -- the invitee isn't in the joined tenant yet.
    ///
    /// ⚠ **The `users` index is `(tenant_id, email)`, so this lookup doesn't use an index**
    /// (the leading column is the tenant). Invitations are rare, human-initiated operations and `users` is operationally small,
    /// so no email-only index has been added. Add one if it gets visibly slow as rows grow.
    ///
    /// `LIMIT 2` is for detecting ambiguity. If 2 are seen, nobody is returned (see the trait comment).
    async fn find_active_user_by_email_across_tenants(&self, email: &str) -> Result<Option<User>> {
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM users u \
             JOIN tenants home ON home.id = u.tenant_id AND home.status = 'ACTIVE' \
             WHERE u.status = ? AND u.email = ? \
             LIMIT 2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(UserStatus::Active.as_str())
            .bind(email)
            .fetch_all(&self.pool)
            .await
            .map_err(repo_err)?;
        match rows.len() {
            1 => map_row(&rows[0]).map(Some),
            0 => Ok(None),
            _ => {
                // The value (email address) is PII, so it is not output.
                tracing::warn!(
                    "invitation lookup matched users in more than one tenant; refusing to choose one"
                );
                Ok(None)
            }
        }
    }

    /// Looks up by the primary login identifier (username).
    ///
    /// Matching uses the registry's normalized value (AP15b). Matching on `users.preferred_username` relied on the collation
    /// (`utf8mb4_unicode_ci`) to ignore case, but the registry holds per-type normalization
    /// **explicitly**. To apply the same rule, the input is normalized here too.
    async fn find_by_username(&self, tenant_id: TenantId, username: &str) -> Result<Option<User>> {
        use crate::domain::login_identifier::LoginIdentifierType;

        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM users u \
             JOIN user_login_identifiers p ON p.primary_of_user = u.id \
             WHERE u.tenant_id = ? AND p.normalized_value = ?"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(tenant_id.to_string())
            .bind(LoginIdentifierType::Username.normalize(username))
            .fetch_optional(&self.pool)
            .await
            .map_err(repo_err)?;
        row.as_ref().map(map_row).transpose()
    }

    /// Resolves from the login field input (AP8).
    ///
    /// Looks up the registry's (`user_login_identifiers`) **active rows** by per-type normalized keys in one query.
    /// The approach "read everything and normalize/match in the app" is not taken (it breaks down in proportion to tenant size,
    /// and the uniqueness guarantee leaves the DB).
    ///
    /// The rule of not letting ambiguous input through lives in [`Self::resolve_login_identifier`], shared with
    /// guest resolution in joined tenants ([`Self::find_active_guest_by_login_identifier`]).
    ///
    /// **Only the registry is consulted.** Primary identifiers are registry rows too now (AP15b), so there is no
    /// fallback to `users`. The absence matters -- with a fallback left in,
    /// an identifier disabled in the registry would still resolve via `users` and authenticate, creating identifiers that
    /// "still work after being stopped".
    async fn find_by_login_identifier(
        &self,
        tenant_id: TenantId,
        input: &str,
    ) -> Result<LoginIdentifierMatch> {
        self.resolve_login_identifier(IdentifierScope::Home, tenant_id, input)
            .await
    }

    /// Resolves an ACTIVE GUEST of the joined tenant via **that user's owning tenant's** registry
    /// ([`IdentifierScope::ActiveGuest`]).
    async fn find_active_guest_by_login_identifier(
        &self,
        tenant_id: TenantId,
        input: &str,
    ) -> Result<LoginIdentifierMatch> {
        self.resolve_login_identifier(IdentifierScope::ActiveGuest, tenant_id, input)
            .await
    }

    /// When the owning tenant is known, looks up only that tenant's registry
    /// ([`IdentifierScope::MemberWithHomeTenant`], ADR-0029).
    async fn find_member_by_login_identifier(
        &self,
        tenant_id: TenantId,
        home_tenant_id: TenantId,
        input: &str,
    ) -> Result<LoginIdentifierMatch> {
        self.resolve_login_identifier(
            IdentifierScope::MemberWithHomeTenant(home_tenant_id),
            tenant_id,
            input,
        )
        .await
    }

    async fn update_login_state(
        &self,
        id: Uuid,
        failed_login_count: i32,
        locked_until: Option<OffsetDateTime>,
    ) -> Result<()> {
        sqlx::query("UPDATE users SET failed_login_count = ?, locked_until = ? WHERE id = ?")
            .bind(failed_login_count)
            .bind(locked_until.map(|d| d.naive_utc()))
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }

    async fn record_login_failure(
        &self,
        id: Uuid,
        lockout: LockoutPolicy,
        now: OffsetDateTime,
    ) -> Result<LoginFailureRecord> {
        // Increment and lock decision in one statement (SEC13). With read-then-write-back, concurrent attempts read the same value
        // and write the same value, so N failures might advance it by only 1.
        //
        // **The order of assignments matters.** MariaDB / MySQL single-table UPDATE evaluates SET left to right, and
        // later expressions see the **new value** of columns updated earlier. Putting `locked_until` first makes
        // `failed_login_count` inside its CASE refer to the pre-update value (reversed, it would advance by 2).
        //
        // Progressive lockout (AP6): the lock duration depends on the failure count, but that count exists only inside
        // this UPDATE. Mirroring the formula in SQL would duplicate the definition, so **the list of steps is received from the domain
        // (`escalation_ladder`) and SQL only picks the matching step**. Steps are ordered by largest excess first,
        // so the first matching WHEN gives the longest lock duration.
        let mut qb: QueryBuilder<MySql> = QueryBuilder::new("UPDATE users SET locked_until = CASE");
        for (threshold, duration_secs) in lockout.escalation_ladder() {
            qb.push(" WHEN failed_login_count + 1 >= ");
            qb.push_bind(threshold);
            qb.push(" THEN ");
            qb.push_bind((now + time::Duration::seconds(duration_secs as i64)).naive_utc());
        }
        qb.push(" ELSE locked_until END, failed_login_count = failed_login_count + 1 WHERE id = ");
        qb.push_bind(id.to_string());
        qb.build().execute(&self.pool).await.map_err(repo_err)?;

        // Re-read the state after recording (MariaDB's UPDATE has no RETURNING). If a concurrent failure
        // slips in between, a more advanced value or newer lock expiry is returned. Both are correct for
        // deciding "is it locked now", and the count left in the audit log never falls below the actual number of attempts.
        let row = sqlx::query("SELECT failed_login_count, locked_until FROM users WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(repo_err)?;
        let Some(row) = row else {
            // The user disappeared during recording (deleted by an admin). There is simply nothing to lock,
            // so treat it as "not locked".
            return Ok(LoginFailureRecord {
                failed_login_count: 0,
                locked_until: None,
            });
        };
        let locked_until: Option<PrimitiveDateTime> =
            row.try_get("locked_until").map_err(repo_err)?;
        Ok(LoginFailureRecord {
            failed_login_count: row.try_get("failed_login_count").map_err(repo_err)?,
            // An expired lock is treated as "not in place" (judged at re-read time).
            locked_until: locked_until.map(to_utc).filter(|until| *until > now),
        })
    }

    async fn update_password(
        &self,
        id: Uuid,
        expected_current_hash: &str,
        password_hash: &str,
    ) -> Result<bool> {
        // Compare-and-swap including the current hash in the condition (see the trait definition for why).
        // The set time uses the DB clock (same as `created_at` / `updated_at`; AP7's expiry is
        // measured from this column).
        let result = sqlx::query(
            "UPDATE users SET password_hash = ?, must_change_password = 0, \
             password_changed_at = UTC_TIMESTAMP(6) WHERE id = ? AND password_hash = ?",
        )
        .bind(password_hash)
        .bind(id.to_string())
        .bind(expected_current_hash)
        .execute(&self.pool)
        .await
        .map_err(repo_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn reset_password_forced(
        &self,
        id: Uuid,
        expected_current_hash: &str,
        password_hash: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE users SET password_hash = ?, must_change_password = 1, \
             password_changed_at = UTC_TIMESTAMP(6) WHERE id = ? AND password_hash = ?",
        )
        .bind(password_hash)
        .bind(id.to_string())
        .bind(expected_current_hash)
        .execute(&self.pool)
        .await
        .map_err(repo_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn update_status(&self, id: Uuid, status: UserStatus) -> Result<()> {
        sqlx::query("UPDATE users SET status = ? WHERE id = ?")
            .bind(status.as_str())
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }

    async fn finish_setup(&self, id: Uuid) -> Result<()> {
        sqlx::query("UPDATE users SET pending_setup = 0 WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }

    async fn delete(&self, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }

    async fn mark_email_verified(&self, id: Uuid) -> Result<()> {
        sqlx::query("UPDATE users SET email_verified = 1 WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }

    async fn update_language(&self, id: Uuid, language: Option<&str>) -> Result<()> {
        sqlx::query("UPDATE users SET language = ? WHERE id = ?")
            .bind(language)
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }
    async fn update_theme(&self, id: Uuid, theme: Option<&str>) -> Result<()> {
        sqlx::query("UPDATE users SET theme = ? WHERE id = ?")
            .bind(theme)
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }

    async fn update_name(&self, id: Uuid, name: Option<&str>) -> Result<()> {
        sqlx::query("UPDATE users SET name = ? WHERE id = ?")
            .bind(name)
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(repo_err)?;
        Ok(())
    }

    async fn update_profile(
        &self,
        id: Uuid,
        email: &str,
        preferred_username: Option<&str>,
        name: Option<&str>,
    ) -> Result<()> {
        // Update email, display name and username **in the same transaction**. If the username collides with someone else's,
        // the identifier side gives `Conflict` (AP15b), and if only the `users` change remained there,
        // we would expose a state where "an error was returned but the change happened".
        let mut tx = self.pool.begin().await.map_err(repo_err)?;
        sqlx::query("UPDATE users SET email = ?, name = ? WHERE id = ?")
            .bind(email)
            .bind(name)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| match &e {
                // Races with the pre-check (concurrent updates) are ultimately guaranteed by the DB's UNIQUE constraint.
                sqlx::Error::Database(db) if db.is_unique_violation() => {
                    DomainError::Conflict("email already exists".to_string())
                }
                _ => DomainError::Repository(e.to_string()),
            })?;
        // The registry is the only place for the username (AP15b).
        sync_primary_login_identifier(&mut tx, id, preferred_username).await?;
        // The primary email row follows in the same transaction too (ADR-0050). Without syncing here,
        // the old address would linger in the registry and the new address would belong to nobody.
        sync_primary_email_identifier(&mut tx, id, email).await?;
        tx.commit().await.map_err(repo_err)?;
        Ok(())
    }

    /// Promotes an alias email row to the primary email row (ADR-0052).
    ///
    /// # Write order
    ///
    /// Writes in the order **demote -> promote -> `users.email`**. `primary_email_of_user` is UNIQUE, so
    /// promoting first would make 2 rows primary email even momentarily, and the write would fail.
    ///
    /// Whether the target exists is checked **before writing**. Demoting first and then finding no target would leave
    /// the user without a primary email row until rollback.
    ///
    /// # The value is re-read from the registry
    ///
    /// The string put into `users.email` is not passed in by the caller; the target row's `display_value` is read within
    /// the same transaction. If it were passed in, when the value shown on screen and the row actually promoted
    /// disagree, it would succeed with `users.email` and the registry split.
    ///
    /// # The promoted row is always made active
    ///
    /// The primary email row can't be enabled/disabled per identifier (`set_active` excludes it). Promoting it while
    /// inactive would make a row that can never be enabled again the notification address. ADR-0050 decision 2's
    /// "the primary email is basically active" is for the same reason.
    ///
    /// # `email_verified` is not touched
    ///
    /// Treated the same as an admin's email change (MT25) keeping verified status (consistent with ADR-0050's decision
    /// not to require proof of ownership for email as an identifier).
    async fn promote_primary_email(&self, user_id: Uuid, identifier_id: Uuid) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(repo_err)?;

        // 1. Check the row to promote and read the value to put into `users.email`. The condition is "the user's,
        //    email-type, non-primary-login-identifier row". The app layer checks the same, but
        //    the window between check and write is closed here (the row is locked with `FOR UPDATE` --
        //    otherwise the `display_value` read and the value of the row actually promoted could diverge).
        let display_value: Option<String> = sqlx::query_scalar(
            "SELECT display_value FROM user_login_identifiers \
             WHERE id = ? AND user_id = ? AND identifier_type = 'email' \
               AND primary_of_user IS NULL \
             FOR UPDATE",
        )
        .bind(identifier_id.to_string())
        .bind(user_id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(repo_err)?;
        let Some(display_value) = display_value else {
            return Ok(false);
        };

        // 2. Demote the current primary email row (there may be none; ADR-0050 decision 6).
        sqlx::query(
            "UPDATE user_login_identifiers SET primary_email_of_user = NULL \
             WHERE user_id = ? AND primary_email_of_user IS NOT NULL",
        )
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(repo_err)?;

        // 3. Promote the chosen row.
        sqlx::query(
            "UPDATE user_login_identifiers \
             SET primary_email_of_user = user_id, is_active = 1 WHERE id = ?",
        )
        .bind(identifier_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(repo_err)?;

        // 4. Make `users.email` a copy of the promoted row (ADR-0050 decision 4; the notification address moves with it).
        sqlx::query("UPDATE users SET email = ? WHERE id = ?")
            .bind(&display_value)
            .bind(user_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| match &e {
                // As long as the registry's uniqueness (0041) holds it won't collide with someone else's `users.email`, but
                // the check isn't split into 2 places (same handling as `update_profile`).
                sqlx::Error::Database(db) if db.is_unique_violation() => {
                    DomainError::Conflict("email already exists".to_string())
                }
                _ => DomainError::Repository(e.to_string()),
            })?;

        tx.commit().await.map_err(repo_err)?;
        Ok(true)
    }
}
