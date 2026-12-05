//! Changing the password from the admin console.

use super::*;

impl AdminLoginService {
    /// Forced password change (ADR-0009 §5). Fully re-verifies admin login including the current password, and on success
    /// saves the new password and issues the SSO session (the same verification as `login` is redone every time, because
    /// admin login has no temporary state like `auth_session_id`).
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn change_password(
        &self,
        tenant: TenantContext,
        cmd: AdminChangePasswordCommand,
        ctx: &RequestContext,
    ) -> AdminLoginOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                return AdminLoginOutcome::RateLimited;
            }
        }

        let user = match resolve_login_user(
            self.users.as_ref(),
            self.tenant_domains.as_ref(),
            tenant_id,
            &cmd.username,
        )
        .await
        {
            Ok(LoginIdentifierMatch::Resolved(u)) => u,
            Ok(LoginIdentifierMatch::Unresolved(_)) => {
                // Spend one argon2 verification like a real user so that response time does not reveal
                // whether the user exists (anti-enumeration).
                crate::domain::password::verify_against_dummy(
                    self.hasher.as_ref(),
                    &cmd.current_password,
                );
                return AdminLoginOutcome::InvalidCredentials;
            }
            Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
        };

        if user.is_locked_at(now) {
            return AdminLoginOutcome::Locked;
        }
        if !user.is_active() {
            return AdminLoginOutcome::InvalidCredentials;
        }
        // Detecting duplicate submission (idempotency): a resend right after the previous submission succeeded and cleared
        // `must_change_password` would fail to match the old current_password against the new hash and wrongly show "current password is wrong".
        // If `new_password` matches the current hash, treat it as a resend of the same change, skip saving, and
        // proceed to the same follow-up as on success (admin permission check -> SSO issuance) (the match is a full verification
        // of the current password, so authentication strength equals normal login).
        // Whether a change is required (forced flag, or expired; AP7).
        let password_policy = match self.password_policy.policy(user.tenant_id).await {
            Ok(policy) => policy,
            Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
        };
        let change_required = password_change_required(&user, &password_policy, now);
        let duplicate_submit = if change_required {
            false
        } else {
            match self.hasher.verify(&cmd.new_password, &user.password_hash) {
                Ok(v) => v,
                Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
            }
        };
        if !change_required && !duplicate_submit {
            // Reaching this endpoint when no change is needed is unexpected. Fail closed
            // (same response as a credential error to avoid user enumeration). The `new_password` match above acts as
            // a password correctness oracle, so it is put under the same failure count and lock decision as normal login,
            // so this path does not become a guessing route bypassing lockout.
            return self
                .handle_password_failure(tenant_id, &user, "password_change_not_required", ctx)
                .await;
        }

        if !duplicate_submit {
            let verified = match self
                .hasher
                .verify(&cmd.current_password, &user.password_hash)
            {
                Ok(v) => v,
                Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
            };
            if !verified {
                return self
                    .handle_password_failure(tenant_id, &user, "invalid_password", ctx)
                    .await;
            }
        }

        let has_admin = match self
            .permissions
            .has_any_permission(
                tenant_id,
                user.id,
                &[permission::TENANT_ADMIN, permission::SYSTEM_ADMIN],
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
        };
        if !has_admin {
            return AdminLoginOutcome::Forbidden;
        }

        // Authentication policy evaluation (AP2). This path also issues SSO, so the same rules as `login` apply.
        if let Err(outcome) = self
            .check_policy(
                tenant_id,
                user.id,
                &[AuthenticationMethod::Password],
                false,
                ctx,
            )
            .await
        {
            return outcome;
        }

        // For duplicate submissions (change already applied), skip saving and auditing and proceed to the same follow-up as on success.
        if !duplicate_submit {
            match self
                .password_policy
                .validate(
                    user.tenant_id,
                    Some(user.id),
                    Some(&user.password_hash),
                    &cmd.new_password,
                )
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(rejection)) => return AdminLoginOutcome::WeakPassword(rejection),
                Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
            }
            let new_hash = match self.hasher.hash(&cmd.new_password) {
                Ok(h) => h,
                Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
            };
            // Replacement conditioned on the current hash (AP7). The failure counter is not incremented
            // (credentials are correct; what lost was a race, not a guess).
            match self
                .users
                .update_password(user.id, &user.password_hash, &new_hash)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        "admin password change lost a concurrent update; asking to retry"
                    );
                    return AdminLoginOutcome::InvalidCredentials;
                }
                Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
            }
            self.password_policy
                .record_change(user.tenant_id, user.id, &user.password_hash)
                .await;
            self.audit
                .record(
                    AuditEventType::PasswordChanged,
                    AuditResult::Success,
                    Some(tenant_id),
                    Some(user.id),
                    None,
                    None,
                    ctx,
                )
                .await;
        }

        if user.failed_login_count > 0 || user.locked_until.is_some() {
            if let Err(e) = self.users.update_login_state(user.id, 0, None).await {
                return AdminLoginOutcome::Internal(e.to_string());
            }
        }

        match self
            .issue_sso(
                tenant_id,
                user.id,
                user.tenant_id,
                vec![AuthenticationMethod::Password],
                ctx,
                now,
            )
            .await
        {
            Ok(AdminSso::Issued(sso_session_id, sso_absolute_ttl_secs)) => {
                AdminLoginOutcome::Success {
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AdminSso::EnrollmentRequired(ticket)) => {
                AdminLoginOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => AdminLoginOutcome::Internal(e),
        }
    }
}
