//! Changing the password from the portal.

use super::*;

impl PortalLoginService {
    /// Forced password change (ADR-0009 §5). Fully re-verifies portal login including the current password, and
    /// on success saves the new password and issues the SSO session (same approach as the admin console's `change_password`;
    /// the only difference is that the portal doesn't require admin permissions). Users in this state can't set up
    /// self-service MFA (that needs SSO), so there's no need to go to the TOTP check again after the change.
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn change_password(
        &self,
        tenant: TenantContext,
        cmd: PortalChangePasswordCommand,
        ctx: &RequestContext,
    ) -> PortalChangePasswordOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                self.record_failure(tenant_id, None, "ip_rate_limited", ctx)
                    .await;
                return PortalChangePasswordOutcome::RateLimited;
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
                // Spend one argon2 verification, same as for a real user, so the user's existence can't be
                // inferred from response time (enumeration countermeasure).
                crate::domain::password::verify_against_dummy(
                    self.hasher.as_ref(),
                    &cmd.current_password,
                );
                return PortalChangePasswordOutcome::InvalidCredentials;
            }
            Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
        };

        if user.is_locked_at(now) {
            return PortalChangePasswordOutcome::Locked;
        }
        if !user.is_active() {
            return PortalChangePasswordOutcome::InvalidCredentials;
        }

        // Duplicate submission detection (idempotency): if the same form is resubmitted right after the previous submission
        // succeeded and cleared `must_change_password` (double click, reloading the POST response), the old current_password
        // doesn't match the new hash, so "the current password is incorrect" used to be shown wrongly.
        // If `new_password` matches the current hash, it is treated as a resubmission of the same change; saving is skipped and
        // it proceeds to the same follow-up as success (email verification -> TOTP gate -> SSO issuance). Checking `new_password`
        // is a full verification of the current password, so authentication strength equals normal login (no enumeration either).
        // Whether a change is required (forced flag, or expired. AP7).
        let password_policy = match self.password_policy.policy(user.tenant_id).await {
            Ok(policy) => policy,
            Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
        };
        let change_required = password_change_required(&user, &password_policy, now);
        let duplicate_submit = if change_required {
            false
        } else {
            match self.hasher.verify(&cmd.new_password, &user.password_hash) {
                Ok(v) => v,
                Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
            }
        };
        if !change_required && !duplicate_submit {
            // Reaching this endpoint when no change is needed is unexpected. Fail closed
            // (same response as a credential error to avoid user enumeration). The `new_password` check above acts as
            // an oracle for password correctness, so it is put on the same failure count and lock decision as normal login
            // so this path can't become a guessing channel that bypasses lockout.
            return self
                .handle_change_password_failure(
                    tenant_id,
                    &user,
                    "password_change_not_required",
                    ctx,
                )
                .await;
        }

        let verified = if duplicate_submit {
            true
        } else {
            match self
                .hasher
                .verify(&cmd.current_password, &user.password_hash)
            {
                Ok(v) => v,
                Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
            }
        };
        if !verified {
            // A current password mismatch is put on the same failure count and lock decision as normal login.
            return self
                .handle_change_password_failure(tenant_id, &user, "invalid_password", ctx)
                .await;
        }

        // Email verification gate (SEC6b). `login()` checks email verification before forced change, but this path is
        // stateless and directly callable, so it can't rely on that. Checked after current password verification to prevent enumeration.
        if !user.email_verified {
            self.record_failure(tenant_id, Some(user.id), "email_not_verified", ctx)
                .await;
            return PortalChangePasswordOutcome::EmailVerificationRequired;
        }

        // For a duplicate submission (change already applied), skip saving and audit and proceed to the same follow-up as success.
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
                Ok(Err(rejection)) => return PortalChangePasswordOutcome::WeakPassword(rejection),
                Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
            }
            let new_hash = match self.hasher.hash(&cmd.new_password) {
                Ok(h) => h,
                Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
            };
            // Replace conditioned on the current hash (AP7; same as `admin_login`).
            match self
                .users
                .update_password(user.id, &user.password_hash, &new_hash)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        "portal password change lost a concurrent update; asking to retry"
                    );
                    return PortalChangePasswordOutcome::InvalidCredentials;
                }
                Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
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

        // Authentication policy evaluation (AP2). This path also issues SSO, so the same rules as `login()` apply
        // (the password change itself completes as self-service; only session issuance is gated).
        let policy_decision = match self
            .evaluate_policy(tenant_id, user.id, ctx.ip_address.as_deref())
            .await
        {
            Ok(d) => d,
            Err(e) => return PortalChangePasswordOutcome::Internal(e),
        };
        if let PolicyDecision::Deny { policy_code } = &policy_decision {
            self.record_policy_denied(tenant_id, user.id, &format!("policy={policy_code}"), ctx)
                .await;
            return PortalChangePasswordOutcome::PolicyDenied;
        }

        // If TOTP (MFA) is set up, don't issue SSO; send to the TOTP input step (same MFA gate as `login()`).
        // Even if an admin resets the password of an existing TOTP user, possessing the generated password alone
        // can't bypass the second factor.
        let has_totp = match user_has_confirmed_totp(self.totp_secrets.as_ref(), user.id).await {
            Ok(v) => v,
            Err(e) => return PortalChangePasswordOutcome::Internal(e.to_string()),
        };
        if has_totp {
            let ticket = self.issue_ticket(tenant_id, user.id, now);
            return PortalChangePasswordOutcome::MfaRequired { mfa_ticket: ticket };
        }
        if let PolicyDecision::RequireMfa { policy_code } = &policy_decision {
            self.record_policy_denied(
                tenant_id,
                user.id,
                &format!("policy={policy_code} reason=mfa_not_enrolled"),
                ctx,
            )
            .await;
            return PortalChangePasswordOutcome::MfaEnrollmentRequired;
        }
        // `require_specific_method` (AP3). The only method fixed on this path is the password.
        if let Some(unmet) =
            policy_decision.unmet_method_requirement(&[AuthenticationMethod::Password], false)
        {
            self.record_policy_denied(
                tenant_id,
                user.id,
                &format!(
                    "policy={} reason=method_required required={}",
                    unmet.policy_code,
                    unmet.requirement.describe()
                ),
                ctx,
            )
            .await;
            return PortalChangePasswordOutcome::PolicyDenied;
        }

        // The sign-in completed with a single factor: reset the failure counter and lock (SEC3; not before the
        // second factor above, or this path would hand back the attempts a wrong second factor used up).
        if let Err(e) = self.clear_login_failures(&user).await {
            return PortalChangePasswordOutcome::Internal(e);
        }

        let (sso_session_id, sso_absolute_ttl_secs) = match self
            .issue_sso(
                tenant_id,
                &user,
                vec![AuthenticationMethod::Password],
                ctx,
                now,
            )
            .await
        {
            Ok(PortalSso::Issued {
                sso_session_id,
                sso_absolute_ttl_secs,
            }) => (sso_session_id, sso_absolute_ttl_secs),
            Ok(PortalSso::EnrollmentRequired { ticket }) => {
                return PortalChangePasswordOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => return PortalChangePasswordOutcome::Internal(e),
        };
        PortalChangePasswordOutcome::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
            user_language: user.language.clone(),
        }
    }
}
