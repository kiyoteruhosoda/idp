//! The second step of a portal sign-in.

use super::*;

impl PortalLoginService {
    /// TOTP verification (the second step, presenting the `mfa_ticket` from password authentication).
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn verify_mfa(
        &self,
        tenant: TenantContext,
        cmd: PortalMfaCommand,
        ctx: &RequestContext,
    ) -> PortalMfaOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Per-IP rate limit.
        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                return PortalMfaOutcome::RateLimited;
            }
        }

        // 2. Verify the ticket (signature, tenant, expiry).
        let Some(user_id) = self.verify_ticket(tenant_id, &cmd.mfa_ticket, now) else {
            return PortalMfaOutcome::TicketExpired;
        };

        // 3. Fetch the user and check it is active.
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) => u,
            Ok(None) => return PortalMfaOutcome::TicketExpired,
            Err(e) => return PortalMfaOutcome::Internal(e.to_string()),
        };
        // 3.1. Check the lock state (SEC3). The same `locked_until` as password authentication, so a lock from
        //      wrong passwords or wrong second factors on any path stops this step too.
        if user.is_locked_at(now) {
            self.audit
                .record(
                    AuditEventType::LoginLocked,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user_id),
                    None,
                    Some("account_locked"),
                    ctx,
                )
                .await;
            return PortalMfaOutcome::Locked;
        }
        if !user.is_active() {
            return PortalMfaOutcome::TicketExpired;
        }

        // 4. Verify the second factor. Like OIDC login, one input field accepts TOTP, recovery codes or email OTP
        //    (AP9; keeps a recovery path for users who lost their authenticator).
        let second_factor = match self
            .verify_second_factor(user_id, &cmd.totp_code, now)
            .await
        {
            Ok(Some(method)) => method,
            Ok(None) => {
                return self
                    .handle_second_factor_failure(tenant_id, &user, ctx)
                    .await
            }
            Err(e) => return PortalMfaOutcome::Internal(e),
        };

        // 4.5. Re-evaluate the authentication policy (AP2/AP3). Even if the policy changed to `deny` after the ticket was issued,
        //      SSO is not issued (so a stale decision isn't honored for the ticket's 5-minute lifetime).
        //      `require_mfa` is satisfied at this point (the second factor is verified), but
        //      `require_specific_method` depends on whether **the second factor actually used** matches the requirement, so
        //      it is checked here against the final set of methods (passing through on `Ok(_)` would let TOTP
        //      bypass a WebAuthn-required policy).
        let used_methods = [AuthenticationMethod::Password, second_factor];
        match self
            .evaluate_policy(tenant_id, user_id, ctx.ip_address.as_deref())
            .await
        {
            Ok(PolicyDecision::Deny { policy_code }) => {
                self.record_policy_denied(
                    tenant_id,
                    user_id,
                    &format!("policy={policy_code}"),
                    ctx,
                )
                .await;
                return PortalMfaOutcome::PolicyDenied;
            }
            Ok(decision) => {
                // The portal doesn't go through WebAuthn, so User Verification is treated as not performed.
                if let Some(unmet) = decision.unmet_method_requirement(&used_methods, false) {
                    self.record_policy_denied(
                        tenant_id,
                        user_id,
                        &format!(
                            "policy={} reason=method_required required={}",
                            unmet.policy_code,
                            unmet.requirement.describe()
                        ),
                        ctx,
                    )
                    .await;
                    return PortalMfaOutcome::PolicyDenied;
                }
            }
            Err(e) => return PortalMfaOutcome::Internal(e),
        }

        // 4.9. The sign-in is complete: reset the failure counter and lock (SEC3, same as `MfaLoginService`).
        if let Err(e) = self.clear_login_failures(&user).await {
            return PortalMfaOutcome::Internal(e);
        }

        // 5. Issue the SSO session.
        let (sso_session_id, sso_absolute_ttl_secs) = match self
            .issue_sso(
                tenant_id,
                &user,
                vec![AuthenticationMethod::Password, second_factor],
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
                return PortalMfaOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => return PortalMfaOutcome::Internal(e),
        };
        PortalMfaOutcome::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
            user_language: user.language.clone(),
        }
    }

    /// Counts a wrong second factor on the same `users.failed_login_count` as a wrong password and locks at the
    /// limit (SEC3, same as `MfaLoginService::handle_totp_failure`). A separate counter, or none, would let
    /// someone who knows the password keep guessing the second factor without ever being locked.
    async fn handle_second_factor_failure(
        &self,
        tenant_id: TenantId,
        user: &User,
        ctx: &RequestContext,
    ) -> PortalMfaOutcome {
        let now = self.clock.now();
        // The threshold is the value of the user's home tenant (the lock state lives on the user row. ADR-0058).
        let lockout = match self.settings.login_lockout(user.tenant_id).await {
            Ok(lockout) => lockout,
            Err(e) => return PortalMfaOutcome::Internal(e.to_string()),
        };
        // The increment and lock decision are kept in a single UPDATE statement (SEC13).
        let failure = match self.users.record_login_failure(user.id, lockout, now).await {
            Ok(f) => f,
            Err(e) => return PortalMfaOutcome::Internal(e.to_string()),
        };
        self.record_failure(tenant_id, Some(user.id), "invalid_totp", ctx)
            .await;
        if failure.is_locked() {
            self.audit
                .record(
                    AuditEventType::LoginLocked,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    None,
                    Some("too_many_failures"),
                    ctx,
                )
                .await;
            return PortalMfaOutcome::Locked;
        }
        PortalMfaOutcome::InvalidCode
    }
}
