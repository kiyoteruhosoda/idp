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
        if user.is_locked_at(now) || !user.is_active() {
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
                self.record_failure(tenant_id, Some(user_id), "invalid_totp", ctx)
                    .await;
                return PortalMfaOutcome::InvalidCode;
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
}
