//! The second step of an admin console sign-in (task #1184 point 1).

use super::*;

/// Audit reason for a second step whose ticket does not verify or whose user no longer exists (same as the
/// portal's second step).
const MFA_TICKET_INVALID: &str = "mfa_ticket_invalid";

impl AdminLoginService {
    /// Second-factor verification, presenting the `mfa_ticket` from the password step. Same order and the same
    /// parts as the portal's second step, plus the admin permission (it may have been revoked after the ticket
    /// was issued). Every refusal is audited.
    pub async fn verify_mfa(
        &self,
        tenant: TenantContext,
        cmd: AdminMfaCommand,
        ctx: &RequestContext,
    ) -> AdminLoginOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();
        let attempt = self.attempt(tenant_id, now, ctx);

        // 1. Per-IP rate limit (the same bucket as the password step).
        if let Err(refusal) = self.credentials.admit(&attempt).await {
            return refusal.into();
        }

        // 2.-4. The ticket, its user and the admin permission.
        let user = match self.second_step_user(&attempt, &cmd.mfa_ticket).await {
            Ok(user) => user,
            Err(outcome) => return outcome,
        };

        // 5. Verify the second factor. A wrong one raises the same counter as a wrong password and locks at
        //    the limit (SEC3).
        let second_factor = match self
            .second_factor
            .verify(user.id, &cmd.totp_code, now)
            .await
        {
            Ok(Some(method)) => method,
            Ok(None) => {
                return match self
                    .credentials
                    .count_failure(&attempt, &user, "invalid_totp")
                    .await
                {
                    Ok(FailureCount::Counted) => AdminLoginOutcome::InvalidCode,
                    Ok(FailureCount::Locked) => AdminLoginOutcome::Locked,
                    Err(e) => AdminLoginOutcome::Internal(e),
                }
            }
            Err(e) => return AdminLoginOutcome::Internal(e),
        };

        audit_consumed_code(&self.audit, tenant_id, user.id, second_factor, ctx).await;

        // 6. Re-evaluate the authentication policy against the final methods (AP2/AP3; a `deny` added after the
        //    ticket was issued, or a method requirement the second factor used does not meet).
        let used = [AuthenticationMethod::Password, second_factor];
        if let Err(outcome) = self
            .check_policy(tenant_id, user.id, &used, false, false, ctx)
            .await
        {
            return outcome;
        }

        // 7. The sign-in is complete: reset the failure counter and lock (SEC3).
        if let Err(e) = self.credentials.clear_failures(&user).await {
            return AdminLoginOutcome::Internal(e);
        }

        // 8. Issue the SSO session.
        match self
            .issue_sso(tenant_id, user.id, user.tenant_id, used.to_vec(), ctx, now)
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

    /// Steps 2-4 of [`Self::verify_mfa`]: the user the ticket was issued to, if it may still sign in to the
    /// admin console. Each refusal is audited.
    async fn second_step_user(
        &self,
        attempt: &Attempt<'_>,
        ticket: &str,
    ) -> Result<User, AdminLoginOutcome> {
        let (tenant_id, now) = (attempt.tenant_id, attempt.now);
        // 2. Verify the ticket (purpose, tenant, signature, expiry).
        let Some(user_id) =
            self.second_factor
                .verify_ticket(TicketPurpose::AdminConsole, tenant_id, ticket, now)
        else {
            self.credentials
                .record_refusal(attempt, None, MFA_TICKET_INVALID)
                .await;
            return Err(AdminLoginOutcome::TicketExpired);
        };

        // 3. Fetch the user; check the lock (SEC3, the same `locked_until` as the password) and that it is
        //    still active.
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) => u,
            Ok(None) => {
                self.credentials
                    .record_refusal(attempt, None, MFA_TICKET_INVALID)
                    .await;
                return Err(AdminLoginOutcome::TicketExpired);
            }
            Err(e) => return Err(AdminLoginOutcome::Internal(e.to_string())),
        };
        match self.credentials.ensure_can_sign_in(attempt, &user).await {
            Ok(()) => {}
            Err(Refusal::Locked) => return Err(AdminLoginOutcome::Locked),
            Err(Refusal::Internal(e)) => return Err(AdminLoginOutcome::Internal(e)),
            Err(Refusal::InvalidCredentials | Refusal::RateLimited) => {
                return Err(AdminLoginOutcome::TicketExpired)
            }
        }

        // 4. The admin permission, again (same decision as the password step; ADR-0009 §4).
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
            Err(e) => return Err(AdminLoginOutcome::Internal(e.to_string())),
        };
        if !has_admin {
            self.credentials
                .record_refusal(attempt, Some(user.id), "missing_admin_permission")
                .await;
            return Err(AdminLoginOutcome::Forbidden);
        }

        Ok(user)
    }
}
