//! The portal's side of the second step: its tickets and the second factor, both through the part shared with
//! the admin console (`second_factor_check`).

use super::*;

impl PortalLoginService {
    /// Resolves the user awaiting MFA from `mfa_ticket` (AP9; used to decide where to send the email OTP).
    /// `None` if the ticket is invalid or expired.
    pub fn pending_mfa_user(&self, tenant: TenantContext, ticket: &str) -> Option<Uuid> {
        self.verify_ticket(tenant.tenant_id(), ticket, self.clock.now())
    }

    /// Whether the user has a confirmed TOTP (which sends the sign-in to the second step).
    pub(super) async fn has_totp(&self, user_id: Uuid) -> Result<bool, String> {
        self.second_factor.has_confirmed_totp(user_id).await
    }

    /// Verifies the second factor (AP9). If it passes, returns the authentication method to record.
    pub(super) async fn verify_second_factor(
        &self,
        user_id: Uuid,
        code: &str,
        now: OffsetDateTime,
    ) -> Result<Option<AuthenticationMethod>, String> {
        self.second_factor.verify(user_id, code, now).await
    }

    /// Issues a signed `mfa_ticket` for the portal.
    pub(super) fn issue_ticket(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        now: OffsetDateTime,
    ) -> String {
        self.second_factor
            .issue_ticket(TicketPurpose::Portal, tenant_id, user_id, now)
    }

    /// Verifies a portal `mfa_ticket` and returns `user_id` if valid (purpose, tenant, signature, not expired).
    pub(super) fn verify_ticket(
        &self,
        tenant_id: TenantId,
        ticket: &str,
        now: OffsetDateTime,
    ) -> Option<Uuid> {
        self.second_factor
            .verify_ticket(TicketPurpose::Portal, tenant_id, ticket, now)
    }
}
