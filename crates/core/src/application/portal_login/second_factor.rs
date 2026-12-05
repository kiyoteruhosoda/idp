//! Checking the second factor and the ticket that carries a sign-in to it.

use super::*;

impl PortalLoginService {
    /// Resolves the user awaiting MFA from `mfa_ticket` (AP9; used to decide where to send the email OTP).
    /// `None` if the ticket is invalid or expired.
    pub fn pending_mfa_user(&self, tenant: TenantContext, ticket: &str) -> Option<Uuid> {
        self.verify_ticket(tenant.tenant_id(), ticket, self.clock.now())
    }

    /// Verifies the second factor (AP9). If it passes, returns the authentication method to record. Uses the same order and
    /// normalization as `MfaLoginService` (if rules differed per path, codes passing on only one side would appear).
    pub(super) async fn verify_second_factor(
        &self,
        user_id: Uuid,
        code: &str,
        now: OffsetDateTime,
    ) -> Result<Option<AuthenticationMethod>, String> {
        // A TOTP stopped in the registry doesn't pass even if the secret remains (AP9; suspension and revocation are
        // only written to the registry, so without checking here "an authenticator that was supposedly stopped" would get in).
        let totp_blocked = is_blocked_in_registry(
            self.authenticators.as_ref(),
            user_id,
            AuthenticatorType::Totp,
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        match self.totp_secrets.find_by_user_id(user_id).await {
            Ok(Some(record)) if record.is_confirmed() && !totp_blocked => {
                let secret = crypto::decrypt(&record.secret_encrypted, &self.key_encryption_key)
                    .map_err(|e| e.to_string())?;
                if let Some(step) = verify_totp_code(&secret, code).map_err(|e| e.to_string())? {
                    // Pass only if the accepted step could be recorded (refuses reuse of the same or an older code).
                    let recorded = self
                        .totp_secrets
                        .record_totp_step_if_newer(user_id, step as i64, self.clock.now())
                        .await
                        .map_err(|e| e.to_string())?;
                    if recorded {
                        return Ok(Some(AuthenticationMethod::Totp));
                    }
                }
            }
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }

        for (authenticator_type, method) in [
            (
                AuthenticatorType::RecoveryCode,
                AuthenticationMethod::RecoveryCode,
            ),
            (AuthenticatorType::EmailOtp, AuthenticationMethod::EmailOtp),
            // SMS OTP (AP13). It's the same kind of "one-time code", so it is consumed on the same path.
            // Rows of registered phone numbers hold no secret, so they don't match here.
            (AuthenticatorType::SmsOtp, AuthenticationMethod::SmsOtp),
        ] {
            if consume_single_use_code(
                self.authenticators.as_ref(),
                user_id,
                authenticator_type,
                code,
                now,
            )
            .await
            .map_err(|e| e.to_string())?
            {
                return Ok(Some(method));
            }
        }
        Ok(None)
    }

    /// Issues a signed `mfa_ticket`.
    pub(super) fn issue_ticket(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        now: OffsetDateTime,
    ) -> String {
        let exp = now.unix_timestamp() + MFA_TICKET_TTL_SECS;
        sign_ticket(&self.ticket_secret, tenant_id.as_uuid(), user_id, exp)
    }

    /// Verifies the `mfa_ticket` and returns `user_id` if valid (tenant match, signature match, not expired).
    pub(super) fn verify_ticket(
        &self,
        tenant_id: TenantId,
        ticket: &str,
        now: OffsetDateTime,
    ) -> Option<Uuid> {
        verify_ticket(
            &self.ticket_secret,
            tenant_id.as_uuid(),
            ticket,
            now.unix_timestamp(),
        )
    }
}
