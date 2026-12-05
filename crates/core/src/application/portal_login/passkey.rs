//! Signing in to the portal with a passkey.

use super::*;

impl PortalLoginService {
    /// Portal login with a passkey (WebAuthn).
    ///
    /// The differences from the password path ([`Self::login`]) follow the same rules as passkey login in the OIDC
    /// authorization flow ([`crate::application::passkey_authentication`]):
    ///
    /// 1. No login identifier resolution and no lockout increments (there's no secret to brute-force).
    /// 2. **No TOTP input step.** A passkey is multi-factor (possession + User Verification) and
    ///    phishing-resistant, satisfying `require_mfa`. Requiring "passkey + TOTP" from users with TOTP set up
    ///    gains nothing.
    /// 3. Forced password change (`must_change_password`) is not checked (the path doesn't use a password).
    ///
    /// **The email verification gate (SEC6b) remains.** It decides not credential strength but "may this account
    /// enter the portal", and changing the authentication method is no reason to drop it.
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn login_with_passkey(
        &self,
        tenant: TenantContext,
        cmd: PortalPasskeyLoginCommand,
        ctx: &RequestContext,
    ) -> PortalLoginOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Per-IP rate limit (same order and same limit as the password path).
        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                self.record_failure(tenant_id, None, "ip_rate_limited", ctx)
                    .await;
                return PortalLoginOutcome::RateLimited;
            }
        }

        // 2. Verify the WebAuthn assertion. Account validity and the tenant boundary (ADR-0009 §8) are
        //    confirmed here. `Direct` requires that the challenge is from outside the authorization flow.
        let verified = match self
            .passkey_assertion
            .verify(
                tenant_id,
                cmd.challenge_id,
                cmd.credential,
                PasskeyFlow::Direct,
                ctx,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return e.into(),
        };
        let user_id = verified.user_id;

        // 3. Look up the user again for the display language and email verification state in the response (validity was decided in 2.).
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) => u,
            Ok(None) => return PortalLoginOutcome::InvalidCredentials,
            Err(e) => return PortalLoginOutcome::Internal(e.to_string()),
        };

        // 4. Email verification gate (SEC6b). Same check as step 7 of the password path.
        if !user.email_verified {
            self.record_failure(tenant_id, Some(user.id), "email_not_verified", ctx)
                .await;
            return PortalLoginOutcome::EmailVerificationRequired;
        }

        // 5. Authentication policy evaluation (AP2). `deny` refuses; `require_mfa` is satisfied by the passkey.
        let policy_decision = match self
            .evaluate_policy(tenant_id, user.id, ctx.ip_address.as_deref())
            .await
        {
            Ok(d) => d,
            Err(e) => return PortalLoginOutcome::Internal(e),
        };
        if let PolicyDecision::Deny { policy_code } = &policy_decision {
            self.record_policy_denied(tenant_id, user.id, &format!("policy={policy_code}"), ctx)
                .await;
            return PortalLoginOutcome::PolicyDenied;
        }
        // `require_specific_method` (AP3). The method used is a single passkey with User Verification done.
        // No more factors can be added on this path, so if not satisfied, refuse without issuing SSO.
        if let Some(unmet) =
            policy_decision.unmet_method_requirement(&[AuthenticationMethod::WebAuthn], true)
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
            return PortalLoginOutcome::PolicyDenied;
        }

        // 6. Issue the SSO session (same mechanism as the password path; only the method is WebAuthn).
        let (sso_session_id, sso_absolute_ttl_secs) = match self
            .issue_sso(
                tenant_id,
                &user,
                vec![AuthenticationMethod::WebAuthn],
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
                return PortalLoginOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => return PortalLoginOutcome::Internal(e),
        };
        PortalLoginOutcome::Success {
            sso_session_id,
            sso_absolute_ttl_secs,
            user_language: user.language.clone(),
        }
    }
}
