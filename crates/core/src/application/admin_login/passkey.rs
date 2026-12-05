//! Signing in to the admin console with a passkey, and issuing its SSO session.

use super::*;

impl AdminLoginService {
    /// Admin console login with a passkey (WebAuthn).
    ///
    /// It differs from the password path ([`Self::login`]) in three points, all the same rules as passkey login
    /// in the OIDC authorization flow ([`crate::application::passkey_authentication`]):
    ///
    /// 1. No login identifier resolution and no lockout increment. The discoverable credential itself names
    ///    the owner, and there is no secret to brute-force.
    /// 2. Satisfies `require_mfa` (multi-factor, phishing-resistant: possession + User Verification).
    ///    **Admins under `require_mfa` who cannot enter via the password path can enter only via this path.**
    /// 3. Ignores forced password change (`must_change_password`). This path does not use passwords,
    ///    so forcing a change is meaningless.
    ///
    /// Admin permission check, authentication policy evaluation and SSO issuance go through exactly the same steps as the password path.
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn login_with_passkey(
        &self,
        tenant: TenantContext,
        cmd: AdminPasskeyLoginCommand,
        ctx: &RequestContext,
    ) -> AdminLoginOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Per-IP rate limit (same order and limit as the password path).
        if let Err(refusal) = self
            .credentials
            .admit(&self.attempt(tenant_id, now, ctx))
            .await
        {
            return refusal.into();
        }

        // 2. Verify the WebAuthn assertion. Account validity and the tenant boundary (ADR-0009 §8) are
        //    confirmed here. `Direct` requires the challenge to be outside the authorization flow.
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

        // 2.5. Email verification gate (SEC6b; same check as the password path and the portal's passkey path).
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) => u,
            Ok(None) => return AdminLoginOutcome::InvalidCredentials,
            Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
        };
        if let Err(outcome) = self.ensure_email_verified(tenant_id, &user, ctx).await {
            return outcome;
        }

        // 3. Permission check (same decision as step 6 of the password path; ADR-0009 §4).
        let has_admin = match self
            .permissions
            .has_any_permission(
                tenant_id,
                user_id,
                &[permission::TENANT_ADMIN, permission::SYSTEM_ADMIN],
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return AdminLoginOutcome::Internal(e.to_string()),
        };
        if !has_admin {
            self.audit
                .record(
                    AuditEventType::LoginFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user_id),
                    None,
                    Some("missing_admin_permission"),
                    ctx,
                )
                .await;
            return AdminLoginOutcome::Forbidden;
        }

        // 4. Authentication policy evaluation (AP2). The method used is a single passkey, with User Verification.
        if let Err(outcome) = self
            .check_policy(
                tenant_id,
                user_id,
                &[AuthenticationMethod::WebAuthn],
                true,
                false,
                ctx,
            )
            .await
        {
            return outcome;
        }

        // 5. Issue the SSO session (same mechanism as the password path; only the method is WebAuthn).
        match self
            .issue_sso(
                tenant_id,
                user_id,
                verified.home_tenant_id,
                vec![AuthenticationMethod::WebAuthn],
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

    /// Issues the SSO session and records it in the audit (session_id in the cookie, SHA-256 hash in the DB;
    /// same mechanism as `login.rs`). Shared by the three paths: password, forced password change, passkey.
    ///
    /// The lifetime is decided by the user's **home** tenant (`home_tenant_id`). The SSO session is shared across
    /// tenants, so it is not decided by the tenant of the screen logged in from (ADR-0058).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn issue_sso(
        &self,
        tenant_id: TenantId,
        user_id: uuid::Uuid,
        home_tenant_id: TenantId,
        methods: Vec<AuthenticationMethod>,
        ctx: &RequestContext,
        now: time::OffsetDateTime,
    ) -> Result<AdminSso, String> {
        if let Some(gate) = &self.device_gate {
            let admission = gate
                .admit(
                    AdmissionAttempt {
                        tenant_id,
                        user_id,
                        home_tenant_id,
                        methods: &methods,
                        client_id: None,
                        app_approved: false,
                    },
                    ctx,
                    now,
                )
                .await
                .map_err(|e| e.to_string())?;
            if let Admission::EnrollmentRequired { ticket } = admission {
                return Ok(AdminSso::EnrollmentRequired(ticket));
            }
        }
        let lifetime = self
            .settings
            .sso_session_lifetime(home_tenant_id)
            .await
            .map_err(|e| e.to_string())?;
        let sso_session_id = crypto::random_hex(32);
        let sso = SsoSession::establish(
            crypto::sha256_hex(&sso_session_id),
            user_id,
            now,
            lifetime.idle,
            lifetime.absolute,
            methods,
            ctx.user_agent.clone(),
            ctx.ip_address.clone(),
        );
        if let Err(e) = self.sso_sessions.create(&sso).await {
            return Err(e.to_string());
        }
        self.audit
            .record(
                AuditEventType::SsoSessionCreated,
                AuditResult::Success,
                Some(tenant_id),
                Some(user_id),
                None,
                None,
                ctx,
            )
            .await;
        self.audit
            .record(
                AuditEventType::LoginSucceeded,
                AuditResult::Success,
                Some(tenant_id),
                Some(user_id),
                None,
                None,
                ctx,
            )
            .await;
        Ok(AdminSso::Issued(sso_session_id, sso.absolute_ttl_secs()))
    }
}
