//! What the browser does: start a request, complete it and sign in.

use super::*;

impl AppApprovalService {
    // ── Request and completion (web login screen) ─────────────────────────────────

    /// Starts a "continue with the app" request. The returned mark is handed only to the starting browser (cookie).
    pub async fn start_request(
        &self,
        tenant: TenantContext,
        cmd: StartApproval<'_>,
        ctx: &RequestContext,
    ) -> StartApprovalOutcome {
        if self.policy.is_none() {
            return StartApprovalOutcome::Disabled;
        }
        let now = self.deps.clock.now();
        if self.rate_limit(ctx, now).is_err() {
            return StartApprovalOutcome::RateLimited;
        }
        // If it came mid-authorization, link that AuthSession (show the RP's name, continue on completion).
        let (auth_session_hash, client_id) = match cmd.auth_session_id {
            Some(id) => {
                let hash = AuthSessionIdHash::of_plain(id);
                match self
                    .deps
                    .auth_sessions
                    .find(tenant.tenant_id(), &hash)
                    .await
                {
                    Ok(Some(s)) if !s.is_expired_at(now) => (
                        Some(hash.as_str().to_string()),
                        Some(s.client_id().to_string()),
                    ),
                    Ok(_) => (None, None),
                    Err(e) => return StartApprovalOutcome::Internal(e.to_string()),
                }
            }
            None => (None, None),
        };
        let (browser_binding, browser_binding_hash) = app_approver::new_browser_binding();
        let request = ApprovalRequest {
            id: app_approver::random_value(),
            tenant_id: tenant.tenant_id().as_uuid(),
            browser_binding_hash,
            auth_session_hash,
            client_id,
            challenge: app_approver::random_value(),
            state: ApprovalState::Pending,
            ip_address: ctx.ip_address.clone(),
            country: cmd
                .country
                .and_then(CountryCode::parse)
                .map(|c| c.as_str().to_string()),
            approver_key: None,
            user_id: None,
            code_hash: None,
            code_expires_at: None,
            created_at: now,
            expires_at: now + Duration::seconds(REQUEST_TTL_SECS),
        };
        if let Err(e) = self.deps.requests.insert(&request).await {
            return StartApprovalOutcome::Internal(e.to_string());
        }
        StartApprovalOutcome::Started {
            request_id: request.id,
            browser_binding,
        }
    }

    /// Completes in the browser the app opened, matching the code and the mark.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn complete_request(
        &self,
        tenant: TenantContext,
        request_id: &str,
        code: &str,
        browser_binding: Option<&str>,
        ctx: &RequestContext,
    ) -> CompleteApprovalOutcome {
        if self.policy.is_none() {
            return CompleteApprovalOutcome::Invalid;
        }
        let now = self.deps.clock.now();
        let request = match self
            .deps
            .requests
            .find(tenant.tenant_id().as_uuid(), request_id)
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => return CompleteApprovalOutcome::Invalid,
            Err(e) => return CompleteApprovalOutcome::Internal(e.to_string()),
        };
        let (Some(code_hash), Some(code_expires_at), Some(key_ref), Some(user_id)) = (
            request.code_hash.as_deref(),
            request.code_expires_at,
            request.approver_key,
            request.user_id,
        ) else {
            return CompleteApprovalOutcome::Invalid;
        };
        if request.state != ApprovalState::Approved
            || code_expires_at <= now
            || crypto::sha256_hex(code) != code_hash
        {
            return CompleteApprovalOutcome::Invalid;
        }
        let same_browser =
            browser_binding.is_some_and(|b| crypto::sha256_hex(b) == request.browser_binding_hash);
        if !same_browser {
            return self
                .refuse_another_browser(tenant, &request, user_id, key_ref, now, ctx)
                .await;
        }
        // Only the one that managed to move the state completes (double use of the same code passes only once).
        match self
            .deps
            .requests
            .transition(
                &request.id,
                ApprovalState::Approved,
                ApprovalState::Completed,
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => return CompleteApprovalOutcome::Invalid,
            Err(e) => return CompleteApprovalOutcome::Internal(e.to_string()),
        }
        let user = match self.member(tenant.tenant_id(), user_id).await {
            Ok(user) => user,
            Err(AppApproverError::Internal(e)) => return CompleteApprovalOutcome::Internal(e),
            Err(_) => return CompleteApprovalOutcome::UserUnavailable,
        };
        self.sign_in(tenant, &request, &user, key_ref, now, ctx)
            .await
    }

    /// Completion in a browser whose mark does not match: end the request, audit it, notify. No login is allowed.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn refuse_another_browser(
        &self,
        tenant: TenantContext,
        request: &ApprovalRequest,
        user_id: Uuid,
        key_ref: Uuid,
        now: OffsetDateTime,
        ctx: &RequestContext,
    ) -> CompleteApprovalOutcome {
        match self
            .deps
            .requests
            .transition(&request.id, ApprovalState::Approved, ApprovalState::Refused)
            .await
        {
            Ok(true) => {}
            // Do not notify a second time for a request already completed or denied.
            Ok(false) => return CompleteApprovalOutcome::AnotherBrowser,
            Err(e) => return CompleteApprovalOutcome::Internal(e.to_string()),
        }
        self.deps
            .audit
            .record(
                AuditEventType::AppApprovalRefused,
                AuditResult::Failure,
                Some(tenant.tenant_id()),
                Some(user_id),
                request.client_id.as_deref(),
                Some(&format!("approver_key={key_ref} reason=browser_binding")),
                ctx,
            )
            .await;
        match self.deps.users.find_by_id(user_id).await {
            Ok(Some(user)) => {
                let device_name = match self.deps.keys.list_for_user(user_id).await {
                    Ok(keys) => keys
                        .into_iter()
                        .find(|k| k.id == key_ref)
                        .map(|k| k.device_name)
                        .unwrap_or_default(),
                    Err(_) => String::new(),
                };
                self.alert(
                    &user,
                    SecurityAlertKind::AppApprovalFromAnotherBrowser { device_name },
                    now,
                    None,
                    ctx,
                    &request.id,
                )
                .await;
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "user for a refused approval could not be read"),
        }
        CompleteApprovalOutcome::AnotherBrowser
    }

    /// Runs the authentication policy, creates an SSO session (app-approved, 30 days) and continues the authorization.
    #[expect(clippy::too_many_lines, clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn sign_in(
        &self,
        tenant: TenantContext,
        request: &ApprovalRequest,
        user: &User,
        key_ref: Uuid,
        now: OffsetDateTime,
        ctx: &RequestContext,
    ) -> CompleteApprovalOutcome {
        let tenant_id = tenant.tenant_id();
        let mut originating = None;
        if let Some(hash) = request.auth_session_hash.as_deref() {
            match self
                .deps
                .auth_sessions
                .find(tenant_id, &AuthSessionIdHash::from_stored(hash.to_string()))
                .await
            {
                Ok(Some(s)) if !s.is_expired_at(now) => originating = Some(s),
                Ok(_) => {}
                Err(e) => return CompleteApprovalOutcome::Internal(e.to_string()),
            }
        }
        let requested_acr = originating
            .as_ref()
            .map(|s| s.request().requested_acr())
            .unwrap_or_default();
        let audience = match originating.as_ref() {
            Some(s) => PolicyAudience::OidcClient(s.client_id()),
            None => PolicyAudience::Unaddressed,
        };
        let decision = match self
            .deps
            .policy_gate
            .decide(PolicyQuery {
                tenant_id,
                audience,
                user_id: user.id,
                ip_address: ctx.ip_address.as_deref(),
                requested_acr: &requested_acr,
                now,
            })
            .await
        {
            Ok(d) => d,
            Err(e) => return CompleteApprovalOutcome::Internal(e.to_string()),
        };
        // The approval is a signature by a Keystore key (possession) unlocked by fingerprint (biometric), so it satisfies an MFA requirement.
        // It does not satisfy a method requirement ("must be a passkey").
        let denied = matches!(decision, PolicyDecision::Deny { .. })
            || decision
                .unmet_method_requirement(&[AuthenticationMethod::AppApproval], true)
                .is_some();
        if denied {
            self.deps
                .audit
                .record(
                    AuditEventType::LoginPolicyDenied,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    request.client_id.as_deref(),
                    Some("method=app_approval"),
                    ctx,
                )
                .await;
            return CompleteApprovalOutcome::PolicyDenied;
        }

        let sso = match self
            .deps
            .sign_in
            .establish_sso_with_binding(
                SignIn {
                    tenant_id,
                    user_id: user.id,
                    home_tenant_id: user.tenant_id,
                    methods: vec![AuthenticationMethod::AppApproval],
                    client_id: request.client_id.as_deref(),
                    success_event: AuditEventType::LoginSucceeded,
                    success_detail: Some(format!("method=app_approval approver_key={key_ref}")),
                },
                crate::domain::session_key::SessionBinding::AppApproval,
                ctx,
                now,
            )
            .await
        {
            Ok(crate::application::sign_in_completion::Establishment::Established(sso)) => *sso,
            // A login approved with the authenticator app passes the gate (task #916; the approving key is a key of a device registered with a passkey).
            Ok(
                crate::application::sign_in_completion::Establishment::DeviceEnrollmentRequired {
                    ..
                },
            ) => {
                return CompleteApprovalOutcome::Internal(
                    "app approval was sent to device enrollment".to_string(),
                )
            }
            Err(e) => return CompleteApprovalOutcome::Internal(e.to_string()),
        };
        if let Err(e) = self
            .deps
            .keys
            .link_session(&sso.session().session_hash, key_ref)
            .await
        {
            // If the binding cannot be kept, the login state could not be cut by revocation. Delete what was created and refuse.
            let _ = self
                .deps
                .sso_sessions
                .delete(&sso.session().session_hash)
                .await;
            return CompleteApprovalOutcome::Internal(e.to_string());
        }
        self.continue_authorization(tenant, originating, &sso, now, ctx)
            .await
    }

    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn continue_authorization(
        &self,
        tenant: TenantContext,
        originating: Option<crate::domain::auth_session::AuthSession>,
        sso: &EstablishedSso,
        now: OffsetDateTime,
        ctx: &RequestContext,
    ) -> CompleteApprovalOutcome {
        let sso_session_id = sso.session_id().to_string();
        let sso_absolute_ttl_secs = sso.absolute_ttl_secs();
        let Some(mut session) = originating else {
            return CompleteApprovalOutcome::Success {
                location: None,
                form_post: None,
                sso_session_id,
                sso_absolute_ttl_secs,
            };
        };
        match self
            .deps
            .sign_in
            .continue_authorization(tenant, &mut session, sso, now, ctx)
            .await
        {
            Ok(AuthorizationContinuation::ConsentRequired { auth_session_id }) => {
                CompleteApprovalOutcome::ConsentRequired {
                    auth_session_id,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AuthorizationContinuation::ApplicationNotPermitted {
                application_name,
                reason,
            }) => CompleteApprovalOutcome::ApplicationNotPermitted {
                application_name,
                reason,
                sso_session_id,
                sso_absolute_ttl_secs,
            },
            Ok(AuthorizationContinuation::Authorized(dispatch)) => {
                CompleteApprovalOutcome::Success {
                    location: Some(dispatch.location),
                    form_post: dispatch.form_post,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Err(e) => CompleteApprovalOutcome::Internal(e.to_string()),
        }
    }
}
