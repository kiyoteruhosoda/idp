//! After the provider answered: completing the sign-in, resuming the authorization and linking the account.

use super::*;

impl ExternalLoginService {
    /// Shared processing after identity is verified at the external IdP (protocol-independent).
    #[expect(clippy::too_many_lines, clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn complete(
        &self,
        tenant: TenantContext,
        provider: &crate::domain::external_idp::ExternalIdentityProvider,
        request: &ExternalLoginRequest,
        claims: crate::domain::external_idp::ExternalClaims,
        ctx: &RequestContext,
    ) -> CallbackOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();
        // 5. Resolve the user by `iss` + `sub`.
        let identity = match self
            .identities
            .find_by_subject(provider.id, &claims.issuer, &claims.subject)
            .await
        {
            Ok(v) => v,
            Err(e) => return CallbackOutcome::Internal(e.to_string()),
        };
        let user_id = match identity.as_ref() {
            Some(existing) => existing.user_id,
            None => match self.auto_link(tenant, provider, &claims).await {
                Ok(Some(id)) => id,
                Ok(None) => {
                    self.record_failure(tenant, &provider.provider_code, "not_linked", ctx)
                        .await;
                    return CallbackOutcome::NotLinked;
                }
                Err(e) => return CallbackOutcome::Internal(e),
            },
        };

        // 6. Check the user's state.
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) if u.is_active() && !u.is_locked_at(now) => u,
            Ok(_) => {
                self.record_failure(tenant, &provider.provider_code, "user_unavailable", ctx)
                    .await;
                return CallbackOutcome::UserUnavailable;
            }
            Err(e) => return CallbackOutcome::Internal(e.to_string()),
        };

        // 7. Authentication policy (AP2/AP3). Authenticating externally is no reason to escape `deny`.
        //
        //    If it came from the middle of an OIDC authorization flow, look up that auth_session **before evaluating**
        //    and put the application and `acr_values` into the context. Evaluating with an empty context would let policies
        //    conditioned on `application_ids` or `requested_acr` fail to match, so conditional denials and method requirements
        //    could be bypassed via an external IdP (this auth_session is used to issue the code later, so it's not true that
        //    "there is no client context"). If started from the portal, leaving it empty is fine.
        let originating_session = match request.auth_session_id_hash.as_deref() {
            Some(id_hash) => match self
                .auth_sessions
                .find(
                    tenant_id,
                    &AuthSessionIdHash::from_stored(id_hash.to_string()),
                )
                .await
            {
                Ok(session) => session,
                Err(e) => return CallbackOutcome::Internal(e.to_string()),
            },
            None => None,
        };
        let requested_acr = originating_session
            .as_ref()
            .map(|s| s.request().requested_acr())
            .unwrap_or_default();
        // The target of the authentication policy is the application (ADR-0054 decision 5). Outside the authorization flow
        // (linking started from account settings) there is no client.
        let audience = match originating_session.as_ref() {
            Some(session) => PolicyAudience::OidcClient(session.client_id()),
            None => PolicyAudience::Unaddressed,
        };
        let decision = match self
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
            Ok(decision) => decision,
            Err(e) => return CallbackOutcome::Internal(e.to_string()),
        };
        match &decision {
            PolicyDecision::Allow { .. } => {}
            PolicyDecision::Deny { policy_code } => {
                self.record_policy_denied(tenant, user.id, &format!("policy={policy_code}"), ctx)
                    .await;
                return CallbackOutcome::PolicyDenied;
            }
            PolicyDecision::RequireMfa { policy_code } => {
                // From assay's point of view, external IdP authentication is single-factor (MFA on the external side isn't observable.
                // §13.3). Users subject to an MFA-required policy are not let through on this path.
                self.record_policy_denied(
                    tenant,
                    user.id,
                    &format!("policy={policy_code} reason=external_idp_is_single_factor"),
                    ctx,
                )
                .await;
                return CallbackOutcome::PolicyDenied;
            }
            PolicyDecision::RequireMethods { .. } => {
                // The only method recorded via an external IdP is `external_idp`. If it disagrees with the requirement, it doesn't pass
                // (which authenticator was used on the external side can't be observed, so the requirement can't be considered met).
                if let Some(unmet) =
                    decision.unmet_method_requirement(&[AuthenticationMethod::ExternalIdp], false)
                {
                    self.record_policy_denied(
                        tenant,
                        user.id,
                        &format!(
                            "policy={} reason=method_required required={}",
                            unmet.policy_code,
                            unmet.requirement.describe()
                        ),
                        ctx,
                    )
                    .await;
                    return CallbackOutcome::PolicyDenied;
                }
            }
        }

        // 8. Update the link's last-used time (on first link, `auto_link` already created it).
        if let Some(existing) = identity {
            if let Err(e) = self.identities.touch_last_used(existing.id, now).await {
                tracing::warn!(error = %e, "failed to record external identity usage");
            }
        }

        // 9. Issue the SSO session (it ends here too when coming from outside the authorization flow).
        let sso = match self
            .sign_in
            .establish_sso(
                SignIn {
                    tenant_id,
                    user_id: user.id,
                    home_tenant_id: user.tenant_id,
                    methods: vec![AuthenticationMethod::ExternalIdp],
                    client_id: None,
                    success_event: AuditEventType::ExternalLoginSucceeded,
                    success_detail: Some(format!("provider={}", provider.provider_code)),
                },
                ctx,
                now,
            )
            .await
        {
            Ok(Establishment::Established(sso)) => *sso,
            Ok(Establishment::DeviceEnrollmentRequired { ticket }) => {
                return CallbackOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => return CallbackOutcome::Internal(e.to_string()),
        };

        // 10. If it came from the middle of an OIDC authorization flow, proceed with the rest (consent check -> code issuance).
        //     Without proceeding here, the authorization request parameters (client_id, redirect_uri, PKCE, nonce) exist
        //     only in auth_session, so it couldn't get back to the RP.
        let Some(auth_session_id_hash) = request.auth_session_id_hash.clone() else {
            return CallbackOutcome::Success {
                location: SuccessLocation::Account,
                sso_session_id: sso.session_id().to_string(),
                sso_absolute_ttl_secs: sso.absolute_ttl_secs(),
                user_language: user.language.clone(),
            };
        };
        self.resume_authorization(tenant, &auth_session_id_hash, &user, &sso, now, ctx)
            .await
    }

    /// Resumes the interrupted OIDC authorization flow for a user authenticated at the external IdP.
    ///
    /// The steps are the same as other login paths (`SignInCompletion::continue_authorization`). All this owns is
    /// handling the auth_session expiring during the round trip to the external IdP: authentication at the external IdP
    /// itself succeeded, so the SSO stays issued and the user is returned to the account screen (they can't get back to
    /// the RP, but don't need to log in again).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn resume_authorization(
        &self,
        tenant: TenantContext,
        auth_session_id_hash: &str,
        user: &crate::domain::user::User,
        sso: &EstablishedSso,
        now: OffsetDateTime,
        ctx: &RequestContext,
    ) -> CallbackOutcome {
        let sso_session_id = sso.session_id().to_string();
        let sso_absolute_ttl_secs = sso.absolute_ttl_secs();
        let user_language = user.language.clone();
        let mut session = match self
            .auth_sessions
            .find(
                tenant.tenant_id(),
                &AuthSessionIdHash::from_stored(auth_session_id_hash.to_string()),
            )
            .await
        {
            Ok(Some(session)) if !session.is_expired_at(now) => session,
            Ok(_) => {
                // Authorization can't be resumed, but the login itself succeeded.
                tracing::info!("external login finished after its auth session had expired");
                return CallbackOutcome::Success {
                    location: SuccessLocation::Account,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                    user_language,
                };
            }
            Err(e) => return CallbackOutcome::Internal(e.to_string()),
        };

        match self
            .sign_in
            .continue_authorization(tenant, &mut session, sso, now, ctx)
            .await
        {
            Ok(AuthorizationContinuation::ConsentRequired { auth_session_id }) => {
                CallbackOutcome::ConsentRequired {
                    auth_session_id,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                    user_language,
                }
            }
            Ok(AuthorizationContinuation::ApplicationNotPermitted {
                application_name,
                reason,
            }) => CallbackOutcome::ApplicationNotPermitted {
                application_name,
                reason,
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language,
            },
            Ok(AuthorizationContinuation::Authorized(dispatch)) => CallbackOutcome::Success {
                location: SuccessLocation::Redirect {
                    location: dispatch.location,
                    form_post: dispatch.form_post,
                },
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language,
            },
            Err(e) => CallbackOutcome::Internal(e.to_string()),
        }
    }

    /// Links to an existing user by a verified email match (only if the provider allows it).
    ///
    /// Even if a user matches, no link is made unless the external IdP claims `email_verified`.
    /// Linking by an unclaimed email would let anyone who can register at the external IdP into someone else's account.
    pub(super) async fn auto_link(
        &self,
        tenant: TenantContext,
        provider: &crate::domain::external_idp::ExternalIdentityProvider,
        claims: &crate::domain::external_idp::ExternalClaims,
    ) -> Result<Option<uuid::Uuid>, String> {
        if !provider.allow_auto_link || !claims.email_verified {
            return Ok(None);
        }
        let Some(email) = claims
            .email
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
        else {
            return Ok(None);
        };
        let user = self
            .users
            .find_by_email(tenant.tenant_id(), email)
            .await
            .map_err(|e| e.to_string())?;
        let Some(user) = user.filter(|u| u.is_active()) else {
            return Ok(None);
        };

        let now = self.clock.now();
        let identity = ExternalIdentity {
            id: self.ids.new_id(),
            user_id: user.id,
            provider_id: provider.id,
            external_issuer: claims.issuer.clone(),
            external_subject: claims.subject.clone(),
            created_at: now,
            last_used_at: Some(now),
        };
        match self.identities.create(&identity).await {
            Ok(()) => Ok(Some(user.id)),
            // If the same link was created concurrently, use the winner's link (don't recreate).
            Err(crate::domain::error::DomainError::Conflict(_)) => {
                let existing = self
                    .identities
                    .find_by_subject(provider.id, &claims.issuer, &claims.subject)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(existing.map(|i| i.user_id))
            }
            Err(e) => Err(e.to_string()),
        }
    }
}
