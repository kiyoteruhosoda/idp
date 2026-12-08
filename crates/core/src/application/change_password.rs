//! Password change use case (ADR-0009 §5).
//!
//! Receives the `must_change_password` detected by `LoginService` (`LoginOutcome::PasswordChangeRequired`)
//! and sets a new password using the in-progress login's `auth_session_id` (password already verified).
//! Limited to the flow "a logged-in user authenticates with the current password and then sets a new one"
//! (ADR-0009 §5), so the current password must be entered again.
//!
//! After success, SSO issuance -> consent check -> code issuance is the same flow as `LoginService` / `MfaLoginService`
//! (reusing `CodeIssuanceService`).
//!
//! This service is **the issuer** of the SSO session and code, so it re-evaluates the authentication policy
//! (user authentication & authentication policy spec §9) before issuing. `must_change_password` is set not only
//! when creating a user with a generated password but also when **an admin reissues an existing user's password**,
//! so "no MFA check needed after the change" does not hold. A user with a confirmed TOTP is always sent to the MFA
//! step (same as the portal and the admin console); on a `require_mfa` match, one without is refused
//! single-factor completion (same rule as LoginService; spec §24.4). A wrong current password counts toward the
//! lock and a completed sign-in clears the counter, as at every other sign-in entrance.

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authentication_policy_gate::{
    AuthenticationPolicyGate, PolicyAudience, PolicyQuery,
};
use crate::application::credential_check::{Attempt, CredentialCheck, Refusal};
use crate::application::mfa_login::user_has_confirmed_totp;
use crate::application::password_replacement::{
    PasswordReplacement, PolicyChecks, ReplacementRefused,
};
use crate::application::sign_in_completion::{
    AuthorizationContinuation, Establishment, SignIn, SignInCompletion,
};
use crate::domain::application::ApplicationRefusalReason;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::auth_session::AuthSessionIdHash;
use crate::domain::authentication_policy::PolicyDecision;
use crate::domain::clock::Clock;
use crate::domain::password_policy::{password_change_required, PasswordRejection};
use crate::domain::repositories::{AuthSessionRepository, TotpSecretRepository, UserRepository};
use crate::domain::tenant_context::TenantContext;
use crate::domain::values::AuthenticationMethod;
use std::sync::Arc;

pub struct ChangePasswordCommand {
    pub auth_session_id: Option<String>,
    pub current_password: String,
    pub new_password: String,
    pub csrf_token: String,
}

pub enum ChangePasswordOutcome {
    /// Change succeeded and consent exists. 302 to redirect_to with the code.
    Success {
        location: String,
        /// Hidden fields to POST for `form_post` (G12). `None` means `query`.
        form_post: Option<Vec<(String, String)>>,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    /// Change succeeded but consent is needed. Send to the consent screen.
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    /// Change succeeded, the authentication policy requires MFA, and TOTP is set up. Send to the TOTP input screen
    /// (the `auth_session_id` cookie is kept; SSO is not issued yet).
    MfaRequired {
        auth_session_id: String,
    },
    /// Change succeeded but the authentication policy denies login (spec §7.4 `deny`). SSO is not issued.
    /// Authentication passed, but use of this application is not permitted (ADR-0054). ⚠ **Do not return to the RP.**
    /// The SSO session is issued (the user is signed in to assay), so other applications proceed as usual.
    ApplicationNotPermitted {
        /// Application name shown on screen. Without knowing which application refused them, the user
        /// cannot decide whom to ask next.
        application_name: String,
        reason: ApplicationRefusalReason,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    PolicyDenied,
    /// Change succeeded but the authentication policy requires MFA and there is no usable authenticator (verified TOTP).
    /// Guide the user to set up MFA from the portal. SSO is not issued.
    MfaEnrollmentRequired,
    /// No AuthSession, expired, or not awaiting a password change (start over from `/authorize`).
    SessionExpired,
    /// CSRF token mismatch.
    CsrfMismatch,
    /// Current password does not match.
    InvalidCurrentPassword,
    /// The account is locked (it was locked already, or this wrong current password reached the limit).
    Locked,
    /// The new password does not satisfy the policy (length, breached, reused. AP7).
    WeakPassword(PasswordRejection),
    /// Authentication passed, but in an organization limited to registered devices this device is not registered (task #916).
    /// No SSO session was created. web puts `ticket` in a cookie and sends the user to the device registration screen.
    DeviceEnrollmentRequired {
        ticket: String,
    },
    Internal(String),
}

pub struct ChangePasswordService {
    auth_sessions: Arc<dyn AuthSessionRepository>,
    users: Arc<dyn UserRepository>,
    totp_secrets: Arc<dyn TotpSecretRepository>,
    /// Authentication policy evaluation (looking up inputs and evaluating. `authentication_policy_gate`).
    policy_gate: Arc<AuthenticationPolicyGate>,
    /// Shared tail after authentication succeeds (establishing SSO, continuing the authorization flow).
    sign_in: Arc<SignInCompletion>,
    /// Checks and replaces the password (policy, hash, conditional write, history).
    passwords: Arc<PasswordReplacement>,
    /// The lock check, the failure counter and its reset, shared with the other sign-in entrances.
    credential_check: Arc<CredentialCheck>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    csrf_secret: [u8; 32],
}

impl ChangePasswordService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        auth_sessions: Arc<dyn AuthSessionRepository>,
        users: Arc<dyn UserRepository>,
        totp_secrets: Arc<dyn TotpSecretRepository>,
        policy_gate: Arc<AuthenticationPolicyGate>,
        sign_in: Arc<SignInCompletion>,
        passwords: Arc<PasswordReplacement>,
        credential_check: Arc<CredentialCheck>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        csrf_secret: [u8; 32],
    ) -> Self {
        Self {
            auth_sessions,
            users,
            totp_secrets,
            policy_gate,
            sign_in,
            passwords,
            credential_check,
            audit,
            clock,
            csrf_secret,
        }
    }

    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn change(
        &self,
        tenant: TenantContext,
        cmd: ChangePasswordCommand,
        ctx: &RequestContext,
    ) -> ChangePasswordOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Fetch the AuthSession from auth_session_id (limited to the flow's tenant).
        let Some(session_id) = cmd.auth_session_id.as_deref().filter(|s| !s.is_empty()) else {
            return ChangePasswordOutcome::SessionExpired;
        };
        let mut session = match self
            .auth_sessions
            .find(tenant_id, &AuthSessionIdHash::of_plain(session_id))
            .await
        {
            Ok(Some(s)) => s,
            Ok(None) => return ChangePasswordOutcome::SessionExpired,
            Err(e) => return ChangePasswordOutcome::Internal(e.to_string()),
        };
        if session.is_expired_at(now) {
            let _ = self.auth_sessions.delete(session.id_hash()).await;
            return ChangePasswordOutcome::SessionExpired;
        }

        // 2. Check it is awaiting a password change (password_verified_at must be set).
        let Some(user_id) = session.password_verified_user() else {
            return ChangePasswordOutcome::SessionExpired;
        };

        // 3. Verify the CSRF token (same derivation as login_csrf_token).
        if !assay_contracts::csrf::verify(
            &assay_contracts::csrf::login_csrf_token(session_id, &self.csrf_secret),
            &cmd.csrf_token,
        ) {
            self.audit
                .record(
                    AuditEventType::LoginFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user_id),
                    Some(session.client_id()),
                    Some("password_change_csrf_mismatch"),
                    ctx,
                )
                .await;
            return ChangePasswordOutcome::CsrfMismatch;
        }

        let client_id = session.client_id().to_string();

        // 4. Fetch the user and check it is active and awaiting a change.
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) => u,
            Ok(None) => return ChangePasswordOutcome::SessionExpired,
            Err(e) => return ChangePasswordOutcome::Internal(e.to_string()),
        };
        // Whether a change is required (forced flag, or expired. AP7). Expiry is measured by the policy
        // of the user's home tenant (ADR-0058).
        let password_policy = match self.passwords.policy(user.tenant_id).await {
            Ok(policy) => policy,
            Err(e) => return ChangePasswordOutcome::Internal(e.to_string()),
        };
        if !user.is_active() || !password_change_required(&user, &password_policy, now) {
            // Reaching this endpoint when no change is needed is unexpected (double submit etc.). Fail closed.
            tracing::warn!(
                correlation_id = %ctx.correlation_id,
                "password change rejected: user not in must-change state (duplicate submit?)"
            );
            return ChangePasswordOutcome::SessionExpired;
        }

        // 4.5. A locked account cannot go on (same as the other entrances; the counter below locks it).
        let attempt = Attempt {
            tenant_id,
            client_id: Some(&client_id),
            now,
            ctx,
        };
        if let Err(refusal) = self
            .credential_check
            .ensure_can_sign_in(&attempt, &user)
            .await
        {
            return refusal_outcome(refusal);
        }

        // 5. Verify the current password.
        let verified = match self
            .passwords
            .is_current_password(&user, &cmd.current_password)
        {
            Ok(v) => v,
            Err(e) => return ChangePasswordOutcome::Internal(e.to_string()),
        };
        if !verified {
            // Counted on the same failure counter as a wrong password at sign-in, locking at the limit.
            return refusal_outcome(
                self.credential_check
                    .refuse_wrong_password(&attempt, &user, "invalid_current_password")
                    .await,
            );
        }

        // 6. Check the new password satisfies the policy (length, breached, reused. AP7),
        //    then hash and store it.
        match self
            .passwords
            .replace(&user, &cmd.new_password, PolicyChecks::All)
            .await
        {
            Ok(()) => {}
            Err(ReplacementRefused::Weak(rejection)) => {
                return ChangePasswordOutcome::WeakPassword(rejection)
            }
            // Replace conditioned on the current hash (AP7; same reason as `account_password`).
            Err(ReplacementRefused::LostRace) => {
                tracing::warn!(
                    correlation_id = %ctx.correlation_id,
                    "forced password change lost a concurrent update; asking to retry"
                );
                return ChangePasswordOutcome::InvalidCurrentPassword;
            }
            Err(ReplacementRefused::Failed(e)) => return ChangePasswordOutcome::Internal(e),
        }
        self.audit
            .record(
                AuditEventType::PasswordChanged,
                AuditResult::Success,
                Some(tenant_id),
                Some(user.id),
                Some(&client_id),
                None,
                ctx,
            )
            .await;

        // 6.5. Evaluate the authentication policy (spec §9). This service issues SSO and codes, so apply
        //      the same rules as LoginService before issuing (`must_change_password` is also set when an admin
        //      reissues an existing user's password, so users with TOTP set up can take this path too).
        //      The password change itself completes as self-service; only session issuance is gated.
        // `acr_values` of the authorization request (used by AP3's `requested_acr` condition).
        let requested_acr = session.request().requested_acr();
        let decision = match self
            .policy_gate
            .decide(PolicyQuery {
                tenant_id,
                audience: PolicyAudience::OidcClient(&client_id),
                user_id: user.id,
                ip_address: ctx.ip_address.as_deref(),
                requested_acr: &requested_acr,
                now,
            })
            .await
        {
            Ok(decision) => decision,
            Err(e) => return ChangePasswordOutcome::Internal(e.to_string()),
        };
        if let PolicyDecision::Deny { policy_code } = &decision {
            self.audit
                .record(
                    AuditEventType::LoginPolicyDenied,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    Some(&client_id),
                    Some(&format!("policy={policy_code}")),
                    ctx,
                )
                .await;
            return ChangePasswordOutcome::PolicyDenied;
        }
        // A user with a confirmed TOTP goes to the second step whatever the policy says (same as the portal and
        // the admin console): a password reissued by an admin must not be enough to sign in. The AuthSession has
        // `authenticated_user_id` and `password_verified_at` set (equivalent to MFA pending), so it can be handed
        // to `MfaLoginService` as-is; that service re-checks the policy with the final set of methods.
        let has_totp = match user_has_confirmed_totp(self.totp_secrets.as_ref(), user.id).await {
            Ok(v) => v,
            Err(e) => return ChangePasswordOutcome::Internal(e.to_string()),
        };
        // When this path completes without a second factor, the only method used is the password.
        let used = [AuthenticationMethod::Password];
        match &decision {
            PolicyDecision::RequireMfa { .. } | PolicyDecision::Allow { .. } if has_totp => {
                return ChangePasswordOutcome::MfaRequired {
                    auth_session_id: session_id.to_string(),
                };
            }
            PolicyDecision::RequireMfa { policy_code } => {
                self.audit
                    .record(
                        AuditEventType::LoginPolicyDenied,
                        AuditResult::Failure,
                        Some(tenant_id),
                        Some(user.id),
                        Some(&client_id),
                        Some(&format!("policy={policy_code} reason=mfa_not_enrolled")),
                        ctx,
                    )
                    .await;
                return ChangePasswordOutcome::MfaEnrollmentRequired;
            }
            // `require_specific_method` (AP3).
            PolicyDecision::RequireMethods { .. } => {
                match decision.unmet_method_requirement(&used, false) {
                    // Users who can satisfy it by adding a second factor go to the MFA step.
                    Some(_)
                        if has_totp
                            && decision.satisfied_by_adding(
                                &used,
                                AuthenticationMethod::Totp,
                                false,
                            ) =>
                    {
                        return ChangePasswordOutcome::MfaRequired {
                            auth_session_id: session_id.to_string(),
                        };
                    }
                    Some(unmet) => {
                        self.audit
                            .record(
                                AuditEventType::LoginPolicyDenied,
                                AuditResult::Failure,
                                Some(tenant_id),
                                Some(user.id),
                                Some(&client_id),
                                Some(&format!(
                                    "policy={} reason=method_required required={}",
                                    unmet.policy_code,
                                    unmet.requirement.describe()
                                )),
                                ctx,
                            )
                            .await;
                        return ChangePasswordOutcome::PolicyDenied;
                    }
                    None if has_totp => {
                        return ChangePasswordOutcome::MfaRequired {
                            auth_session_id: session_id.to_string(),
                        };
                    }
                    None => {}
                }
            }
            PolicyDecision::Allow { .. } | PolicyDecision::Deny { .. } => {}
        }

        // The sign-in completes with the password alone: clear the failure counter and the lock (SEC3; not on
        // the way to the second step above, which clears it once the second factor passes).
        if let Err(e) = self.credential_check.clear_failures(&user).await {
            return ChangePasswordOutcome::Internal(e);
        }

        // 7. Establish the SSO session and continue the authorization flow (consent check -> code issuance).
        let sso = match self
            .sign_in
            .establish_sso(
                SignIn {
                    tenant_id,
                    user_id: user.id,
                    home_tenant_id: user.tenant_id,
                    methods: vec![AuthenticationMethod::Password],
                    client_id: Some(&client_id),
                    success_event: AuditEventType::LoginSucceeded,
                    success_detail: None,
                },
                ctx,
                now,
            )
            .await
        {
            Ok(Establishment::Established(sso)) => *sso,
            Ok(Establishment::DeviceEnrollmentRequired { ticket }) => {
                return ChangePasswordOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => return ChangePasswordOutcome::Internal(e.to_string()),
        };
        let sso_session_id = sso.session_id().to_string();
        let sso_absolute_ttl_secs = sso.absolute_ttl_secs();
        match self
            .sign_in
            .continue_authorization(tenant, &mut session, &sso, now, ctx)
            .await
        {
            Ok(AuthorizationContinuation::ConsentRequired { auth_session_id }) => {
                ChangePasswordOutcome::ConsentRequired {
                    auth_session_id,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AuthorizationContinuation::ApplicationNotPermitted {
                application_name,
                reason,
            }) => ChangePasswordOutcome::ApplicationNotPermitted {
                application_name,
                reason,
                sso_session_id,
                sso_absolute_ttl_secs,
            },
            Ok(AuthorizationContinuation::Authorized(dispatch)) => ChangePasswordOutcome::Success {
                location: dispatch.location,
                form_post: dispatch.form_post,
                sso_session_id,
                sso_absolute_ttl_secs,
            },
            Err(e) => ChangePasswordOutcome::Internal(e.to_string()),
        }
    }
}

/// The outcome for a refusal of the shared first half (lock check, failure counter).
fn refusal_outcome(refusal: Refusal) -> ChangePasswordOutcome {
    match refusal {
        Refusal::Locked => ChangePasswordOutcome::Locked,
        Refusal::Internal(e) => ChangePasswordOutcome::Internal(e),
        // Not reached for an active user found from the session; answered like a wrong password.
        Refusal::InvalidCredentials | Refusal::RateLimited => {
            ChangePasswordOutcome::InvalidCurrentPassword
        }
    }
}

#[cfg(test)]
mod tests;
