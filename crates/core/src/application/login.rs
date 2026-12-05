//! Login use case (design spec §4.3).
//!
//! Verifies in the order AuthSession (cookie) -> CSRF -> rate limit -> credentials -> account state and lock;
//! on success: issue SSO session -> consent check -> if consented, issue code (shared `code_issuance` module)
//! -> delete AuthSession. If consent is incomplete, send to `/consent` (F3).
//!
//! Lock policy: `LOGIN_MAX_FAILED_ATTEMPTS` consecutive failures per username ->
//! locked for `LOGIN_LOCK_DURATION_SECS` seconds (values of the user's home tenant; default 10 times / 15 minutes). Per-IP rate limit.
//! The failure counter reset (`failed_login_count = 0` / `locked_until = NULL`) happens only **when authentication
//! has fully completed**. Paths that return awaiting MFA don't reset it; on TOTP success
//! [`crate::application::mfa_login::MfaLoginService`] does (SEC3; clearing it on every password success would let
//! an attacker who knows the password bypass the TOTP lock forever).
//!
//! Authentication policy (user authentication & authentication policy spec §7–§9): after the password is verified,
//! the tenant's enabled policies are evaluated; `deny` refuses (`PolicyDenied`), and `require_mfa`
//! refuses if TOTP is not set up (`MfaEnrollmentRequired`) or falls to the existing MFA step if it is.
//! Evaluating after password verification keeps the existence of policies unobservable to attackers without credentials.

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authentication_policy_gate::{
    AuthenticationPolicyGate, PolicyAudience, PolicyQuery,
};
use crate::application::login_user_resolution::resolve_login_user;
use crate::application::mfa_login::user_has_confirmed_totp;
use crate::application::sign_in_completion::{
    AuthorizationContinuation, Establishment, SignIn, SignInCompletion,
};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::auth_session::AuthSessionIdHash;
use crate::domain::authentication_policy::PolicyDecision;
use crate::domain::clock::Clock;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::login_identifier::LoginIdentifierMatch;
use crate::domain::password::PasswordHasher;
use crate::domain::password_policy::password_change_required;
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::TenantDomainRepository;
use crate::domain::repositories::{AuthSessionRepository, TotpSecretRepository, UserRepository};
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::values::AuthenticationMethod;
use std::sync::Arc;

/// Derives the CSRF token tied to `auth_session_id`.
///
/// The derivation must match between web (form rendering) and api (verification), so it is centralized in `assay-contracts`
/// (ADR-0007 §6. Synchronizer token pattern; no extra server-side storage needed).
pub fn csrf_token(auth_session_id: &str, key: &[u8]) -> String {
    assay_contracts::csrf::login_csrf_token(auth_session_id, key)
}

pub struct LoginCommand {
    /// Value of the `auth_session_id` cookie.
    pub auth_session_id: Option<String>,
    /// Login identifier (user name = `preferred_username`. ADR-0009 §8).
    pub username: String,
    pub password: String,
    pub csrf_token: String,
}

/// ⚠ Don't put secrets (`auth_session_id`, `password`, `csrf_token`) in `Debug` (task #593). Fields are chosen by hand
/// so values don't leak even if logged with `{:?}`.
impl std::fmt::Debug for LoginCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginCommand")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

pub enum LoginOutcome {
    /// Authenticated and consented. 302 to `redirect_uri?code=...&state=...` and issue the SSO cookie.
    Success {
        location: String,
        /// Hidden fields to POST for `form_post` (G12). `None` means `query`.
        form_post: Option<Vec<(String, String)>>,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
        /// The user's display language setting (MT20). web overwrites the `lang` cookie with this value.
        user_language: Option<String>,
    },
    /// Authenticated but some scopes are not consented. Redirect to the consent screen.
    /// The SSO cookie is already issued (`sso_session_id`). The AuthSession is kept in the authenticated state.
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    /// Password authentication succeeded but MFA (TOTP) is set up. Send to the TOTP input screen.
    /// The `auth_session_id` cookie is kept as-is, and the SSO cookie is not issued yet.
    MfaRequired {
        auth_session_id: String,
    },
    /// Password authentication succeeded but `must_change_password` (ADR-0009 §5). Send to the password change screen.
    /// The `auth_session_id` cookie is kept as-is, and the SSO cookie is not issued yet. The authorization flow
    /// is not completed until the change is done ([`crate::application::change_password::ChangePasswordService`]).
    PasswordChangeRequired {
        auth_session_id: String,
    },
    /// Password authentication succeeded but the self-registered account's email is unverified (SEC6b). Login is not
    /// allowed until the confirmation link is followed. No SSO cookie. Decided after password verification, so
    /// attackers without credentials can't observe the email verification state (enumeration prevention).
    EmailVerificationRequired,
    /// Denied by the authentication policy (spec §7.4 `deny`). The credentials are already confirmed, so
    /// it may be shown with wording distinct from a credential error: "denied by the organization's policy".
    PolicyDenied,
    /// Authentication passed, but use of this application is not permitted (ADR-0054). ⚠ **Do not return to the RP.**
    /// The SSO session is issued (the user is signed in to assay), so other applications proceed as usual.
    ApplicationNotPermitted {
        /// Application name shown on screen. Without knowing which application refused them, the user
        /// cannot decide whom to ask next.
        application_name: String,
        sso_session_id: String,
        /// `Max-Age` of the SSO cookie (seconds until the established session's absolute expiry. ADR-0058).
        sso_absolute_ttl_secs: u64,
    },
    /// Authentication passed, but in an organization limited to registered devices this device is not registered (task #916).
    /// No SSO cookie. web puts `ticket` in a cookie and sends the user to the device registration screen. The AuthSession is kept
    /// (after registering, reopening the login screen continues the authorization flow from the new SSO).
    DeviceEnrollmentRequired {
        ticket: String,
    },
    /// The authentication policy requires MFA, but the user has no usable authenticator (verified TOTP).
    /// Guide the user to set up MFA from the portal. No SSO cookie.
    MfaEnrollmentRequired,
    /// No AuthSession, or expired (start over from `/authorize`).
    SessionExpired,
    /// CSRF token mismatch.
    CsrfMismatch,
    /// Per-IP rate limit exceeded.
    RateLimited,
    /// Invalid credentials (missing user, wrong password and disabled account are not distinguished).
    InvalidCredentials,
    /// Account locked.
    Locked,
    Internal(String),
}

pub struct LoginService {
    users: Arc<dyn UserRepository>,
    /// Domains assigned to tenants (ADR-0029). Looked up when the login input has the form `local@domain`,
    /// to pin down a single home tenant (`login_user_resolution`).
    tenant_domains: Arc<dyn TenantDomainRepository>,
    auth_sessions: Arc<dyn AuthSessionRepository>,
    totp_secrets: Arc<dyn TotpSecretRepository>,
    /// Authentication policy evaluation (looking up inputs and evaluating. `authentication_policy_gate`).
    policy_gate: Arc<AuthenticationPolicyGate>,
    /// Shared tail after authentication succeeds (establishing SSO, continuing the authorization flow).
    sign_in: Arc<SignInCompletion>,
    hasher: Arc<dyn PasswordHasher>,
    rate_limiter: Arc<dyn LoginRateLimiter>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
    /// Settings tenants can override (ADR-0058). Looked up every time. The default behavior when no policy
    /// matches (AP2, §4) is also taken from here.
    settings: Arc<dyn EffectiveTenantSettings>,
    csrf_secret: [u8; 32],
}

impl LoginService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        users: Arc<dyn UserRepository>,
        tenant_domains: Arc<dyn TenantDomainRepository>,
        auth_sessions: Arc<dyn AuthSessionRepository>,
        totp_secrets: Arc<dyn TotpSecretRepository>,
        policy_gate: Arc<AuthenticationPolicyGate>,
        sign_in: Arc<SignInCompletion>,
        hasher: Arc<dyn PasswordHasher>,
        rate_limiter: Arc<dyn LoginRateLimiter>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
        settings: Arc<dyn EffectiveTenantSettings>,
        csrf_secret: [u8; 32],
    ) -> Self {
        Self {
            users,
            tenant_domains,
            auth_sessions,
            totp_secrets,
            policy_gate,
            sign_in,
            hasher,
            rate_limiter,
            audit,
            clock,
            settings,
            csrf_secret,
        }
    }

    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn login(
        &self,
        tenant: TenantContext,
        cmd: LoginCommand,
        ctx: &RequestContext,
    ) -> LoginOutcome {
        let now = self.clock.now();
        let tenant_id = tenant.tenant_id();

        // 1. Fetch the AuthSession from the cookie's auth_session_id (limited to the flow's tenant).
        let Some(session_id) = cmd.auth_session_id.as_deref().filter(|s| !s.is_empty()) else {
            tracing::warn!(
                correlation_id = %ctx.correlation_id,
                "login rejected: auth_session_id cookie missing"
            );
            return LoginOutcome::SessionExpired;
        };
        // mut because the id is regenerated on successful authentication (SEC7). From here on `session.id_hash()` always
        // points at the hash of "the value this browser should hold now".
        let mut session = match self
            .auth_sessions
            .find(tenant_id, &AuthSessionIdHash::of_plain(session_id))
            .await
        {
            Ok(Some(s)) => s,
            Ok(None) => {
                tracing::warn!(
                    correlation_id = %ctx.correlation_id,
                    "login rejected: auth session not found (already consumed or wrong tenant)"
                );
                return LoginOutcome::SessionExpired;
            }
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };
        if session.is_expired_at(now) {
            let _ = self.auth_sessions.delete(session.id_hash()).await;
            tracing::warn!(
                correlation_id = %ctx.correlation_id,
                "login rejected: auth session expired"
            );
            return LoginOutcome::SessionExpired;
        }

        // 2. Verify the CSRF token. A mismatch happens not only in attacks but also in legitimate operations such as
        //    "cookie replaced by a new flow in another tab", so it is audited and web re-renders the form (PRG).
        if !assay_contracts::csrf::verify(
            &csrf_token(session_id, &self.csrf_secret),
            &cmd.csrf_token,
        ) {
            self.audit
                .record(
                    AuditEventType::LoginFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    None,
                    Some(session.client_id()),
                    Some("csrf_mismatch"),
                    ctx,
                )
                .await;
            return LoginOutcome::CsrfMismatch;
        }

        let client_id = session.client_id().to_string();

        // 3. Per-IP rate limit.
        if let Some(ip) = &ctx.ip_address {
            if !self.rate_limiter.check_and_record(ip, now) {
                self.audit
                    .record(
                        AuditEventType::LoginFailed,
                        AuditResult::Failure,
                        Some(tenant_id),
                        None,
                        Some(&client_id),
                        Some("ip_rate_limited"),
                        ctx,
                    )
                    .await;
                return LoginOutcome::RateLimited;
            }
        }

        // 4. Look up the user (login identifier, resolved via the AP8 registry). Targets are this tenant's ACTIVE
        //    members = home (HOME) users and GUESTs joined by invitation (ADR-0009 §8; resolution rules in
        //    `login_user_resolution`).
        let user = match resolve_login_user(
            self.users.as_ref(),
            self.tenant_domains.as_ref(),
            tenant_id,
            &cmd.username,
        )
        .await
        {
            Ok(LoginIdentifierMatch::Resolved(u)) => u,
            // The response is the same for missing and ambiguous (avoid revealing existence). Only the audit reason differs.
            Ok(LoginIdentifierMatch::Unresolved(reason)) => {
                // Spend one argon2 verification, same as for a real user, so the user's existence can't be
                // inferred from response time (enumeration countermeasure).
                crate::domain::password::verify_against_dummy(self.hasher.as_ref(), &cmd.password);
                self.audit
                    .record(
                        AuditEventType::LoginFailed,
                        AuditResult::Failure,
                        Some(tenant_id),
                        None,
                        Some(&client_id),
                        Some(reason.audit_code()),
                        ctx,
                    )
                    .await;
                return LoginOutcome::InvalidCredentials;
            }
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };

        // 5. Check the lock state.
        if user.is_locked_at(now) {
            // Spend the same argon2 verification as for a missing user (don't let the state be inferred from response time. task #590).
            crate::domain::password::verify_against_dummy(self.hasher.as_ref(), &cmd.password);
            self.audit
                .record(
                    AuditEventType::LoginLocked,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    Some(&client_id),
                    Some("account_locked"),
                    ctx,
                )
                .await;
            return LoginOutcome::Locked;
        }

        // 6. Check the account state (same response as a credential error to avoid revealing existence).
        if !user.is_active() {
            // Spend the same argon2 verification as for a missing user (don't let the state be inferred from response time. task #590).
            crate::domain::password::verify_against_dummy(self.hasher.as_ref(), &cmd.password);
            self.audit
                .record(
                    AuditEventType::LoginFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    Some(&client_id),
                    Some("account_not_active"),
                    ctx,
                )
                .await;
            return LoginOutcome::InvalidCredentials;
        }

        // 7. Verify the password.
        let verified = match self.hasher.verify(&cmd.password, &user.password_hash) {
            Ok(v) => v,
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };
        if !verified {
            return self
                .handle_password_failure(tenant_id, &user, &client_id, ctx)
                .await;
        }

        // 8. Password verified. **The failure counter is not reset here** (SEC3).
        //    The reset happens "when authentication has fully completed" (right before 10., or in
        //    `MfaLoginService` on MFA success). Clearing it here would let an attacker who knows the password
        //    repeat "fail TOTP up to just below the limit -> log in again with the correct password to zero the counter"
        //    and bypass the lock forever.
        //
        // 8.1. Email verification gate (SEC6b). Self-registered accounts can't log in until `email_verified` is set.
        //      Admin-created and invited users are created verified, so they aren't affected. Deciding after password
        //      verification keeps the verification state unobservable to attackers without credentials (enumeration prevention).
        if !user.email_verified {
            self.audit
                .record(
                    AuditEventType::LoginFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    Some(&client_id),
                    Some("email_not_verified"),
                    ctx,
                )
                .await;
            return LoginOutcome::EmailVerificationRequired;
        }

        // 8.2. Authentication policy evaluation (user authentication & authentication policy spec §9). Evaluated after
        //      password verification (attackers without credentials can't observe a policy's existence or content).
        //      `deny` refuses immediately. `require_mfa` is enforced by the later MFA decision (9.).
        // `acr_values` of the authorization request (used by AP3's `requested_acr` condition).
        let requested_acr = session.request().requested_acr();
        let policy_decision = match self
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
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };
        if let PolicyDecision::Deny { policy_code } = &policy_decision {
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
            return LoginOutcome::PolicyDenied;
        }

        // 8.5. Forced password change (ADR-0009 §5). Users created or reissued with a generated password are sent to
        //      the password change screen before MFA and consent (no other operations until the change completes).
        //      TOTP verification and the policy's MFA requirement are applied by `ChangePasswordService` on completion
        //      (`must_change_password` is also set when an admin reissues an existing user's password, so
        //      "no MFA check needed for users in this state" does not hold).
        //      Expiry (AP7) goes through the same redirect. Expiry can only be checked at login, and
        //      letting it pass here makes the next chance the next login = the expiry effectively doesn't work.
        // The policy is the value of the user's home tenant (ADR-0058; the password is managed by the home tenant).
        let password_policy = match self.settings.password_policy(user.tenant_id).await {
            Ok(policy) => policy,
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };
        if password_change_required(&user, &password_policy, now) {
            let verification = session.record_password_verification(user.id, now);
            if let Err(e) = self
                .auth_sessions
                .save_password_verification(&verification)
                .await
            {
                return LoginOutcome::Internal(e.to_string());
            }
            return LoginOutcome::PasswordChangeRequired {
                auth_session_id: verification.into_issued().into_string(),
            };
        }

        // 9. Check whether MFA (TOTP) is set up. If so, send to the TOTP input step.
        //    If the authentication policy requires MFA (`require_mfa`) but there's no usable authenticator,
        //    single-factor completion is not allowed and it is refused (spec §24.4 "a user who requires MFA must not
        //    complete authentication with a single factor only").
        let has_totp = match user_has_confirmed_totp(self.totp_secrets.as_ref(), user.id).await {
            Ok(v) => v,
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };
        if has_totp {
            // Record password verification success in the AuthSession (MFA pending). Also regenerate the id (SEC7).
            let verification = session.record_password_verification(user.id, now);
            if let Err(e) = self
                .auth_sessions
                .save_password_verification(&verification)
                .await
            {
                return LoginOutcome::Internal(e.to_string());
            }
            return LoginOutcome::MfaRequired {
                auth_session_id: verification.into_issued().into_string(),
            };
        }
        if let PolicyDecision::RequireMfa { policy_code } = &policy_decision {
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
            return LoginOutcome::MfaEnrollmentRequired;
        }
        // 9.1. `require_specific_method` (AP3. spec §12.2). At this point the only method used is the
        //      password, so if the method requirement isn't met it doesn't complete. Policies requiring TOTP
        //      take the path satisfied by the MFA step above (`has_totp`), where
        //      `MfaLoginService` re-evaluates against the final set of methods. Policies requiring a passkey
        //      are satisfied by the login screen's passkey button (`PasskeyAuthenticationService`).
        if let Some(unmet) =
            policy_decision.unmet_method_requirement(&[AuthenticationMethod::Password], false)
        {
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
            return LoginOutcome::PolicyDenied;
        }

        // 9.5. Reaching here = authentication completed with a single factor (not awaiting MFA). Reset the failure
        //      counter and lock (SEC3; on the MFA-pending path `MfaLoginService` does it on TOTP success).
        if user.failed_login_count > 0 || user.locked_until.is_some() {
            if let Err(e) = self.users.update_login_state(user.id, 0, None).await {
                return LoginOutcome::Internal(e.to_string());
            }
        }

        // 10. Establish the SSO session and continue the authorization flow (consent check -> code issuance).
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
                return LoginOutcome::DeviceEnrollmentRequired { ticket }
            }
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };
        let sso_session_id = sso.session_id().to_string();
        let sso_absolute_ttl_secs = sso.absolute_ttl_secs();
        match self
            .sign_in
            .continue_authorization(tenant, &mut session, &sso, now, ctx)
            .await
        {
            Ok(AuthorizationContinuation::ConsentRequired { auth_session_id }) => {
                LoginOutcome::ConsentRequired {
                    auth_session_id,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AuthorizationContinuation::ApplicationNotPermitted { application_name }) => {
                LoginOutcome::ApplicationNotPermitted {
                    application_name,
                    sso_session_id,
                    sso_absolute_ttl_secs,
                }
            }
            Ok(AuthorizationContinuation::Authorized(dispatch)) => LoginOutcome::Success {
                location: dispatch.location,
                form_post: dispatch.form_post,
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language: user.language.clone(),
            },
            Err(e) => LoginOutcome::Internal(e.to_string()),
        }
    }

    /// Updates the failure count and decides locking on a password mismatch.
    async fn handle_password_failure(
        &self,
        tenant_id: TenantId,
        user: &User,
        client_id: &str,
        ctx: &RequestContext,
    ) -> LoginOutcome {
        let now = self.clock.now();
        // The threshold is the value of the user's home tenant (the lock state lives on the user row. ADR-0058).
        let lockout = match self.settings.login_lockout(user.tenant_id).await {
            Ok(lockout) => lockout,
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };
        // The increment and lock decision are kept in a single UPDATE statement (SEC13).
        let failure = match self.users.record_login_failure(user.id, lockout, now).await {
            Ok(f) => f,
            Err(e) => return LoginOutcome::Internal(e.to_string()),
        };

        self.audit
            .record(
                AuditEventType::LoginFailed,
                AuditResult::Failure,
                Some(tenant_id),
                Some(user.id),
                Some(client_id),
                Some("invalid_password"),
                ctx,
            )
            .await;

        if failure.is_locked() {
            self.audit
                .record(
                    AuditEventType::LoginLocked,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(user.id),
                    Some(client_id),
                    Some("too_many_failures"),
                    ctx,
                )
                .await;
            return LoginOutcome::Locked;
        }
        LoginOutcome::InvalidCredentials
    }
}

#[cfg(test)]
mod tests;
