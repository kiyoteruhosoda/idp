//! Logins approved with the authenticator app ("continue with the app") and registering the authenticator app's key (task #892, ADR-0077).
//!
//! There are three kinds of routes:
//!
//! | Caller | What | Verified by |
//! |---|---|---|
//! | Authenticator app (public routes) | registration intake, key attestation, activation, request content, approve, deny, revoke | key signature ([`signed_message`]) |
//! | web (login screen) | start a request, complete with a code | mark of the browser that started the request (cookie) |
//! | web (account screen) | confirm registration, list keys, revoke | SSO session + passkey (within 5 minutes) |
//!
//! ⚠ No route is made where the browser that started the request waits for "was it approved" and completes (`domain::app_approver`).

use crate::application::audit::{AuditService, RequestContext};
use crate::application::authentication_policy_gate::{
    AuthenticationPolicyGate, PolicyAudience, PolicyQuery,
};
use crate::application::sign_in_completion::{
    AuthorizationContinuation, EstablishedSso, SignIn, SignInCompletion,
};
use crate::domain::app_approver::{
    self, signed_at_is_fresh, signed_message, ApprovalRequest, ApprovalState, ApproverEnrollment,
    ApproverKey, EnrollmentStage, SignedAction, APPROVAL_CODE_TTL_SECS, ENROLLMENT_CODE_TTL_SECS,
    REQUEST_TTL_SECS,
};
use crate::domain::application::ApplicationRefusalReason;
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::auth_session::AuthSessionIdHash;
use crate::domain::authentication_policy::PolicyDecision;
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::error::DomainError;
use crate::domain::key_attestation::{
    verify_attestation, verify_p256_signature, AttestationPolicy, AttestationRejection,
    KeySecurityLevel,
};
use crate::domain::rate_limit::LoginRateLimiter;
use crate::domain::repositories::{
    ApprovalRequestRepository, ApproverEnrollmentRepository, ApproverKeyRepository,
    AuthSessionRepository, ClientRepository, RefreshTokenRepository, SsoSessionRepository,
    TenantMembershipRepository, UserRepository,
};
use crate::domain::security_alert::{SecurityAlert, SecurityAlertKind, SecurityAlertSink};
use crate::domain::sso_session::{self, SsoSession};
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::user_device::{passkey_verified_recently, CountryCode};
use crate::domain::values::AuthenticationMethod;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

mod account;
mod approval;
mod enrollment;
mod requests;

/// Upper limit for one certificate in the chain (DER byte count before receiving as base64).
const MAX_CERT_BYTES: usize = 8 * 1024;

// ⚠ Codes and marks are compared after SHA-256 (only SHA-256 is stored in the DB). The compared values are not the
//   secrets themselves, so constant-time comparison is not needed.

// ─── Results ─────────────────────────────────────────────────────────────

/// Failure on a public route (code returned to the app; carries no secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppApproverError {
    /// The authenticator app routes are closed (no package name configured).
    Disabled,
    NotFound,
    Expired,
    /// Stage or state does not match (double submission, wrong order).
    Conflict,
    AttestationRejected(AttestationRejection),
    /// The same key is already registered.
    AlreadyRegistered,
    /// Signature does not match, or the code is wrong.
    SignatureInvalid,
    /// No key (revoked).
    KeyRevoked,
    /// The key's owner cannot use this organization (stopped, or left the organization).
    NotAMember,
    BadRequest,
    RateLimited,
    Internal(String),
}

impl From<DomainError> for AppApproverError {
    fn from(e: DomainError) -> Self {
        Self::Internal(e.to_string())
    }
}

/// Result of starting the intake.
pub struct EnrollmentStarted {
    pub enrollment_id: String,
    pub challenge: String,
    pub expires_at: OffsetDateTime,
}

/// An activated key.
pub struct ActivatedKey {
    pub key_id: String,
    pub username: String,
    pub display_name: Option<String>,
}

/// Request content shown to the app.
pub struct ApprovalRequestView {
    pub request_id: String,
    pub challenge: String,
    pub state: ApprovalState,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub ip_address: Option<String>,
    pub country: Option<String>,
    /// If it came mid-authorization, that RP's name (client_id if none).
    pub client_name: Option<String>,
}

/// Approval result (a code the app opens in the browser on the same phone).
pub struct Approved {
    pub code: String,
}

/// Result of web starting a request.
pub enum StartApprovalOutcome {
    Started {
        request_id: String,
        /// Mark handed only to the browser that started it (web puts it in a cookie).
        browser_binding: String,
    },
    Disabled,
    RateLimited,
    Internal(String),
}

/// Completion result (web receives it in the same shape as an external IdP login).
pub enum CompleteApprovalOutcome {
    /// Logged in. If `location` is `None`, go to assay's account screen.
    Success {
        location: Option<String>,
        form_post: Option<Vec<(String, String)>>,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    ConsentRequired {
        auth_session_id: String,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    ApplicationNotPermitted {
        application_name: String,
        reason: ApplicationRefusalReason,
        sso_session_id: String,
        sso_absolute_ttl_secs: u64,
    },
    /// The code is wrong, expired or used, or there is no request.
    Invalid,
    /// A browser other than the one that started the request (mark missing or different). No login is allowed.
    AnotherBrowser,
    PolicyDenied,
    UserUnavailable,
    Internal(String),
}

/// Content shown on the account screen's registration confirmation.
pub struct EnrollmentView {
    pub device_name: String,
    pub security_level: KeySecurityLevel,
    pub created_at: OffsetDateTime,
}

pub enum EnrollmentViewOutcome {
    Ready(EnrollmentView),
    NotFound,
    SessionExpired,
    Internal(String),
}

pub enum ConfirmEnrollmentOutcome {
    /// Code returned to the app (put on the Auth Tab return target).
    Confirmed {
        code: String,
    },
    PasskeyRequired,
    NotFound,
    SessionExpired,
    Internal(String),
}

/// An "authenticator app" row on the account screen.
pub struct ApproverKeySummary {
    pub id: Uuid,
    pub device_name: String,
    pub security_level: KeySecurityLevel,
    pub registered_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

pub enum ApproverKeysOutcome {
    Listed(Vec<ApproverKeySummary>),
    SessionExpired,
    Internal(String),
}

pub enum RevokeApproverKeyOutcome {
    Revoked { sessions: usize },
    NotFound,
    SessionExpired,
    Internal(String),
}

/// Inputs for web starting a request.
pub struct StartApproval<'a> {
    pub auth_session_id: Option<&'a str>,
    pub country: Option<&'a str>,
}

// ─── Service ─────────────────────────────────────────────────────────

pub struct AppApprovalDependencies {
    pub keys: Arc<dyn ApproverKeyRepository>,
    pub enrollments: Arc<dyn ApproverEnrollmentRepository>,
    pub requests: Arc<dyn ApprovalRequestRepository>,
    pub users: Arc<dyn UserRepository>,
    pub memberships: Arc<dyn TenantMembershipRepository>,
    pub sso_sessions: Arc<dyn SsoSessionRepository>,
    pub refresh_tokens: Arc<dyn RefreshTokenRepository>,
    pub auth_sessions: Arc<dyn AuthSessionRepository>,
    pub clients: Arc<dyn ClientRepository>,
    pub policy_gate: Arc<AuthenticationPolicyGate>,
    pub sign_in: Arc<SignInCompletion>,
    pub settings: Arc<dyn EffectiveTenantSettings>,
    pub audit: Arc<AuditService>,
    pub alerts: Arc<dyn SecurityAlertSink>,
    pub rate_limiter: Arc<dyn LoginRateLimiter>,
    pub clock: Arc<dyn Clock>,
}

pub struct AppApprovalService {
    deps: AppApprovalDependencies,
    /// `None` means the authenticator app routes are closed.
    policy: Option<AttestationPolicy>,
}

impl AppApprovalService {
    pub fn new(deps: AppApprovalDependencies, policy: Option<AttestationPolicy>) -> Self {
        Self { deps, policy }
    }

    pub fn is_enabled(&self) -> bool {
        self.policy.is_some()
    }

    fn policy(&self) -> Result<&AttestationPolicy, AppApproverError> {
        self.policy.as_ref().ok_or(AppApproverError::Disabled)
    }

    // ── Common ───────────────────────────────────────────────────────────

    async fn live_enrollment(
        &self,
        tenant: TenantContext,
        id: &str,
        now: OffsetDateTime,
    ) -> Result<ApproverEnrollment, AppApproverError> {
        let enrollment = self
            .deps
            .enrollments
            .find(tenant.tenant_id().as_uuid(), id)
            .await?
            .ok_or(AppApproverError::NotFound)?;
        if enrollment.is_expired_at(now) {
            return Err(AppApproverError::Expired);
        }
        Ok(enrollment)
    }

    /// Whether the key's owner is a user who can currently use this organization.
    async fn member(&self, tenant_id: TenantId, user_id: Uuid) -> Result<User, AppApproverError> {
        let now = self.deps.clock.now();
        let user = self
            .deps
            .users
            .find_by_id(user_id)
            .await?
            .filter(|u| u.is_active() && !u.is_locked_at(now))
            .ok_or(AppApproverError::NotAMember)?;
        if !self
            .deps
            .memberships
            .is_active_member(tenant_id, user.id)
            .await?
        {
            return Err(AppApproverError::NotAMember);
        }
        Ok(user)
    }

    async fn active_session(
        &self,
        sso_session_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(SsoSession, User)>, String> {
        let hash = crypto::sha256_hex(sso_session_id);
        let session = match self.deps.sso_sessions.find_by_hash(&hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        match self.deps.users.find_by_id(session.user_id).await {
            Ok(Some(user)) if user.is_active() => Ok(Some((session, user))),
            Ok(_) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Unauthenticated routes (intake, starting a request) are throttled by a per-IP bucket (same bucket as login).
    fn rate_limit(
        &self,
        ctx: &RequestContext,
        now: OffsetDateTime,
    ) -> Result<(), AppApproverError> {
        match &ctx.ip_address {
            Some(ip) if !self.deps.rate_limiter.check_and_record(ip, now) => {
                Err(AppApproverError::RateLimited)
            }
            _ => Ok(()),
        }
    }

    /// Notifies (only when enabled in the home tenant; if unreadable, fall to notifying).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn alert(
        &self,
        user: &User,
        kind: SecurityAlertKind,
        now: OffsetDateTime,
        country: Option<CountryCode>,
        ctx: &RequestContext,
        group: &str,
    ) {
        let enabled = match self
            .deps
            .settings
            .unregistered_device_alerts_enabled(user.tenant_id)
            .await
        {
            Ok(enabled) => enabled,
            Err(e) => {
                tracing::warn!(error = %e, "alert setting could not be read; sending anyway");
                true
            }
        };
        if !enabled {
            return;
        }
        self.deps
            .alerts
            .send(SecurityAlert {
                kind,
                tenant_id: user.tenant_id,
                user_id: user.id,
                username: display_username(user),
                occurred_at: now,
                country,
                ip_address: ctx.ip_address.clone(),
                user_agent: ctx.user_agent.clone(),
                group_key: group.chars().take(16).collect(),
            })
            .await;
    }
}

fn display_username(user: &User) -> String {
    user.preferred_username
        .clone()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| format!("利用者 {}", &user.sub.simple().to_string()[..8]))
}

/// Whether the app's signature (base64url DER) matches the key and the message.
fn signature_matches(spki: &[u8], message: &str, signature: &str) -> bool {
    match URL_SAFE_NO_PAD.decode(signature.trim().as_bytes()) {
        Ok(sig) => verify_p256_signature(spki, message.as_bytes(), &sig),
        Err(_) => false,
    }
}
