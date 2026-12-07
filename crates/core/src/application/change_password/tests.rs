//! `ChangePasswordService`: the forced password change inside an OIDC sign-in (task #1194).
//!
//! These pin the part that runs before the SSO session is created: checking the current password,
//! saving the new one, and handing a TOTP user to the second step. The SSO half is the shared
//! `SignInCompletion`, tested on its own.

use super::*;
use crate::application::sign_in_fakes::{now, SignInWorld, OTHER_REQUEST_HASH, PASSWORD};
use crate::domain::auth_session::test_support::awaiting_second_step;
use crate::domain::authentication_policy::PolicyEffect;
use crate::domain::authorization_request::test_support::request;
use crate::infrastructure::repositories::in_memory_auth_session::InMemoryAuthSessions;

const SESSION_ID: &str = "auth-session-1";
const CSRF_SECRET: [u8; 32] = [9u8; 32];
const NEW_PASSWORD: &str = "a-much-longer-new-password-1";

/// The shared first half of a sign-in (lock check, failure counter), wired to the same fakes.
fn credential_check(w: &SignInWorld) -> Arc<CredentialCheck> {
    Arc::new(CredentialCheck::new(
        w.users.clone(),
        Arc::new(crate::application::sign_in_fakes::NoTenantDomains),
        w.hasher.clone(),
        w.rate_limiter.clone(),
        w.audit.clone(),
        w.settings.clone(),
    ))
}

fn service(w: &SignInWorld) -> ChangePasswordService {
    let auth_sessions = Arc::new(InMemoryAuthSessions::with(vec![awaiting_second_step(
        w.tenant.tenant_id(),
        SESSION_ID,
        request("client-1", "https://rp.example.com/cb"),
        w.user().id,
        now(),
    )]));
    ChangePasswordService::new(
        auth_sessions,
        w.users.clone(),
        w.totp_secrets.clone(),
        w.policy_gate.clone(),
        w.sign_in(),
        w.passwords(),
        credential_check(w),
        w.audit.clone(),
        w.clock.clone(),
        CSRF_SECRET,
    )
}

/// A world whose user must change the password (and whose failure counter is 2).
fn must_change() -> SignInWorld {
    let w = SignInWorld::setup();
    w.edit_user(|u| {
        u.must_change_password = true;
        u.failed_login_count = 2;
    });
    w
}

async fn change(w: &SignInWorld, current_password: &str, new_password: &str) -> String {
    let outcome = service(w)
        .change(
            w.tenant,
            ChangePasswordCommand {
                auth_session_id: Some(SESSION_ID.to_string()),
                current_password: current_password.to_string(),
                new_password: new_password.to_string(),
                csrf_token: assay_contracts::csrf::login_csrf_token(SESSION_ID, &CSRF_SECRET),
            },
            &w.ctx(),
        )
        .await;
    match outcome {
        ChangePasswordOutcome::Success { .. } => "Success".into(),
        ChangePasswordOutcome::ConsentRequired { .. } => "ConsentRequired".into(),
        ChangePasswordOutcome::MfaRequired { .. } => "MfaRequired".into(),
        ChangePasswordOutcome::ApplicationNotPermitted { .. } => "ApplicationNotPermitted".into(),
        ChangePasswordOutcome::PolicyDenied => "PolicyDenied".into(),
        ChangePasswordOutcome::MfaEnrollmentRequired => "MfaEnrollmentRequired".into(),
        ChangePasswordOutcome::SessionExpired => "SessionExpired".into(),
        ChangePasswordOutcome::CsrfMismatch => "CsrfMismatch".into(),
        ChangePasswordOutcome::InvalidCurrentPassword => "InvalidCurrentPassword".into(),
        ChangePasswordOutcome::Locked => "Locked".into(),
        ChangePasswordOutcome::WeakPassword(_) => "WeakPassword".into(),
        ChangePasswordOutcome::DeviceEnrollmentRequired { .. } => "DeviceEnrollmentRequired".into(),
        ChangePasswordOutcome::Internal(e) => format!("Internal({e})"),
    }
}

fn password_was_changed(w: &SignInWorld) -> bool {
    w.user().password_hash == format!("hash:{NEW_PASSWORD}")
}

/// A TOTP user under a `require_mfa` policy: the password is saved and audited, and the sign-in goes on to
/// the second step without an SSO session.
#[tokio::test]
async fn a_totp_user_saves_the_password_and_goes_to_the_second_step() {
    let w = must_change();
    w.give_totp();
    w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(change(&w, PASSWORD, NEW_PASSWORD).await, "MfaRequired");
    assert!(password_was_changed(&w));
    assert_eq!(w.trail(), ["password.changed"]);
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn a_wrong_current_password_is_audited_and_saves_nothing() {
    let w = must_change();
    assert_eq!(
        change(&w, "wrong", NEW_PASSWORD).await,
        "InvalidCurrentPassword"
    );
    assert!(!password_was_changed(&w));
    assert_eq!(w.trail(), ["login.failed invalid_current_password"]);
    assert_eq!(w.failed_count(), 3, "counted like a wrong password");
}

#[tokio::test]
async fn a_weak_new_password_is_refused_without_saving() {
    let w = must_change();
    assert_eq!(change(&w, PASSWORD, "short").await, "WeakPassword");
    assert!(!password_was_changed(&w));
    assert!(w.trail().is_empty(), "{:?}", w.trail());
}

/// Another request changed the password between this one's read and its conditional write: the change is
/// refused as a wrong current password (so the person retries), nothing is audited, no SSO is created and
/// the failure counter does not move.
#[tokio::test]
async fn a_change_that_loses_a_concurrent_update_is_refused_without_saving() {
    let w = must_change();
    w.change_password_elsewhere();
    assert_eq!(
        change(&w, PASSWORD, NEW_PASSWORD).await,
        "InvalidCurrentPassword"
    );
    assert_eq!(w.user().password_hash, OTHER_REQUEST_HASH);
    assert!(w.trail().is_empty(), "{:?}", w.trail());
    assert_eq!(w.sso_sessions_created(), 0);
    assert_eq!(w.failed_count(), 2);
}

// ---- Behaviour pinned for task #1207 (items fixed or kept by the owner's decision of 2026-12-07) ----

/// The change-password service wired to a sign-in tail that ends at the consent screen, with a request that
/// asks for `openid email` (so no authorization code is issued and the RP is never reached).
fn service_to_consent_screen(w: &SignInWorld) -> ChangePasswordService {
    use crate::domain::authorization_request::{AuthorizationRequest, AuthorizationRequestParts};
    use crate::domain::response_mode::ResponseMode;
    use crate::domain::values::{CodeChallengeMethod, PromptSet};
    let request = AuthorizationRequest::reconstitute(AuthorizationRequestParts {
        client_id: "client-1".to_string(),
        redirect_uri: "https://rp.example.com/cb".to_string(),
        scope: vec!["openid".to_string(), "email".to_string()],
        state: "state-1".to_string(),
        nonce: "nonce-1".to_string(),
        code_challenge: "challenge".to_string(),
        code_challenge_method: CodeChallengeMethod::S256,
        prompt: PromptSet::default(),
        response_mode: ResponseMode::Query,
        max_age: None,
        acr_values: None,
        login_hint: None,
        ui_locales: None,
    });
    let auth_sessions = Arc::new(InMemoryAuthSessions::with(vec![awaiting_second_step(
        w.tenant.tenant_id(),
        SESSION_ID,
        request,
        w.user().id,
        now(),
    )]));
    ChangePasswordService::new(
        auth_sessions,
        w.users.clone(),
        w.totp_secrets.clone(),
        w.policy_gate.clone(),
        w.sign_in_to_consent_screen(),
        w.passwords(),
        credential_check(w),
        w.audit.clone(),
        w.clock.clone(),
        CSRF_SECRET,
    )
}

async fn change_to_consent_screen(w: &SignInWorld, current_password: &str) -> String {
    let outcome = service_to_consent_screen(w)
        .change(
            w.tenant,
            ChangePasswordCommand {
                auth_session_id: Some(SESSION_ID.to_string()),
                current_password: current_password.to_string(),
                new_password: NEW_PASSWORD.to_string(),
                csrf_token: assay_contracts::csrf::login_csrf_token(SESSION_ID, &CSRF_SECRET),
            },
            &w.ctx(),
        )
        .await;
    match outcome {
        ChangePasswordOutcome::ConsentRequired { .. } => "ConsentRequired".into(),
        ChangePasswordOutcome::MfaRequired { .. } => "MfaRequired".into(),
        ChangePasswordOutcome::InvalidCurrentPassword => "InvalidCurrentPassword".into(),
        ChangePasswordOutcome::Locked => "Locked".into(),
        ChangePasswordOutcome::Internal(e) => format!("Internal({e})"),
        _ => "Other".into(),
    }
}

/// Task #1207 item 2: a user with a confirmed TOTP goes to the second step after the forced change even
/// when the policy allows a single factor (same as the portal and the admin console). The password is saved,
/// no SSO session is created yet.
#[tokio::test]
async fn a_totp_user_goes_to_the_second_step_even_when_the_policy_allows() {
    let w = must_change();
    w.give_totp();
    assert_eq!(change_to_consent_screen(&w, PASSWORD).await, "MfaRequired");
    assert!(password_was_changed(&w));
    assert_eq!(w.sso_sessions_created(), 0);
    assert_eq!(w.trail(), ["password.changed"]);
    assert_eq!(w.failed_count(), 2, "not cleared before the second step");
}

/// Task #1207 item 13: a forced change that completes the sign-in clears the failure counter (same as the
/// portal and the admin console).
#[tokio::test]
async fn a_successful_change_clears_the_failure_counter() {
    let w = must_change();
    assert_eq!(
        change_to_consent_screen(&w, PASSWORD).await,
        "ConsentRequired"
    );
    assert_eq!(w.sso_sessions_created(), 1);
    assert_eq!(w.failed_count(), 0);
}

/// Task #1207 item 5: wrong current passwords count toward the lock like a wrong password at sign-in, and
/// the account locks at the limit (same as the portal and the admin console).
#[tokio::test]
async fn wrong_current_passwords_are_counted_and_lock_at_the_limit() {
    let w = must_change();
    w.edit_user(|u| u.failed_login_count = 0);
    for _ in 1..crate::application::sign_in_fakes::MAX_FAILED_ATTEMPTS {
        assert_eq!(
            change(&w, "wrong", NEW_PASSWORD).await,
            "InvalidCurrentPassword"
        );
    }
    let last = change(&w, "wrong", NEW_PASSWORD).await;
    assert_eq!(last, "Locked", "the last try locks");
    assert_eq!(
        w.failed_count(),
        crate::application::sign_in_fakes::MAX_FAILED_ATTEMPTS
    );
    assert!(w.user().locked_until.is_some());
    assert_eq!(
        w.trail().last().map(String::as_str),
        Some("login.locked too_many_failures")
    );
    assert!(!password_was_changed(&w));
}

/// Task #1207 item 5: a locked account is refused before the current password is checked, so the
/// change cannot go on while locked.
#[tokio::test]
async fn a_locked_account_is_refused_before_the_current_password_is_checked() {
    let w = must_change();
    w.edit_user(|u| u.locked_until = Some(now() + time::Duration::hours(1)));
    let outcome = change_to_consent_screen(&w, PASSWORD).await;
    assert_eq!(outcome, "Locked");
    assert_eq!(w.trail(), ["login.locked account_locked"]);
    assert!(!password_was_changed(&w));
    assert_eq!(w.sso_sessions_created(), 0);
}

/// Task #1207 item 5: a CSRF mismatch on the forced change is audited as a failed sign-in with the user
/// attached (the OIDC password step audits it without a user; the OIDC second step does not audit it).
#[tokio::test]
async fn task_1207_item_5_a_csrf_mismatch_is_audited_with_the_user() {
    let w = must_change();
    let outcome = service(&w)
        .change(
            w.tenant,
            ChangePasswordCommand {
                auth_session_id: Some(SESSION_ID.to_string()),
                current_password: PASSWORD.to_string(),
                new_password: NEW_PASSWORD.to_string(),
                csrf_token: "not-the-token".to_string(),
            },
            &w.ctx(),
        )
        .await;
    assert!(matches!(outcome, ChangePasswordOutcome::CsrfMismatch));
    assert_eq!(w.trail(), ["login.failed password_change_csrf_mismatch"]);
    let events = w.sink.events.lock().unwrap();
    assert_eq!(events[0].user_id, Some(w.user().id));
    assert!(!password_was_changed(&w));
}
