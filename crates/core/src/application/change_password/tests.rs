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
        w.hasher.clone(),
        w.password_policy.clone(),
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
    assert_eq!(w.failed_count(), 2);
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
