//! `PortalLoginService::change_password`: the forced password change, which signs in on success.

use super::*;

const NEW_PASSWORD: &str = "a-much-longer-new-password-1";

fn must_change(w: &SignInWorld, failed_login_count: i32) {
    w.edit_user(|u| {
        u.must_change_password = true;
        u.failed_login_count = failed_login_count;
    });
}

fn password_was_changed(w: &SignInWorld) -> bool {
    w.user().password_hash == format!("hash:{NEW_PASSWORD}")
}

#[tokio::test]
async fn change_saves_the_password_signs_in_and_clears_the_counter() {
    let w = SignInWorld::setup();
    must_change(&w, 3);
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "Success");
    assert_eq!(
        w.trail(),
        ["password.changed", "sso_session.created", "login.succeeded"]
    );
    assert!(password_was_changed(&w));
    assert_eq!(w.failed_count(), 0);
    assert_eq!(w.last_sso_methods(), [AuthenticationMethod::Password]);
}

#[tokio::test]
async fn rate_limited_change_is_audited_and_stops() {
    let w = SignInWorld::setup();
    must_change(&w, 0);
    w.block_rate_limit();
    reset_verifies();
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "RateLimited");
    assert_eq!(w.trail(), ["login.failed ip_rate_limited"]);
    assert_eq!(verifies(), 0);
}

#[tokio::test]
async fn unknown_user_spends_one_password_check_and_is_audited() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.preferred_username = Some("someone-else".to_string()));
    reset_verifies();
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed unknown_user"]);
    assert_eq!(verifies(), 1);
}

/// Like `login`, the locked and disabled branches of this path spend one password check (so the response
/// time does not tell them apart; task #590) and are audited with their reason (task #1184 point 3).
#[tokio::test]
async fn locked_and_disabled_users_spend_one_password_check_and_are_audited() {
    let w = SignInWorld::setup();
    must_change(&w, 2);
    w.edit_user(|u| u.locked_until = Some(now() + time::Duration::hours(1)));
    reset_verifies();
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "Locked");
    assert_eq!(verifies(), 1, "locked");
    assert_eq!(w.trail(), ["login.locked account_locked"]);
    assert_eq!(w.failed_count(), 2);

    let w = SignInWorld::setup();
    must_change(&w, 0);
    w.edit_user(|u| u.status = crate::domain::values::UserStatus::Disabled);
    reset_verifies();
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "InvalidCredentials");
    assert_eq!(verifies(), 1, "disabled");
    assert_eq!(w.trail(), ["login.failed account_not_active"]);
}

#[tokio::test]
async fn wrong_current_password_counts_one_failure() {
    let w = SignInWorld::setup();
    must_change(&w, 2);
    let outcome = change_password(&w, "wrong", NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed invalid_password"]);
    assert_eq!(w.failed_count(), 3);
    assert!(!password_was_changed(&w));
}

#[tokio::test]
async fn wrong_current_password_reaching_the_threshold_locks() {
    let w = SignInWorld::setup();
    must_change(&w, MAX_FAILED_ATTEMPTS - 1);
    let outcome = change_password(&w, "wrong", NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "Locked");
    assert_eq!(
        w.trail(),
        [
            "login.failed invalid_password",
            "login.locked too_many_failures"
        ]
    );
    assert_eq!(w.failed_count(), MAX_FAILED_ATTEMPTS);
}

#[tokio::test]
async fn change_when_none_is_required_counts_one_failure() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.failed_login_count = 1);
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed password_change_not_required"]);
    assert_eq!(w.failed_count(), 2);
    assert!(!password_was_changed(&w));
}

/// A resubmitted form after a successful change: the new password already matches, so it signs in again
/// without saving or auditing a change.
#[tokio::test]
async fn resubmitted_change_signs_in_without_saving_again() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.password_hash = format!("hash:{NEW_PASSWORD}"));
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "Success");
    assert_eq!(w.trail(), SIGNED_IN);
}

#[tokio::test]
async fn unverified_email_is_refused_before_saving() {
    let w = SignInWorld::setup();
    must_change(&w, 2);
    w.edit_user(|u| u.email_verified = false);
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "EmailVerificationRequired");
    assert_eq!(w.trail(), ["login.failed email_not_verified"]);
    assert!(!password_was_changed(&w));
    assert_eq!(
        w.failed_count(),
        2,
        "the counter is cleared only after saving"
    );
}

#[tokio::test]
async fn weak_new_password_is_refused_without_saving() {
    let w = SignInWorld::setup();
    must_change(&w, 0);
    let outcome = change_password(&w, PASSWORD, "short").await;
    assert_eq!(change_name(&outcome), "WeakPassword");
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
}

#[tokio::test]
async fn totp_user_goes_to_the_second_step_after_the_change() {
    let w = SignInWorld::setup();
    must_change(&w, 0);
    w.give_totp();
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "MfaRequired");
    assert_eq!(w.trail(), ["password.changed"]);
    assert!(password_was_changed(&w));
    assert_eq!(w.sso_sessions_created(), 0);
}

/// Like the admin console, the policy is evaluated before saving: a denied user keeps the old password
/// (task #1184 point 5).
#[tokio::test]
async fn policy_deny_refuses_before_saving() {
    let w = SignInWorld::setup();
    must_change(&w, 0);
    w.add_policy("block-all", PolicyEffect::Deny, None);
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "PolicyDenied");
    assert_eq!(w.trail(), ["login.policy_denied policy=block-all"]);
    assert!(!password_was_changed(&w));
    assert_eq!(w.sso_sessions_created(), 0);
}

/// A user with TOTP is refused by a `deny` policy before saving too (the second step would refuse anyway).
#[tokio::test]
async fn policy_deny_refuses_a_totp_user_before_saving() {
    let w = SignInWorld::setup();
    must_change(&w, 0);
    w.give_totp();
    w.add_policy("block-all", PolicyEffect::Deny, None);
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "PolicyDenied");
    assert_eq!(w.trail(), ["login.policy_denied policy=block-all"]);
    assert!(!password_was_changed(&w));
}

#[tokio::test]
async fn required_mfa_without_totp_asks_for_enrollment_before_saving() {
    let w = SignInWorld::setup();
    must_change(&w, 0);
    w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "MfaEnrollmentRequired");
    assert_eq!(
        w.trail(),
        ["login.policy_denied policy=need-mfa reason=mfa_not_enrolled"]
    );
    assert!(!password_was_changed(&w));
}

#[tokio::test]
async fn required_method_the_password_cannot_meet_is_refused_before_saving() {
    let w = SignInWorld::setup();
    must_change(&w, 0);
    w.require_method("need-key", AuthenticationMethod::WebAuthn);
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "PolicyDenied");
    assert_eq!(
        w.trail(),
        ["login.policy_denied policy=need-key reason=method_required required=webauthn"]
    );
    assert!(!password_was_changed(&w));
}

/// Another request changed the password between this one's read and its conditional write: the save loses,
/// nothing is audited, no SSO is created and the failure counter does not move (a race, not a guess).
#[tokio::test]
async fn change_that_loses_a_concurrent_update_is_refused_without_saving() {
    let w = SignInWorld::setup();
    must_change(&w, 2);
    w.change_password_elsewhere();
    let outcome = change_password(&w, PASSWORD, NEW_PASSWORD).await;
    assert_eq!(change_name(&outcome), "InvalidCredentials");
    assert!(w.trail().is_empty(), "{:?}", w.trail());
    assert_eq!(w.user().password_hash, OTHER_REQUEST_HASH);
    assert_eq!(w.sso_sessions_created(), 0);
    assert_eq!(w.failed_count(), 2);
}
