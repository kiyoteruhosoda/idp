//! `PortalLoginService::login`: each branch's outcome, audit trail, password checks and failure counter.

use super::*;

#[tokio::test]
async fn rate_limited_sign_in_stops_before_any_password_check() {
    let w = SignInWorld::setup();
    w.block_rate_limit();
    reset_verifies();
    assert_eq!(login_name(&login(&w, PASSWORD).await), "RateLimited");
    assert_eq!(w.trail(), ["login.failed ip_rate_limited"]);
    assert_eq!(verifies(), 0, "no password check behind the rate limit");
    assert_eq!(w.failed_count(), 0);
}

#[tokio::test]
async fn unknown_user_spends_one_password_check() {
    let w = SignInWorld::setup();
    reset_verifies();
    let outcome = login_as(&w, "nobody", PASSWORD).await;
    assert_eq!(login_name(&outcome), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed unknown_user"]);
    assert_eq!(verifies(), 1, "the dummy check equalizes response time");
}

#[tokio::test]
async fn locked_user_spends_one_password_check_and_keeps_the_counter() {
    let w = SignInWorld::setup();
    w.edit_user(|u| {
        u.failed_login_count = 3;
        u.locked_until = Some(now() + time::Duration::hours(1));
    });
    reset_verifies();
    // Even the right password does not get through a lock.
    assert_eq!(login_name(&login(&w, PASSWORD).await), "Locked");
    assert_eq!(w.trail(), ["login.locked account_locked"]);
    assert_eq!(verifies(), 1, "only the dummy check, not the real one");
    assert_eq!(w.failed_count(), 3);
}

#[tokio::test]
async fn expired_lock_no_longer_blocks_and_success_clears_it() {
    let w = SignInWorld::setup();
    w.edit_user(|u| {
        u.failed_login_count = MAX_FAILED_ATTEMPTS;
        u.locked_until = Some(now() - time::Duration::minutes(1));
    });
    assert_eq!(login_name(&login(&w, PASSWORD).await), "Success");
    assert_eq!(w.failed_count(), 0);
    assert_eq!(w.user().locked_until, None);
}

#[tokio::test]
async fn disabled_user_spends_one_password_check() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.status = crate::domain::values::UserStatus::Disabled);
    reset_verifies();
    assert_eq!(login_name(&login(&w, PASSWORD).await), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed account_not_active"]);
    assert_eq!(verifies(), 1);
    assert_eq!(w.failed_count(), 0);
}

#[tokio::test]
async fn user_still_in_setup_is_treated_as_not_active() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.pending_setup = true);
    reset_verifies();
    assert_eq!(login_name(&login(&w, PASSWORD).await), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed account_not_active"]);
    assert_eq!(verifies(), 1);
}

#[tokio::test]
async fn wrong_password_counts_one_failure() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.failed_login_count = 2);
    reset_verifies();
    assert_eq!(login_name(&login(&w, "wrong").await), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed invalid_password"]);
    assert_eq!(verifies(), 1);
    assert_eq!(w.failed_count(), 3);
    assert_eq!(w.user().locked_until, None);
}

#[tokio::test]
async fn wrong_password_reaching_the_threshold_locks() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.failed_login_count = MAX_FAILED_ATTEMPTS - 1);
    assert_eq!(login_name(&login(&w, "wrong").await), "Locked");
    assert_eq!(
        w.trail(),
        [
            "login.failed invalid_password",
            "login.locked too_many_failures"
        ]
    );
    assert_eq!(w.failed_count(), MAX_FAILED_ATTEMPTS);
    assert!(w.user().locked_until.is_some_and(|until| until > now()));
}

#[tokio::test]
async fn right_password_without_totp_signs_in_and_clears_the_counter() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.failed_login_count = 4);
    reset_verifies();
    let outcome = login(&w, PASSWORD).await;
    let PortalLoginOutcome::Success { user_language, .. } = &outcome else {
        panic!("expected Success, got {}", login_name(&outcome));
    };
    assert_eq!(user_language.as_deref(), Some("en"));
    assert_eq!(w.trail(), SIGNED_IN);
    assert_eq!(verifies(), 1);
    assert_eq!(w.failed_count(), 0);
    assert_eq!(w.sso_sessions_created(), 1);
    assert_eq!(w.last_sso_methods(), [AuthenticationMethod::Password]);
}

/// SEC3 (#1181): the counter is not cleared while the second factor is still to come.
#[tokio::test]
async fn right_password_with_totp_keeps_the_counter_until_the_second_step() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.edit_user(|u| u.failed_login_count = 4);
    assert_eq!(login_name(&login(&w, PASSWORD).await), "MfaRequired");
    assert!(w.trail().is_empty(), "no audit event yet: {:?}", w.trail());
    assert_eq!(
        w.failed_count(),
        4,
        "SEC3: not reset before the second factor"
    );
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn unverified_email_is_refused_and_keeps_the_counter() {
    let w = SignInWorld::setup();
    w.edit_user(|u| {
        u.email_verified = false;
        u.failed_login_count = 3;
    });
    assert_eq!(
        login_name(&login(&w, PASSWORD).await),
        "EmailVerificationRequired"
    );
    assert_eq!(w.trail(), ["login.failed email_not_verified"]);
    assert_eq!(w.failed_count(), 3);
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn unverified_email_is_checked_before_the_policy() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.email_verified = false);
    w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(
        login_name(&login(&w, PASSWORD).await),
        "EmailVerificationRequired"
    );
    assert_eq!(w.trail(), ["login.failed email_not_verified"]);
}

#[tokio::test]
async fn forced_password_change_returns_the_username_and_issues_no_session() {
    let w = SignInWorld::setup();
    w.edit_user(|u| {
        u.must_change_password = true;
        u.failed_login_count = 2;
    });
    let outcome = login(&w, PASSWORD).await;
    let PortalLoginOutcome::PasswordChangeRequired { username } = &outcome else {
        panic!(
            "expected PasswordChangeRequired, got {}",
            login_name(&outcome)
        );
    };
    assert_eq!(username, USERNAME);
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
    assert_eq!(w.failed_count(), 2);
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn policy_deny_refuses_after_the_password_and_keeps_the_counter() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.failed_login_count = 2);
    w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(login_name(&login(&w, PASSWORD).await), "PolicyDenied");
    assert_eq!(w.trail(), ["login.policy_denied policy=block-all"]);
    assert_eq!(w.failed_count(), 2);
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn policy_deny_is_checked_before_the_forced_password_change() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.must_change_password = true);
    w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(login_name(&login(&w, PASSWORD).await), "PolicyDenied");
    assert_eq!(w.trail(), ["login.policy_denied policy=block-all"]);
}

#[tokio::test]
async fn policy_deny_needs_the_right_password_first() {
    let w = SignInWorld::setup();
    w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(login_name(&login(&w, "wrong").await), "InvalidCredentials");
    assert_eq!(w.trail(), ["login.failed invalid_password"]);
    assert_eq!(w.failed_count(), 1);
}

#[tokio::test]
async fn required_mfa_without_totp_asks_for_enrollment() {
    let w = SignInWorld::setup();
    w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(
        login_name(&login(&w, PASSWORD).await),
        "MfaEnrollmentRequired"
    );
    assert_eq!(
        w.trail(),
        ["login.policy_denied policy=need-mfa reason=mfa_not_enrolled"]
    );
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn required_mfa_with_totp_goes_to_the_second_step() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(login_name(&login(&w, PASSWORD).await), "MfaRequired");
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
}

#[tokio::test]
async fn required_method_the_password_cannot_meet_is_refused() {
    let w = SignInWorld::setup();
    w.require_method("need-key", AuthenticationMethod::WebAuthn);
    assert_eq!(login_name(&login(&w, PASSWORD).await), "PolicyDenied");
    assert_eq!(
        w.trail(),
        ["login.policy_denied policy=need-key reason=method_required required=webauthn"]
    );
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn required_method_met_by_the_password_signs_in() {
    let w = SignInWorld::setup();
    w.require_method("need-password", AuthenticationMethod::Password);
    assert_eq!(login_name(&login(&w, PASSWORD).await), "Success");
    assert_eq!(w.trail(), SIGNED_IN);
}

/// With TOTP the method requirement is not checked at the first step; the second step checks it.
#[tokio::test]
async fn required_method_is_left_to_the_second_step_when_totp_is_set_up() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.require_method("need-key", AuthenticationMethod::WebAuthn);
    assert_eq!(login_name(&login(&w, PASSWORD).await), "MfaRequired");
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
}

/// Task #1207 item 4: the portal goes to the forced password change before `require_mfa` (the admin console
/// checks `require_mfa` first). Kept on purpose (owner's decision 2026-12-07): the order only changes which screen comes first. The
/// policy is evaluated again once the change is done, so no order lets a sign-in skip MFA.
#[tokio::test]
async fn task_1207_item_4_the_forced_password_change_comes_before_required_mfa() {
    let w = SignInWorld::setup();
    w.edit_user(|u| u.must_change_password = true);
    w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(
        login_name(&login(&w, PASSWORD).await),
        "PasswordChangeRequired"
    );
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
}
