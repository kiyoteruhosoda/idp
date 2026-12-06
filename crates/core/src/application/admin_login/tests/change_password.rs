//! `AdminLoginService::change_password`: the forced password change, which signs in on success.

use super::*;

const NEW_PASSWORD: &str = "a-much-longer-new-password-1";

fn must_change(a: &AdminWorld, failed_login_count: i32) {
    a.w.edit_user(|u| {
        u.must_change_password = true;
        u.failed_login_count = failed_login_count;
    });
}

fn password_was_changed(a: &AdminWorld) -> bool {
    a.w.user().password_hash == format!("hash:{NEW_PASSWORD}")
}

#[tokio::test]
async fn change_saves_the_password_signs_in_and_clears_the_counter() {
    let a = AdminWorld::setup();
    must_change(&a, 3);
    assert_eq!(a.change_password(PASSWORD, NEW_PASSWORD).await, "Success");
    assert_eq!(
        a.w.trail(),
        ["password.changed", "sso_session.created", "login.succeeded"]
    );
    assert!(password_was_changed(&a));
    assert_eq!(a.w.failed_count(), 0);
}

/// Like `login`, a rate-limited change is audited (task #1184 point 4).
#[tokio::test]
async fn rate_limited_change_is_audited_and_stops() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.w.block_rate_limit();
    reset_verifies();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "RateLimited"
    );
    assert_eq!(a.w.trail(), ["login.failed ip_rate_limited"]);
    assert_eq!(verifies(), 0);
}

#[tokio::test]
async fn unknown_user_spends_one_password_check_and_is_audited() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.preferred_username = Some("someone-else".to_string()));
    reset_verifies();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "InvalidCredentials"
    );
    assert_eq!(a.w.trail(), ["login.failed unknown_user"]);
    assert_eq!(verifies(), 1);
}

/// Like `login`, the locked and disabled branches spend one password check (so the response time does not
/// tell them apart; task #590) and are audited with their reason (task #1184 point 3).
#[tokio::test]
async fn locked_and_disabled_users_spend_one_password_check_and_are_audited() {
    let a = AdminWorld::setup();
    must_change(&a, 2);
    a.w.edit_user(|u| u.locked_until = Some(now() + time::Duration::hours(1)));
    reset_verifies();
    assert_eq!(a.change_password(PASSWORD, NEW_PASSWORD).await, "Locked");
    assert_eq!(verifies(), 1, "locked");
    assert_eq!(a.w.trail(), ["login.locked account_locked"]);
    assert_eq!(a.w.failed_count(), 2);

    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.w.edit_user(|u| u.status = UserStatus::Disabled);
    reset_verifies();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "InvalidCredentials"
    );
    assert_eq!(verifies(), 1, "disabled");
    assert_eq!(a.w.trail(), ["login.failed account_not_active"]);
}

#[tokio::test]
async fn wrong_current_password_counts_one_failure() {
    let a = AdminWorld::setup();
    must_change(&a, 2);
    assert_eq!(
        a.change_password("wrong", NEW_PASSWORD).await,
        "InvalidCredentials"
    );
    assert_eq!(a.w.trail(), ["login.failed invalid_password"]);
    assert_eq!(a.w.failed_count(), 3);
    assert!(!password_was_changed(&a));
}

#[tokio::test]
async fn wrong_current_password_reaching_the_threshold_locks() {
    let a = AdminWorld::setup();
    must_change(&a, MAX_FAILED_ATTEMPTS - 1);
    assert_eq!(a.change_password("wrong", NEW_PASSWORD).await, "Locked");
    assert_eq!(
        a.w.trail(),
        [
            "login.failed invalid_password",
            "login.locked too_many_failures"
        ]
    );
    assert_eq!(a.w.failed_count(), MAX_FAILED_ATTEMPTS);
}

#[tokio::test]
async fn change_when_none_is_required_counts_one_failure() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.failed_login_count = 1);
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "InvalidCredentials"
    );
    assert_eq!(a.w.trail(), ["login.failed password_change_not_required"]);
    assert_eq!(a.w.failed_count(), 2);
}

#[tokio::test]
async fn resubmitted_change_signs_in_without_saving_again() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.password_hash = format!("hash:{NEW_PASSWORD}"));
    assert_eq!(a.change_password(PASSWORD, NEW_PASSWORD).await, "Success");
    assert_eq!(a.w.trail(), SIGNED_IN);
}

/// Like `login`, a non-admin is refused with an audit event (task #1184 point 4).
#[tokio::test]
async fn non_admin_is_forbidden_with_audit_and_without_saving() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.revoke_admin();
    assert_eq!(a.change_password(PASSWORD, NEW_PASSWORD).await, "Forbidden");
    assert_eq!(a.w.trail(), ["login.failed missing_admin_permission"]);
    assert!(!password_was_changed(&a));
}

/// Unlike the portal, the policy is evaluated before saving: a denied admin keeps the old password.
#[tokio::test]
async fn policy_deny_refuses_before_saving() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "PolicyDenied"
    );
    assert_eq!(a.w.trail(), ["login.policy_denied policy=block-all"]);
    assert!(!password_was_changed(&a));
}

#[tokio::test]
async fn required_mfa_refuses_before_saving() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "MfaEnrollmentRequired"
    );
    assert_eq!(
        a.w.trail(),
        ["login.policy_denied policy=need-mfa reason=mfa_not_enrolled"]
    );
    assert!(!password_was_changed(&a));
}

#[tokio::test]
async fn weak_new_password_is_refused_without_saving() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    assert_eq!(a.change_password(PASSWORD, "short").await, "WeakPassword");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
}

/// Like the portal, the forced change refuses an unverified email after the current password and before
/// saving (SEC6b; task #1184 point 2).
#[tokio::test]
async fn unverified_email_is_refused_before_saving() {
    let a = AdminWorld::setup();
    must_change(&a, 2);
    a.w.edit_user(|u| u.email_verified = false);
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "EmailVerificationRequired"
    );
    assert_eq!(a.w.trail(), ["login.failed email_not_verified"]);
    assert!(!password_was_changed(&a));
    assert_eq!(a.w.failed_count(), 2);
}

/// Like the portal, a user with TOTP saves the new password and then goes to the second step (task #1184
/// point 1).
#[tokio::test]
async fn totp_user_goes_to_the_second_step_after_the_change() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.w.give_totp();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "MfaRequired"
    );
    assert_eq!(a.w.trail(), ["password.changed"]);
    assert!(password_was_changed(&a));
    assert_eq!(a.w.sso_sessions_created(), 0);
}

/// Another request changed the password between this one's read and its conditional write: the save loses,
/// nothing is audited, no SSO is created and the failure counter does not move (a race, not a guess).
#[tokio::test]
async fn change_that_loses_a_concurrent_update_is_refused_without_saving() {
    let a = AdminWorld::setup();
    must_change(&a, 2);
    a.w.change_password_elsewhere();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "InvalidCredentials"
    );
    assert!(a.w.trail().is_empty(), "{:?}", a.w.trail());
    assert_eq!(a.w.user().password_hash, OTHER_REQUEST_HASH);
    assert_eq!(a.w.sso_sessions_created(), 0);
    assert_eq!(a.w.failed_count(), 2);
}
