//! `AdminLoginService::login`: each branch's outcome, audit trail, password checks and failure counter.

use super::*;

#[tokio::test]
async fn rate_limited_sign_in_stops_before_any_password_check() {
    let a = AdminWorld::setup();
    a.w.block_rate_limit();
    reset_verifies();
    assert_eq!(a.login(PASSWORD).await, "RateLimited");
    assert_eq!(a.w.trail(), ["login.failed ip_rate_limited"]);
    assert_eq!(verifies(), 0);
}

#[tokio::test]
async fn unknown_user_spends_one_password_check() {
    let a = AdminWorld::setup();
    reset_verifies();
    assert_eq!(a.login_as("nobody", PASSWORD).await, "InvalidCredentials");
    assert_eq!(a.w.trail(), ["login.failed unknown_user"]);
    assert_eq!(verifies(), 1, "the dummy check equalizes response time");
}

#[tokio::test]
async fn locked_user_spends_one_password_check_and_keeps_the_counter() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| {
        u.failed_login_count = 3;
        u.locked_until = Some(now() + time::Duration::hours(1));
    });
    reset_verifies();
    assert_eq!(a.login(PASSWORD).await, "Locked");
    assert_eq!(a.w.trail(), ["login.locked account_locked"]);
    assert_eq!(verifies(), 1, "only the dummy check, not the real one");
    assert_eq!(a.w.failed_count(), 3);
}

#[tokio::test]
async fn disabled_user_spends_one_password_check() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.status = UserStatus::Disabled);
    reset_verifies();
    assert_eq!(a.login(PASSWORD).await, "InvalidCredentials");
    assert_eq!(a.w.trail(), ["login.failed account_not_active"]);
    assert_eq!(verifies(), 1);
}

#[tokio::test]
async fn wrong_password_counts_one_failure() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.failed_login_count = 2);
    reset_verifies();
    assert_eq!(a.login("wrong").await, "InvalidCredentials");
    assert_eq!(a.w.trail(), ["login.failed invalid_password"]);
    assert_eq!(verifies(), 1);
    assert_eq!(a.w.failed_count(), 3);
}

#[tokio::test]
async fn wrong_password_reaching_the_threshold_locks() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.failed_login_count = MAX_FAILED_ATTEMPTS - 1);
    assert_eq!(a.login("wrong").await, "Locked");
    assert_eq!(
        a.w.trail(),
        [
            "login.failed invalid_password",
            "login.locked too_many_failures"
        ]
    );
    assert_eq!(a.w.failed_count(), MAX_FAILED_ATTEMPTS);
    assert!(a.w.user().locked_until.is_some_and(|until| until > now()));
}

/// A non-admin with the wrong password is counted like anyone else (the permission is checked after).
#[tokio::test]
async fn wrong_password_of_a_non_admin_is_counted() {
    let a = AdminWorld::setup();
    a.revoke_admin();
    assert_eq!(a.login("wrong").await, "InvalidCredentials");
    assert_eq!(a.w.trail(), ["login.failed invalid_password"]);
    assert_eq!(a.w.failed_count(), 1);
}

#[tokio::test]
async fn right_password_signs_in_and_clears_the_counter() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.failed_login_count = 4);
    reset_verifies();
    assert_eq!(a.login(PASSWORD).await, "Success");
    assert_eq!(a.w.trail(), SIGNED_IN);
    assert_eq!(verifies(), 1);
    assert_eq!(a.w.failed_count(), 0);
    assert_eq!(a.w.last_sso_methods(), [AuthenticationMethod::Password]);
}

/// Like the portal and OIDC sign-in, a user with TOTP set up goes to the second step whatever the policy
/// says (task #1184 point 1). No session yet, and the counter is not cleared before the second factor.
#[tokio::test]
async fn totp_user_goes_to_the_second_step() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.edit_user(|u| u.failed_login_count = 2);
    assert_eq!(a.login(PASSWORD).await, "MfaRequired");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
    assert_eq!(a.w.failed_count(), 2);
    assert_eq!(a.w.sso_sessions_created(), 0);
}

/// Like the portal and OIDC sign-in, an unverified email is refused right after the password (SEC6b; task
/// #1184 point 2). The password was right, so the counter is neither raised nor cleared.
#[tokio::test]
async fn unverified_email_is_refused_after_the_password() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| {
        u.email_verified = false;
        u.failed_login_count = 2;
    });
    assert_eq!(a.login(PASSWORD).await, "EmailVerificationRequired");
    assert_eq!(a.w.trail(), ["login.failed email_not_verified"]);
    assert_eq!(a.w.failed_count(), 2);
    assert_eq!(a.w.sso_sessions_created(), 0);
}

/// The email gate comes before the permission check, as on the portal (where it follows the password).
#[tokio::test]
async fn unverified_email_is_checked_before_the_permission() {
    let a = AdminWorld::setup();
    a.revoke_admin();
    a.w.edit_user(|u| u.email_verified = false);
    assert_eq!(a.login(PASSWORD).await, "EmailVerificationRequired");
    assert_eq!(a.w.trail(), ["login.failed email_not_verified"]);
}

/// A wrong password of an unverified user is counted like anyone else's (the gate follows the password).
#[tokio::test]
async fn wrong_password_of_an_unverified_user_is_counted() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.email_verified = false);
    assert_eq!(a.login("wrong").await, "InvalidCredentials");
    assert_eq!(a.w.trail(), ["login.failed invalid_password"]);
    assert_eq!(a.w.failed_count(), 1);
}

#[tokio::test]
async fn right_password_without_admin_permission_is_forbidden_and_not_counted() {
    let a = AdminWorld::setup();
    a.revoke_admin();
    a.w.edit_user(|u| u.failed_login_count = 4);
    assert_eq!(a.login(PASSWORD).await, "Forbidden");
    assert_eq!(a.w.trail(), ["login.failed missing_admin_permission"]);
    assert_eq!(a.w.failed_count(), 4, "neither counted nor cleared");
    assert_eq!(a.w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn permission_is_checked_before_the_policy() {
    let a = AdminWorld::setup();
    a.revoke_admin();
    a.w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(a.login(PASSWORD).await, "Forbidden");
    assert_eq!(a.w.trail(), ["login.failed missing_admin_permission"]);
}

/// Unlike the portal, the counter is cleared only right before the session is issued: refusals after the
/// password (policy, forced change) keep it.
#[tokio::test]
async fn policy_deny_refuses_and_keeps_the_counter() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.failed_login_count = 4);
    a.w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(a.login(PASSWORD).await, "PolicyDenied");
    assert_eq!(a.w.trail(), ["login.policy_denied policy=block-all"]);
    assert_eq!(a.w.failed_count(), 4);
    assert_eq!(a.w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn policy_deny_is_checked_before_the_forced_password_change() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.must_change_password = true);
    a.w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(a.login(PASSWORD).await, "PolicyDenied");
}

#[tokio::test]
async fn forced_password_change_keeps_the_counter_and_issues_no_session() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| {
        u.must_change_password = true;
        u.failed_login_count = 2;
    });
    assert_eq!(
        a.login(PASSWORD).await,
        format!("PasswordChangeRequired({USERNAME})")
    );
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
    assert_eq!(a.w.failed_count(), 2);
    assert_eq!(a.w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn required_mfa_without_totp_asks_for_enrollment() {
    let a = AdminWorld::setup();
    a.w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(a.login(PASSWORD).await, "MfaEnrollmentRequired");
    assert_eq!(
        a.w.trail(),
        ["login.policy_denied policy=need-mfa reason=mfa_not_enrolled"]
    );
    assert_eq!(a.w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn required_mfa_with_totp_goes_to_the_second_step() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(a.login(PASSWORD).await, "MfaRequired");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
    assert_eq!(a.w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn required_method_met_by_the_password_signs_in() {
    let a = AdminWorld::setup();
    a.w.require_method("need-password", AuthenticationMethod::Password);
    assert_eq!(a.login(PASSWORD).await, "Success");
    assert_eq!(a.w.trail(), SIGNED_IN);
}

#[tokio::test]
async fn required_method_totp_could_meet_goes_to_the_second_step() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.require_method("need-totp", AuthenticationMethod::Totp);
    assert_eq!(a.login(PASSWORD).await, "MfaRequired");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
}

/// A method requirement is checked against the final methods on the second step (as on the portal and
/// OIDC sign-in), so a user with TOTP goes there first.
#[tokio::test]
async fn required_method_of_a_totp_user_is_left_to_the_second_step() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.require_method("need-key", AuthenticationMethod::WebAuthn);
    assert_eq!(a.login(PASSWORD).await, "MfaRequired");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
}

#[tokio::test]
async fn required_method_nothing_here_can_meet_is_refused() {
    let a = AdminWorld::setup();
    a.w.require_method("need-key", AuthenticationMethod::WebAuthn);
    assert_eq!(a.login(PASSWORD).await, "PolicyDenied");
    assert_eq!(
        a.w.trail(),
        ["login.policy_denied policy=need-key reason=method_required required=webauthn"]
    );
}

#[tokio::test]
async fn required_totp_without_totp_is_refused() {
    let a = AdminWorld::setup();
    a.w.require_method("need-totp", AuthenticationMethod::Totp);
    assert_eq!(a.login(PASSWORD).await, "PolicyDenied");
    assert_eq!(
        a.w.trail(),
        ["login.policy_denied policy=need-totp reason=method_required required=totp"]
    );
}

/// Task #1207 item 4: the admin console looks at the whole policy (`require_mfa` included) before the
/// forced password change, so a user without TOTP who must change the password is told to enroll MFA and
/// never reaches the change. The portal and OIDC go to the change first. Kept on purpose (owner's decision 2026-12-07): the order only changes which screen comes first. The
/// policy is evaluated again once the change is done, so no order lets a sign-in skip MFA.
#[tokio::test]
async fn task_1207_item_4_required_mfa_is_checked_before_the_forced_password_change() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.must_change_password = true);
    a.w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    assert_eq!(a.login(PASSWORD).await, "MfaEnrollmentRequired");
    assert_eq!(
        a.w.trail(),
        ["login.policy_denied policy=need-mfa reason=mfa_not_enrolled"]
    );
}
