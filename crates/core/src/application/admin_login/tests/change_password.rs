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

/// Unlike `login`, a rate-limited change records no audit event (pinned as it is today).
#[tokio::test]
async fn rate_limited_change_is_not_audited() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.w.block_rate_limit();
    reset_verifies();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "RateLimited"
    );
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
    assert_eq!(verifies(), 0);
}

#[tokio::test]
async fn unknown_user_spends_one_password_check_without_audit() {
    let a = AdminWorld::setup();
    a.w.edit_user(|u| u.preferred_username = Some("someone-else".to_string()));
    reset_verifies();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "InvalidCredentials"
    );
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
    assert_eq!(verifies(), 1);
}

/// Unlike `login`, the locked and disabled branches spend no password check and record no audit event
/// (pinned as it is today).
#[tokio::test]
async fn locked_and_disabled_users_are_refused_without_a_password_check() {
    let a = AdminWorld::setup();
    must_change(&a, 2);
    a.w.edit_user(|u| u.locked_until = Some(now() + time::Duration::hours(1)));
    reset_verifies();
    assert_eq!(a.change_password(PASSWORD, NEW_PASSWORD).await, "Locked");
    assert_eq!(verifies(), 0, "locked");
    assert_eq!(a.w.failed_count(), 2);

    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.w.edit_user(|u| u.status = UserStatus::Disabled);
    reset_verifies();
    assert_eq!(
        a.change_password(PASSWORD, NEW_PASSWORD).await,
        "InvalidCredentials"
    );
    assert_eq!(verifies(), 0, "disabled");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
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

/// Unlike `login`, a non-admin is refused here without an audit event (pinned as it is today).
#[tokio::test]
async fn non_admin_is_forbidden_without_audit_and_without_saving() {
    let a = AdminWorld::setup();
    must_change(&a, 0);
    a.revoke_admin();
    assert_eq!(a.change_password(PASSWORD, NEW_PASSWORD).await, "Forbidden");
    assert!(a.w.trail().is_empty(), "no audit event: {:?}", a.w.trail());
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
