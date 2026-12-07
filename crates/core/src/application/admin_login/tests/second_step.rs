//! `AdminLoginService::verify_mfa`: the second step after a password sign-in (task #1184 point 1). Same
//! rules as the portal's second step, plus the admin permission.

use super::*;
use crate::domain::user_authenticator::AuthenticatorStatus;

/// A code that is neither the TOTP code nor a stored one-time code.
const WRONG_CODE: &str = "not-a-code";

/// The audit of a consumed recovery code, recorded as soon as the code is accepted (task #1207 item 11,
/// the same as the OIDC second step).
const RECOVERY_CODE_USED: &str = "recovery_code.used type=recovery_code";

#[tokio::test]
async fn recovery_code_completes_the_sign_in() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    a.w.edit_user(|u| u.failed_login_count = 4);
    let mfa_ticket = a.ticket().await;
    assert_eq!(
        a.w.failed_count(),
        4,
        "not cleared before the second factor"
    );
    assert_eq!(a.verify_mfa(&mfa_ticket, RECOVERY_CODE).await, "Success");
    assert_eq!(
        a.w.trail(),
        [RECOVERY_CODE_USED, SIGNED_IN[0], SIGNED_IN[1]]
    );
    assert_eq!(a.w.failed_count(), 0, "cleared once the sign-in completes");
    assert_eq!(
        a.w.last_sso_methods(),
        [
            AuthenticationMethod::Password,
            AuthenticationMethod::RecoveryCode
        ]
    );
}

/// SEC3: a wrong second factor counts on the same failure counter as a wrong password and locks at the
/// limit; a locked account stays refused at this step.
#[tokio::test]
async fn wrong_second_factor_is_counted_and_locks_at_the_limit() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    let mfa_ticket = a.ticket().await;
    for _ in 1..MAX_FAILED_ATTEMPTS {
        assert_eq!(a.verify_mfa(&mfa_ticket, WRONG_CODE).await, "InvalidCode");
    }
    assert_eq!(a.w.failed_count(), MAX_FAILED_ATTEMPTS - 1);
    assert_eq!(a.verify_mfa(&mfa_ticket, WRONG_CODE).await, "Locked");
    assert_eq!(a.w.failed_count(), MAX_FAILED_ATTEMPTS);
    let trail = a.w.trail();
    assert_eq!(
        trail[trail.len() - 2..],
        [
            "login.failed invalid_totp",
            "login.locked too_many_failures"
        ]
    );
    assert_eq!(a.verify_mfa(&mfa_ticket, WRONG_CODE).await, "Locked");
    assert_eq!(
        a.w.trail().last().map(String::as_str),
        Some("login.locked account_locked")
    );
    assert_eq!(a.w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn rate_limited_second_step_is_audited() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    let mfa_ticket = a.ticket().await;
    a.w.block_rate_limit();
    assert_eq!(a.verify_mfa(&mfa_ticket, WRONG_CODE).await, "RateLimited");
    assert_eq!(a.w.trail(), ["login.failed ip_rate_limited"]);
}

#[tokio::test]
async fn forged_ticket_is_expired_and_audited() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    assert_eq!(
        a.verify_mfa("not.a.ticket", RECOVERY_CODE).await,
        "TicketExpired"
    );
    assert_eq!(a.w.trail(), ["login.failed mfa_ticket_invalid"]);
    assert_eq!(a.w.sso_sessions_created(), 0);
}

/// A portal ticket does not open the admin console's second step.
#[tokio::test]
async fn portal_ticket_is_refused() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    let portal_ticket = a.w.second_factor().issue_ticket(
        crate::application::second_factor_check::TicketPurpose::Portal,
        a.w.tenant.tenant_id(),
        a.w.user().id,
        now(),
    );
    assert_eq!(
        a.verify_mfa(&portal_ticket, RECOVERY_CODE).await,
        "TicketExpired"
    );
    assert_eq!(a.w.trail(), ["login.failed mfa_ticket_invalid"]);
}

#[tokio::test]
async fn ticket_of_a_user_disabled_meanwhile_is_expired_and_audited() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    let mfa_ticket = a.ticket().await;
    a.w.edit_user(|u| u.status = UserStatus::Disabled);
    assert_eq!(
        a.verify_mfa(&mfa_ticket, RECOVERY_CODE).await,
        "TicketExpired"
    );
    assert_eq!(a.w.trail(), ["login.failed account_not_active"]);
}

/// The admin permission is checked again: one revoked after the ticket was issued refuses the sign-in.
#[tokio::test]
async fn permission_revoked_after_the_ticket_is_forbidden() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    let mfa_ticket = a.ticket().await;
    a.revoke_admin();
    assert_eq!(a.verify_mfa(&mfa_ticket, RECOVERY_CODE).await, "Forbidden");
    assert_eq!(a.w.trail(), ["login.failed missing_admin_permission"]);
    assert_eq!(a.w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn policy_deny_added_after_the_ticket_refuses() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    let mfa_ticket = a.ticket().await;
    a.w.add_policy("block-all", PolicyEffect::Deny, None);
    assert_eq!(
        a.verify_mfa(&mfa_ticket, RECOVERY_CODE).await,
        "PolicyDenied"
    );
    assert_eq!(
        a.w.trail(),
        [RECOVERY_CODE_USED, "login.policy_denied policy=block-all"]
    );
}

#[tokio::test]
async fn required_mfa_is_met_by_the_second_step() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    a.w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    let mfa_ticket = a.ticket().await;
    assert_eq!(a.verify_mfa(&mfa_ticket, RECOVERY_CODE).await, "Success");
    assert_eq!(
        a.w.trail(),
        [RECOVERY_CODE_USED, SIGNED_IN[0], SIGNED_IN[1]]
    );
}

#[tokio::test]
async fn required_method_is_checked_against_the_second_factor_used() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    a.w.require_method("need-totp", AuthenticationMethod::Totp);
    let mfa_ticket = a.ticket().await;
    assert_eq!(
        a.verify_mfa(&mfa_ticket, RECOVERY_CODE).await,
        "PolicyDenied"
    );
    assert_eq!(
        a.w.trail(),
        [
            RECOVERY_CODE_USED,
            "login.policy_denied policy=need-totp reason=method_required required=totp"
        ]
    );
}

/// After a forced password change, a user with TOTP finishes the sign-in on the second step.
#[tokio::test]
async fn ticket_from_the_password_change_completes_the_sign_in() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_recovery_code();
    a.w.edit_user(|u| u.must_change_password = true);
    let outcome = a
        .service()
        .change_password(
            a.w.tenant,
            AdminChangePasswordCommand {
                username: USERNAME.to_string(),
                current_password: PASSWORD.to_string(),
                new_password: "a-much-longer-new-password-1".to_string(),
            },
            &a.w.ctx(),
        )
        .await;
    let AdminLoginOutcome::MfaRequired { mfa_ticket } = outcome else {
        panic!("expected MfaRequired, got {}", name(&outcome));
    };
    assert_eq!(a.verify_mfa(&mfa_ticket, RECOVERY_CODE).await, "Success");
}

/// Task #1193: deleting or re-registering a TOTP keeps the earlier registry rows as `revoked`. They
/// are not the TOTP the user has now, so the newly registered TOTP passes the second step.
#[tokio::test]
async fn a_new_totp_passes_after_an_earlier_one_was_deleted() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_totp_registry_rows(&[
        AuthenticatorStatus::Revoked,
        AuthenticatorStatus::Revoked,
        AuthenticatorStatus::Active,
    ]);
    let mfa_ticket = a.ticket().await;
    assert_eq!(
        a.verify_mfa(&mfa_ticket, &a.w.current_totp_code()).await,
        "Success"
    );
    assert_eq!(a.w.trail(), SIGNED_IN);
    assert_eq!(
        a.w.last_sso_methods(),
        [AuthenticationMethod::Password, AuthenticationMethod::Totp]
    );
}

/// Task #1193: a TOTP suspended in the registry stays refused, also next to rows of earlier deleted ones.
#[tokio::test]
async fn a_suspended_totp_stays_refused_after_an_earlier_one_was_deleted() {
    let a = AdminWorld::setup();
    a.w.give_totp();
    a.w.give_totp_registry_rows(&[AuthenticatorStatus::Revoked, AuthenticatorStatus::Suspended]);
    let mfa_ticket = a.ticket().await;
    assert_eq!(
        a.verify_mfa(&mfa_ticket, &a.w.current_totp_code()).await,
        "InvalidCode"
    );
    assert_eq!(a.w.trail(), ["login.failed invalid_totp"]);
    assert_eq!(a.w.sso_sessions_created(), 0);
}
