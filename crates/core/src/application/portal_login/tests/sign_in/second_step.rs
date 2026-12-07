//! `PortalLoginService::verify_mfa`: the second step after a password sign-in.

use super::*;
use crate::domain::user_authenticator::AuthenticatorStatus;

/// A code that is neither the TOTP code nor a stored one-time code.
const WRONG_CODE: &str = "not-a-code";

/// The audit of a consumed recovery code, recorded as soon as the code is accepted (task #1207 item 11,
/// the same as the OIDC second step).
const RECOVERY_CODE_USED: &str = "recovery_code.used type=recovery_code";

#[tokio::test]
async fn recovery_code_completes_the_sign_in() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    w.edit_user(|u| u.failed_login_count = 4);
    let mfa_ticket = ticket(&w).await;
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "Success");
    assert_eq!(w.trail(), [RECOVERY_CODE_USED, SIGNED_IN[0], SIGNED_IN[1]]);
    assert_eq!(w.failed_count(), 0, "cleared once the sign-in completes");
    assert_eq!(
        w.last_sso_methods(),
        [
            AuthenticationMethod::Password,
            AuthenticationMethod::RecoveryCode
        ]
    );
}

/// SEC3 (#1181): a wrong second factor counts on the same failure counter as a wrong password, locks at
/// the limit, and a locked account stays refused at this step.
#[tokio::test]
async fn wrong_second_factor_is_counted_and_locks_at_the_limit() {
    let w = SignInWorld::setup();
    w.give_totp();
    let mfa_ticket = ticket(&w).await;
    for _ in 1..MAX_FAILED_ATTEMPTS {
        let outcome = verify_mfa(&w, &mfa_ticket, WRONG_CODE).await;
        assert_eq!(mfa_name(&outcome), "InvalidCode");
    }
    assert_eq!(w.failed_count(), MAX_FAILED_ATTEMPTS - 1);
    let outcome = verify_mfa(&w, &mfa_ticket, WRONG_CODE).await;
    assert_eq!(mfa_name(&outcome), "Locked");
    assert_eq!(w.failed_count(), MAX_FAILED_ATTEMPTS);
    assert!(w.user().locked_until.is_some_and(|until| until > now()));
    let trail = w.trail();
    assert_eq!(
        trail[trail.len() - 2..],
        [
            "login.failed invalid_totp",
            "login.locked too_many_failures"
        ]
    );

    let outcome = verify_mfa(&w, &mfa_ticket, WRONG_CODE).await;
    assert_eq!(mfa_name(&outcome), "Locked");
    assert_eq!(
        w.trail().last().map(String::as_str),
        Some("login.locked account_locked")
    );
    assert_eq!(
        w.failed_count(),
        MAX_FAILED_ATTEMPTS,
        "not counted once locked"
    );
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
/// Like the password step, a rate-limited second step is audited (task #1184 point 6).
async fn rate_limited_second_step_is_audited() {
    let w = SignInWorld::setup();
    w.give_totp();
    let mfa_ticket = ticket(&w).await;
    w.block_rate_limit();
    let outcome = verify_mfa(&w, &mfa_ticket, WRONG_CODE).await;
    assert_eq!(mfa_name(&outcome), "RateLimited");
    assert_eq!(w.trail(), ["login.failed ip_rate_limited"]);
}

#[tokio::test]
/// A ticket that does not verify (forged, expired, another tenant's) is audited (task #1184 point 6).
async fn forged_ticket_is_expired_and_audited() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let outcome = verify_mfa(&w, "not.a.ticket", RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "TicketExpired");
    assert_eq!(w.trail(), ["login.failed mfa_ticket_invalid"]);
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn ticket_of_a_user_locked_meanwhile_is_refused_as_locked() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let mfa_ticket = ticket(&w).await;
    w.edit_user(|u| u.locked_until = Some(now() + time::Duration::hours(1)));
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "Locked");
    assert_eq!(w.trail(), ["login.locked account_locked"]);
}

#[tokio::test]
/// A user disabled after the ticket was issued is audited with the same reason as on the password step
/// (task #1184 point 6).
async fn ticket_of_a_user_disabled_meanwhile_is_expired_and_audited() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let mfa_ticket = ticket(&w).await;
    w.edit_user(|u| u.status = crate::domain::values::UserStatus::Disabled);
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "TicketExpired");
    assert_eq!(w.trail(), ["login.failed account_not_active"]);
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn policy_deny_added_after_the_ticket_refuses() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let mfa_ticket = ticket(&w).await;
    w.add_policy("block-all", PolicyEffect::Deny, None);
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "PolicyDenied");
    assert_eq!(
        w.trail(),
        [RECOVERY_CODE_USED, "login.policy_denied policy=block-all"]
    );
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn required_mfa_is_met_by_the_second_step() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    w.add_policy("need-mfa", PolicyEffect::RequireMfa, None);
    let mfa_ticket = ticket(&w).await;
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "Success");
    assert_eq!(w.trail(), [RECOVERY_CODE_USED, SIGNED_IN[0], SIGNED_IN[1]]);
}

#[tokio::test]
async fn required_method_is_checked_against_the_second_factor_used() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    w.require_method("need-key", AuthenticationMethod::WebAuthn);
    let mfa_ticket = ticket(&w).await;
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "PolicyDenied");
    assert_eq!(
        w.trail(),
        [
            RECOVERY_CODE_USED,
            "login.policy_denied policy=need-key reason=method_required required=webauthn"
        ]
    );
}

#[tokio::test]
async fn required_method_met_by_the_second_factor_signs_in() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    w.require_method("need-recovery", AuthenticationMethod::RecoveryCode);
    let mfa_ticket = ticket(&w).await;
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "Success");
}

/// Task #1193: deleting or re-registering a TOTP keeps the earlier registry rows as `revoked`. They
/// are not the TOTP the user has now, so the newly registered TOTP passes the second step.
#[tokio::test]
async fn a_new_totp_passes_after_an_earlier_one_was_deleted() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_totp_registry_rows(&[
        AuthenticatorStatus::Revoked,
        AuthenticatorStatus::Revoked,
        AuthenticatorStatus::Active,
    ]);
    let mfa_ticket = ticket(&w).await;
    let outcome = verify_mfa(&w, &mfa_ticket, &w.current_totp_code()).await;
    assert_eq!(mfa_name(&outcome), "Success");
    assert_eq!(w.trail(), SIGNED_IN);
    assert_eq!(
        w.last_sso_methods(),
        [AuthenticationMethod::Password, AuthenticationMethod::Totp]
    );
}

/// Task #1193: a TOTP suspended in the registry stays refused, also next to rows of earlier deleted ones.
#[tokio::test]
async fn a_suspended_totp_stays_refused_after_an_earlier_one_was_deleted() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_totp_registry_rows(&[AuthenticatorStatus::Revoked, AuthenticatorStatus::Suspended]);
    let mfa_ticket = ticket(&w).await;
    let outcome = verify_mfa(&w, &mfa_ticket, &w.current_totp_code()).await;
    assert_eq!(mfa_name(&outcome), "InvalidCode");
    assert_eq!(w.trail(), ["login.failed invalid_totp"]);
    assert_eq!(w.sso_sessions_created(), 0);
}
