//! `PortalLoginService::verify_mfa`: the second step after a password sign-in.

use super::*;

/// A code that is neither the TOTP code nor a stored one-time code.
const WRONG_CODE: &str = "not-a-code";

#[tokio::test]
async fn recovery_code_completes_the_sign_in() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let mfa_ticket = ticket(&w).await;
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "Success");
    assert_eq!(w.trail(), SIGNED_IN);
    assert_eq!(
        w.last_sso_methods(),
        [
            AuthenticationMethod::Password,
            AuthenticationMethod::RecoveryCode
        ]
    );
}

/// #1180: a wrong second factor is only audited; the failure counter does not move and the account never
/// locks, however many times it is tried within the ticket's life. OIDC sign-in counts these failures
/// (`mfa_login.rs`). Pinned as it is today; whether to change it is decided separately (#1181).
#[tokio::test]
async fn issue_1180_wrong_second_factor_is_not_counted_and_never_locks() {
    let w = SignInWorld::setup();
    w.give_totp();
    let mfa_ticket = ticket(&w).await;
    let attempts = MAX_FAILED_ATTEMPTS + 2;
    for _ in 0..attempts {
        let outcome = verify_mfa(&w, &mfa_ticket, WRONG_CODE).await;
        assert_eq!(mfa_name(&outcome), "InvalidCode");
    }
    assert_eq!(w.failed_count(), 0, "#1180: TOTP failures are not counted");
    assert_eq!(w.user().locked_until, None);
    let trail = w.trail();
    assert_eq!(trail.len(), attempts as usize);
    assert!(
        trail.iter().all(|e| e == "login.failed invalid_totp"),
        "{trail:?}"
    );
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn rate_limited_second_step_is_not_audited() {
    let w = SignInWorld::setup();
    w.give_totp();
    let mfa_ticket = ticket(&w).await;
    w.block_rate_limit();
    let outcome = verify_mfa(&w, &mfa_ticket, WRONG_CODE).await;
    assert_eq!(mfa_name(&outcome), "RateLimited");
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
}

#[tokio::test]
async fn forged_ticket_is_expired() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let outcome = verify_mfa(&w, "not.a.ticket", RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "TicketExpired");
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
    assert_eq!(w.sso_sessions_created(), 0);
}

#[tokio::test]
async fn ticket_of_a_user_locked_meanwhile_is_expired() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let mfa_ticket = ticket(&w).await;
    w.edit_user(|u| u.locked_until = Some(now() + time::Duration::hours(1)));
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "TicketExpired");
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
}

#[tokio::test]
async fn ticket_of_a_user_disabled_meanwhile_is_expired() {
    let w = SignInWorld::setup();
    w.give_totp();
    w.give_recovery_code();
    let mfa_ticket = ticket(&w).await;
    w.edit_user(|u| u.status = crate::domain::values::UserStatus::Disabled);
    let outcome = verify_mfa(&w, &mfa_ticket, RECOVERY_CODE).await;
    assert_eq!(mfa_name(&outcome), "TicketExpired");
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
    assert_eq!(w.trail(), ["login.policy_denied policy=block-all"]);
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
    assert_eq!(w.trail(), SIGNED_IN);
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
        ["login.policy_denied policy=need-key reason=method_required required=webauthn"]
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
