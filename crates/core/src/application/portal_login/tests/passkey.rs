//! `PortalLoginService::login_with_passkey`: the branches reachable without a real WebAuthn assertion.

use super::*;

async fn passkey_login(w: &SignInWorld) -> PortalLoginOutcome {
    service(w)
        .login_with_passkey(
            w.tenant,
            PortalPasskeyLoginCommand {
                challenge_id: Uuid::now_v7(),
                credential: serde_json::json!({}),
            },
            &w.ctx(),
        )
        .await
}

#[tokio::test]
async fn rate_limited_passkey_sign_in_is_audited() {
    let w = SignInWorld::setup();
    w.block_rate_limit();
    assert_eq!(login_name(&passkey_login(&w).await), "RateLimited");
    assert_eq!(w.trail(), ["login.failed ip_rate_limited"]);
}

#[tokio::test]
async fn unknown_challenge_asks_to_retry_without_audit_or_counting() {
    let w = SignInWorld::setup();
    reset_verifies();
    assert_eq!(
        login_name(&passkey_login(&w).await),
        "PasskeyChallengeNotFound"
    );
    assert!(w.trail().is_empty(), "no audit event: {:?}", w.trail());
    assert_eq!(verifies(), 0);
    assert_eq!(w.failed_count(), 0);
}
