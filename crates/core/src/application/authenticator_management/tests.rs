use super::*;
use crate::domain::error::DomainError;
use async_trait::async_trait;

#[test]
fn numeric_codes_keep_their_width() {
    for _ in 0..200 {
        let code = numeric_code(6);
        assert_eq!(code.len(), 6, "{code}");
        assert!(code.bytes().all(|b| b.is_ascii_digit()), "{code}");
    }
}

/// Generated codes differ every time (the same value would mean the wrong random source).
#[test]
fn numeric_codes_are_not_constant() {
    let first = numeric_code(6);
    assert!((0..50).any(|_| numeric_code(6) != first));
}

/// A fake returning only the registry (checking the authentication path gate doesn't need the secret tables).
struct FakeRegistry(Vec<UserAuthenticator>);

#[async_trait]
impl UserAuthenticatorRepository for FakeRegistry {
    async fn create(&self, _a: &UserAuthenticator) -> Result<(), DomainError> {
        unreachable!()
    }
    async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<UserAuthenticator>, DomainError> {
        Ok(self
            .0
            .iter()
            .filter(|a| a.user_id == user_id)
            .cloned()
            .collect())
    }
}

fn user() -> Uuid {
    Uuid::from_u128(1)
}

/// `id` is the registry row id = the identifier of one authenticator (AP11b made it the only identifier).
fn row(
    authenticator_type: AuthenticatorType,
    status: AuthenticatorStatus,
    id: Option<Uuid>,
) -> UserAuthenticator {
    let at = assay_contracts::utc::from_unix_seconds(1_700_000_000).unwrap();
    UserAuthenticator {
        id: id.unwrap_or_else(|| Uuid::from_u128(900)),
        user_id: user(),
        authenticator_type,
        status,
        label: String::new(),
        secret_encrypted: None,
        target: None,
        confirmed_at: Some(at),
        last_used_at: None,
        expires_at: None,
        revoked_at: None,
        created_at: at,
        updated_at: at,
    }
}

fn issued(
    authenticator_type: AuthenticatorType,
    seconds_ago: i64,
    now: OffsetDateTime,
) -> UserAuthenticator {
    let mut r = row(authenticator_type, AuthenticatorStatus::Revoked, None);
    r.created_at = now - Duration::seconds(seconds_ago);
    r.expires_at = Some(r.created_at + Duration::seconds(300));
    r
}

/// Resends must be 30 seconds apart. Different kinds are not counted.
#[test]
fn otp_cannot_be_sent_again_too_soon() {
    let now = assay_contracts::utc::from_unix_seconds(1_700_000_000).unwrap();
    let email = AuthenticatorType::EmailOtp;
    assert!(may_send_otp(&[], email, now));
    assert!(!may_send_otp(&[issued(email, 29, now)], email, now));
    assert!(may_send_otp(&[issued(email, 30, now)], email, now));
    assert!(may_send_otp(
        &[issued(AuthenticatorType::SmsOtp, 1, now)],
        email,
        now
    ));
}

/// Up to 10 per hour. Sends older than one hour are not counted.
#[test]
fn otp_sends_per_hour_are_limited() {
    let now = assay_contracts::utc::from_unix_seconds(1_700_000_000).unwrap();
    let sms = AuthenticatorType::SmsOtp;
    let nine: Vec<_> = (1..=9).map(|n| issued(sms, n * 60, now)).collect();
    assert!(may_send_otp(&nine, sms, now));
    let mut ten = nine.clone();
    ten.push(issued(sms, 3000, now));
    assert!(!may_send_otp(&ten, sms, now));
    let mut old = nine;
    old.push(issued(sms, 3600, now));
    assert!(may_send_otp(&old, sms, now));
}

/// Rows of registered phone numbers (no expiry) are not counted as sends.
#[test]
fn a_registered_phone_is_not_counted_as_a_send() {
    let now = assay_contracts::utc::from_unix_seconds(1_700_000_000).unwrap();
    let mut phone = row(AuthenticatorType::SmsOtp, AuthenticatorStatus::Active, None);
    phone.created_at = now;
    assert!(may_send_otp(&[phone], AuthenticatorType::SmsOtp, now));
}

/// Suspended or revoked TOTP can't be used for authentication. The secret-fetching path looks at "not revoked rows",
/// so this check is the only thing blocking **suspension**.
#[tokio::test]
async fn a_stopped_totp_is_blocked_even_though_its_secret_still_exists() {
    for status in [AuthenticatorStatus::Suspended, AuthenticatorStatus::Revoked] {
        let repo = FakeRegistry(vec![row(AuthenticatorType::Totp, status, None)]);
        assert!(
            is_blocked_in_registry(&repo, user(), AuthenticatorType::Totp, None)
                .await
                .unwrap(),
            "{status} should block"
        );
    }
}

/// `active` / `pending` are not blocked (`pending` means "unconfirmed", not stopped).
#[tokio::test]
async fn active_and_pending_authenticators_are_not_blocked() {
    for status in [AuthenticatorStatus::Active, AuthenticatorStatus::Pending] {
        let repo = FakeRegistry(vec![row(AuthenticatorType::Totp, status, None)]);
        assert!(
            !is_blocked_in_registry(&repo, user(), AuthenticatorType::Totp, None)
                .await
                .unwrap(),
            "{status} should not block"
        );
    }
}

/// With no row in the registry, nothing is blocked (no row = no authenticator at all, so the secret-fetching side
/// finds nothing and ends there. No need to layer a blocking decision here).
#[tokio::test]
async fn a_missing_registry_row_does_not_block() {
    let repo = FakeRegistry(Vec::new());
    assert!(
        !is_blocked_in_registry(&repo, user(), AuthenticatorType::Totp, None)
            .await
            .unwrap()
    );
}

/// Task #1193: deleting or re-registering a TOTP keeps the earlier rows as `revoked` (same `created_at` here,
/// so the decision can't lean on the order). They are not the TOTP the user has now, so the current one is
/// not blocked.
#[tokio::test]
async fn revoked_rows_of_earlier_totps_do_not_block_the_current_one() {
    for current in [AuthenticatorStatus::Active, AuthenticatorStatus::Pending] {
        let repo = FakeRegistry(vec![
            row(AuthenticatorType::Totp, AuthenticatorStatus::Revoked, None),
            row(AuthenticatorType::Totp, AuthenticatorStatus::Revoked, None),
            row(AuthenticatorType::Totp, current, None),
        ]);
        assert!(
            !is_blocked_in_registry(&repo, user(), AuthenticatorType::Totp, None)
                .await
                .unwrap(),
            "{current} next to revoked rows should not block"
        );
    }
}

/// Task #1193: a suspended current TOTP stays blocked next to revoked rows of earlier ones.
#[tokio::test]
async fn a_suspended_current_totp_is_blocked_next_to_earlier_revoked_rows() {
    let repo = FakeRegistry(vec![
        row(AuthenticatorType::Totp, AuthenticatorStatus::Revoked, None),
        row(
            AuthenticatorType::Totp,
            AuthenticatorStatus::Suspended,
            None,
        ),
    ]);
    assert!(
        is_blocked_in_registry(&repo, user(), AuthenticatorType::Totp, None)
            .await
            .unwrap()
    );
}

/// A user can have several passkeys. Stopping one must leave the others usable.
#[tokio::test]
async fn stopping_one_passkey_leaves_the_others_usable() {
    let stopped = Uuid::from_u128(10);
    let alive = Uuid::from_u128(11);
    let repo = FakeRegistry(vec![
        row(
            AuthenticatorType::WebAuthn,
            AuthenticatorStatus::Revoked,
            Some(stopped),
        ),
        row(
            AuthenticatorType::WebAuthn,
            AuthenticatorStatus::Active,
            Some(alive),
        ),
    ]);
    assert!(
        is_blocked_in_registry(&repo, user(), AuthenticatorType::WebAuthn, Some(stopped))
            .await
            .unwrap()
    );
    assert!(
        !is_blocked_in_registry(&repo, user(), AuthenticatorType::WebAuthn, Some(alive))
            .await
            .unwrap()
    );
}

/// Different kinds don't interfere (stopping TOTP leaves passkeys usable).
#[tokio::test]
async fn stopping_one_type_does_not_block_another() {
    let repo = FakeRegistry(vec![row(
        AuthenticatorType::Totp,
        AuthenticatorStatus::Suspended,
        None,
    )]);
    assert!(
        !is_blocked_in_registry(&repo, user(), AuthenticatorType::WebAuthn, None)
            .await
            .unwrap()
    );
}

/// A recovery code is accepted with the `assay-` marker as shown, without it (codes issued before the
/// marker), and typed in upper case or with spaces; all of them hash the same random part.
#[test]
fn recovery_codes_match_with_or_without_the_marker() {
    let random = "0a1b2c3d4e5f60718293";
    for typed in [
        "assay-0a1b2c3d4e5f60718293",
        "0a1b2c3d4e5f60718293",
        "ASSAY-0A1B2C3D4E5F60718293",
        " assay - 0a1b 2c3d-4e5f60718293 ",
    ] {
        assert_eq!(
            normalize_single_use_code(AuthenticatorType::RecoveryCode, typed),
            random,
            "{typed}"
        );
    }
}

/// The marker is removed only from recovery codes; email and SMS codes are left as typed.
#[test]
fn the_marker_is_not_stripped_from_other_codes() {
    assert_eq!(
        normalize_single_use_code(AuthenticatorType::EmailOtp, "assay-123456"),
        "assay123456"
    );
}
