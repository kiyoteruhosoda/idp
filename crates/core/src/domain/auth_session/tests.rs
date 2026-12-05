
use super::*;
use crate::domain::authorization_request::test_support::request;

const HANDOFF_SECS: i64 = 60;

fn started(now: OffsetDateTime) -> (AuthSession, HandoffHandle) {
    AuthSession::start(
        Uuid::now_v7().into(),
        request("app", "https://client.example.com/cb"),
        now,
        Duration::minutes(10),
        Duration::seconds(HANDOFF_SECS),
    )
}

fn authentication(user_id: Uuid, at: OffsetDateTime) -> Authentication {
    Authentication::new(
        user_id,
        at,
        Some("sid-1".to_string()),
        Some(vec![AuthenticationMethod::Password]),
    )
}

#[test]
fn a_started_session_is_anonymous_and_bound_to_its_handle() {
    let now = OffsetDateTime::now_utc();
    let (session, handle) = started(now);
    assert_eq!(session.progress(), &AuthenticationProgress::Anonymous);
    assert_eq!(session.identified_user(), None);
    assert_eq!(
        session.handoff().map(|h| h.handle_hash().clone()),
        Some(handle.hash())
    );
    assert!(session.handoff_is_valid_at(now));
    assert!(!session.is_expired_at(now));
    assert!(session.is_expired_at(now + Duration::minutes(10)));
}

#[test]
fn the_handle_is_single_use_and_short_lived() {
    let now = OffsetDateTime::now_utc();

    // An expired one cannot be exchanged.
    let (mut session, _) = started(now);
    assert_eq!(
        session
            .exchange_handoff(now + Duration::seconds(HANDOFF_SECS + 1))
            .unwrap_err(),
        HandoffUnavailable
    );

    // Exchange happens only once. Exchanging re-keys the id.
    let (mut session, handle) = started(now);
    let before = session.id_hash().clone();
    let exchange = session.exchange_handoff(now).expect("first exchange");
    assert_eq!(exchange.consumed(), &handle.hash());
    assert_eq!(exchange.rotation().previous(), &before);
    assert_eq!(session.id_hash(), &exchange.rotation().issued_hash());
    assert_eq!(
        exchange.into_issued().hash(),
        session.id_hash().clone(),
        "web receives the plaintext of the new id"
    );
    assert!(session.handoff().is_none());
    assert_eq!(
        session.exchange_handoff(now).unwrap_err(),
        HandoffUnavailable
    );
}

#[test]
fn password_verification_waits_for_the_second_step() {
    let now = OffsetDateTime::now_utc();
    let (mut session, _) = started(now);
    let user = Uuid::now_v7();
    let before = session.id_hash().clone();

    let verification = session.record_password_verification(user, now);
    assert_eq!(verification.rotation().previous(), &before);
    assert_ne!(session.id_hash(), &before, "SEC7: the id rotates");
    assert_eq!(session.identified_user(), Some(user));
    assert_eq!(session.password_verified_user(), Some(user));
    assert_eq!(session.completed_authentication(), None);
}

#[test]
fn completing_after_a_password_keeps_the_password_timestamp() {
    let now = OffsetDateTime::now_utc();
    let (mut session, _) = started(now);
    let user = Uuid::now_v7();
    session.record_password_verification(user, now);
    let completion = session.complete_authentication(authentication(user, now));

    assert_eq!(completion.authentication().user_id(), user);
    assert_eq!(
        session.completed_authentication(),
        Some(&authentication(user, now))
    );
    // Existing behavior that has allowed re-entering the MFA screen (the record of password verification remains).
    assert_eq!(session.password_verified_user(), Some(user));
}

#[test]
fn a_passwordless_completion_is_not_password_verified() {
    let now = OffsetDateTime::now_utc();
    let (mut session, _) = started(now);
    let user = Uuid::now_v7();
    session.complete_authentication(authentication(user, now));
    assert_eq!(session.identified_user(), Some(user));
    assert_eq!(session.password_verified_user(), None);
}

/// ⚠ Once authentication is redone, the previous authentication is not a basis for consent.
#[test]
fn re_verifying_a_password_discards_the_previous_authentication() {
    let now = OffsetDateTime::now_utc();
    let (mut session, _) = started(now);
    let first = Uuid::now_v7();
    let second = Uuid::now_v7();
    session.complete_authentication(authentication(first, now));

    session.record_password_verification(second, now);
    assert_eq!(session.completed_authentication(), None);
    assert_eq!(session.identified_user(), Some(second));
}

#[test]
fn reconstitution_derives_the_progress_from_the_columns() {
    let now = OffsetDateTime::now_utc();
    let user = Uuid::now_v7();
    let base = || AuthSessionParts {
        id_hash: AuthSessionIdHash::of_plain("s"),
        tenant_id: Uuid::now_v7().into(),
        request: request("app", "https://client.example.com/cb"),
        handle_hash: Some(HandoffHandleHash::from_stored("h".to_string())),
        handle_expires_at: None,
        authenticated_user_id: None,
        auth_time: None,
        password_verified_at: None,
        sso_sid: None,
        authentication_methods: None,
        expires_at: now + Duration::minutes(10),
        created_at: now,
        updated_at: now,
    };

    // With only one of hash and expiry, it is not considered an exchangeable handle.
    let session = AuthSession::reconstitute(base());
    assert!(session.handoff().is_none());
    assert_eq!(session.progress(), &AuthenticationProgress::Anonymous);

    let session = AuthSession::reconstitute(AuthSessionParts {
        authenticated_user_id: Some(user),
        password_verified_at: Some(now),
        ..base()
    });
    assert_eq!(
        session.progress(),
        &AuthenticationProgress::PasswordVerified {
            user_id: user,
            verified_at: now
        }
    );

    let session = AuthSession::reconstitute(AuthSessionParts {
        authenticated_user_id: Some(user),
        auth_time: Some(now),
        sso_sid: Some("sid".to_string()),
        ..base()
    });
    assert_eq!(
        session.completed_authentication(),
        Some(&Authentication::new(
            user,
            now,
            Some("sid".to_string()),
            None
        ))
    );
    assert_eq!(session.password_verified_user(), None);
}

#[test]
fn parts_round_trip_through_reconstitution() {
    let now = OffsetDateTime::now_utc();
    let (mut session, _) = started(now);
    let user = Uuid::now_v7();
    session.record_password_verification(user, now);
    session.complete_authentication(authentication(user, now));

    let restored = AuthSession::reconstitute(session.to_parts());
    assert_eq!(restored.id_hash(), session.id_hash());
    assert_eq!(restored.progress(), session.progress());
    assert_eq!(restored.request(), session.request());
    assert_eq!(restored.handoff(), session.handoff());
}

#[test]
fn plaintext_ids_are_not_printed() {
    let id = AuthSessionId::generate();
    assert!(!format!("{id:?}").contains(id.as_str()));
    assert_eq!(AuthSessionId::from_presented(""), None);
}
