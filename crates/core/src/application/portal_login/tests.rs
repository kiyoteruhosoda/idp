use super::*;

mod sign_in;

const SECRET: [u8; 32] = [7u8; 32];

#[test]
fn ticket_round_trips_within_ttl() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 1_000 + MFA_TICKET_TTL_SECS);
    assert_eq!(verify_ticket(&SECRET, tenant, &ticket, 1_000), Some(user));
}

#[test]
fn ticket_rejected_after_expiry() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 1_000);
    // exp (1_000) is below now (1_001) = expired.
    assert_eq!(verify_ticket(&SECRET, tenant, &ticket, 1_001), None);
}

#[test]
fn ticket_rejected_for_other_tenant() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    let other = Uuid::from_u128(99);
    assert_eq!(verify_ticket(&SECRET, other, &ticket, 1_000), None);
}

#[test]
fn ticket_rejected_with_tampered_signature() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    // Rewrite one character of the signature.
    let mut bytes = ticket.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert_eq!(verify_ticket(&SECRET, tenant, &tampered, 1_000), None);
}

#[test]
fn ticket_rejected_with_wrong_secret() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, tenant, user, 5_000);
    let other_secret = [9u8; 32];
    assert_eq!(verify_ticket(&other_secret, tenant, &ticket, 1_000), None);
}
