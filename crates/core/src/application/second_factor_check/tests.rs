use super::*;

const SECRET: [u8; 32] = [7u8; 32];
const PORTAL: TicketPurpose = TicketPurpose::Portal;
const ADMIN: TicketPurpose = TicketPurpose::AdminConsole;

#[test]
fn ticket_round_trips_within_ttl() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    for purpose in [PORTAL, ADMIN] {
        let ticket = sign_ticket(&SECRET, purpose, tenant, user, 1_000 + MFA_TICKET_TTL_SECS);
        assert_eq!(
            verify_ticket(&SECRET, purpose, tenant, &ticket, 1_000),
            Some(user)
        );
    }
}

#[test]
fn ticket_rejected_after_expiry() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, PORTAL, tenant, user, 1_000);
    // exp (1_000) is below now (1_001) = expired.
    assert_eq!(verify_ticket(&SECRET, PORTAL, tenant, &ticket, 1_001), None);
}

#[test]
fn ticket_rejected_for_other_tenant() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, PORTAL, tenant, user, 5_000);
    let other = Uuid::from_u128(99);
    assert_eq!(verify_ticket(&SECRET, PORTAL, other, &ticket, 1_000), None);
}

#[test]
fn ticket_rejected_with_tampered_signature() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, PORTAL, tenant, user, 5_000);
    // Rewrite one character of the signature.
    let mut bytes = ticket.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'a' { b'b' } else { b'a' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert_eq!(
        verify_ticket(&SECRET, PORTAL, tenant, &tampered, 1_000),
        None
    );
}

#[test]
fn ticket_rejected_with_wrong_secret() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let ticket = sign_ticket(&SECRET, PORTAL, tenant, user, 5_000);
    let other_secret = [9u8; 32];
    assert_eq!(
        verify_ticket(&other_secret, PORTAL, tenant, &ticket, 1_000),
        None
    );
}

/// A portal ticket does not open the admin console's second step, nor the other way round (task #1184).
#[test]
fn ticket_rejected_for_the_other_sign_in() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let portal = sign_ticket(&SECRET, PORTAL, tenant, user, 5_000);
    let admin = sign_ticket(&SECRET, ADMIN, tenant, user, 5_000);
    assert_eq!(verify_ticket(&SECRET, ADMIN, tenant, &portal, 1_000), None);
    assert_eq!(verify_ticket(&SECRET, PORTAL, tenant, &admin, 1_000), None);
}

/// The portal's tickets keep the text they were always signed over, so tickets issued just before a
/// deployment still verify after it.
#[test]
fn portal_ticket_signature_is_unchanged() {
    let tenant = Uuid::from_u128(1);
    let user = Uuid::from_u128(2);
    let mut mac = hmac_sha256(&SECRET);
    mac.update(format!("portal-mfa:{tenant}:{user}:5000").as_bytes());
    let legacy = format!(
        "{tenant}.{user}.5000.{}",
        hex::encode(mac.finalize().into_bytes())
    );
    assert_eq!(sign_ticket(&SECRET, PORTAL, tenant, user, 5_000), legacy);
}
