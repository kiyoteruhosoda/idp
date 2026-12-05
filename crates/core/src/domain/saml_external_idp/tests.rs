
use super::*;
use crate::domain::saml_response::{
    build_signed_response_xml, generate_saml_id, SamlResponseInput, SamlSigner,
};
use time::macros::datetime;

/// A self-signed certificate for tests only and its key (PKCS#1 PEM). Real ones made with
/// `openssl req -x509`, **referenced from nowhere in production**. Signatures are made by the
/// IdP-side generator (`saml_response`) and checked by the SP-side verifier — this also
/// confirms that canonicalization matches between the two.
const TEST_KEY_PEM: &str = concat!(
    "-----BEGIN RSA PRIVATE KEY-----\n",
    "MIIEpAIBAAKCAQEAtNcidptZa/sP2KxNTbEXiEYxtt4F90gKhG3xx/uAcHlHUdmW\n",
    "AqDzM+oOBgOOGusX5FFBFXZZfZ0QkuK62zEryXs3UujdzdY7zOmbqX+i3nC0CoIe\n",
    "DpkE8ZnFhxQEg1dpTfgYkiJ40bLYv7/eDz6EqU6vQfCytsh78KlkzOsWsrKoqpjw\n",
    "YIA0brZ6kZ+WC6R+tgZL7vJW0goEOtQ33oOclvqPUgLrw7gio5Ojz9qMfVBhNmAt\n",
    "8bC1UoZaw8ZuRWm3HQKakXn9j6wLaXE+VwrzZ1qVwTKzipIiCTzxg8ko7WsgMu0z\n",
    "M2aNjBDztvqw6vvfNJu2O9Dw48vt7fognnr16QIDAQABAoIBAAJwGgdWTczOXCbU\n",
    "H9Cp0ALmy1nHQXZVcsrZPpavFcquX99DGyoa6FxtTdYX6y0CuVY7IDD9YPR4Dxaj\n",
    "1tgIoCn9rr+/4umY90Jqbc5JqbTs+QhhO61/s5jcNVT+WJc6sPE7pH0n2NAe5Jwl\n",
    "JoW3Fou/w04UxBwBtOYIKpM2oh4zk5QWXJs/crAvCFlixednlz8mM88jF+PK04gt\n",
    "K0zEbK5LIZEMpBFOz+XRUQ62gigTpZBj3YXCbOBM00AEiL5b/rIzBS3ULgMNCDG4\n",
    "fdeHGv2bxhhZdN/acNh63Yr05iZM1umbye0yvu80p0CydTfxBPGOl7e6OQ1SuuT+\n",
    "CZA/gQECgYEA247YUvx8kIW8BzGARMxJLwX94ZUfxa4u5wRTQ3wtaFHcd074R2zS\n",
    "kyoG5DwAE01IgJ/WwcG0HQ3SNsDkEM0yTtv90HC2gbK3YorT4FcNOZzNvCYGRN6R\n",
    "RBVYtHetg2YrKXRAMn8Qy9Gi9uvVf3DryLdvH1nRkFkiAZDpDmcvksECgYEA0tsn\n",
    "bBmtBYUX2fkUE+mXGihxB5ciYxoWIWnglMhpMsIOoeI9K6uvdhVgc6caZw2bUpi6\n",
    "/w7THsuG7JGBzOlxMpe89xWBB+TEMwKitaVQAuSNOcUHR1HxTrDliSj0pL8H+qvt\n",
    "m7pes2Y624PN2yiSgvsQHReeqYwH4uHLg22atSkCgYEA1Logardr0XNh7O5PQ1lT\n",
    "hxYdGFYuRJAxrW+JZReJv0uheo+vCzUrCZ9ssfJYeFsm5kj4AR827feYN6jI0Gag\n",
    "WbvYvf6XNi78c6PjCbgOfkWpKKUG6e9jfD3ahnB2U5vIMhAKq2Jl2bUyWl/Bqgq0\n",
    "yPLB3fRekadqxW2sAWKEu4ECgYEAzLRYxHj04fwBWOuY03Ae8xU6Dp1qk/26aHwK\n",
    "vUcH4nBFlmI28tO+B4zfU8hyOIQcPAbs3Dv/ONFszvTAqDgmXnCz0sk8uHYfCErR\n",
    "vjmcwQI0HVasJ1BlTfktDokFYX/YdkM97cb0s4RXNc/zJYZxHtoxHZ1VutKowVpm\n",
    "otTgsmkCgYBliNbW1c/M7blO4m1XeiGeiY1Pvx0S5UF4QBAK4J0GeyhrTs75hfJQ\n",
    "a6LZN9vdOyJgscruyMsLs+f4JyHdRy6+HRLeBAnKJXvJNe+hmWGG1usff1tQPDd6\n",
    "nkc33BX3Yu3ZV6agi/W7wdQOMQHaWNNlR4h76bNOXSF44fFlkh+6/Q==\n",
    "-----END RSA PRIVATE KEY-----\n"
);

const TEST_CERTIFICATE: &str = concat!(
    "MIIDEzCCAfugAwIBAgIUS/GBZGhWNXp2jDPH758Z9FfRuTcwDQYJKoZIhvcNAQELBQAwGDEWMBQGA1UEAww",
    "Nc2FtbC10ZXN0LWlkcDAgFw0yNjA4MTAxNzE0MzFaGA8yMTI2MDcxNzE3MTQzMVowGDEWMBQGA1UEAwwNc2",
    "FtbC10ZXN0LWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALTXInabWWv7D9isTU2xF4hGM",
    "bbeBfdICoRt8cf7gHB5R1HZlgKg8zPqDgYDjhrrF+RRQRV2WX2dEJLiutsxK8l7N1Lo3c3WO8zpm6l/ot5w",
    "tAqCHg6ZBPGZxYcUBINXaU34GJIieNGy2L+/3g8+hKlOr0HwsrbIe/CpZMzrFrKyqKqY8GCANG62epGflgu",
    "kfrYGS+7yVtIKBDrUN96DnJb6j1IC68O4IqOTo8/ajH1QYTZgLfGwtVKGWsPGbkVptx0CmpF5/Y+sC2lxPl",
    "cK82dalcEys4qSIgk88YPJKO1rIDLtMzNmjYwQ87b6sOr73zSbtjvQ8OPL7e36IJ569ekCAwEAAaNTMFEwH",
    "QYDVR0OBBYEFAT0eeOfZCtp1gyarcLEOGAQMoXQMB8GA1UdIwQYMBaAFAT0eeOfZCtp1gyarcLEOGAQMoXQ",
    "MA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAHZUr3nBbiOIyA0PShhu3+/PMTr33zEJOw8",
    "eJUb/7DkNdR4lLeBEFpMsNHRErQ/0cZ4DnTBrySDII7egjPF1fzyetqhDXk9vxP3Vr/zWLAT4O2cRuRXYbr",
    "zfeIETSHM321pfpDG4up95+prur3wQMHkEO2k/8/QDoo0/+VYl/9g27E+WRjnEVtWc+JV6VS3QKgCdFXyn/",
    "qvnp13+jU4lsXwADkSparze4ujzLH6H0lkN7sw1pn269DlmPMhR7tENNynNPK0s/pIk/qVPUD9XBcfnfLD5",
    "2lL4Z2nOgIDfG0JCaGV9BNrCl1wn62lzi3FmxRX8gztUNCqYo0WMlG1tDo8="
);

const IDP_ENTITY_ID: &str = "https://idp.corp.example.com/saml";
const SP_ENTITY_ID: &str = "https://idp.example.com/saml/sp";
const REQUEST_ID: &str = "_request-0123456789abcdef";

fn now() -> OffsetDateTime {
    datetime!(2026-08-10 12:00:00 UTC)
}

/// Builds a signed response with the IdP-side generator and returns it base64-encoded
/// (HTTP-POST binding form).
fn signed_response(in_response_to: Option<&str>, email: Option<&str>) -> String {
    let signer = SamlSigner::from_pem("RS256", TEST_KEY_PEM).expect("signer");
    let xml = build_signed_response_xml(
        &SamlResponseInput {
            response_id: &generate_saml_id(),
            assertion_id: &generate_saml_id(),
            issued_at: now(),
            idp_entity_id: IDP_ENTITY_ID,
            sp_entity_id: SP_ENTITY_ID,
            acs_url: "https://idp.example.com/t/external/corp/saml/acs",
            in_response_to,
            name_id: "external-subject-1",
            name_id_format: NAME_ID_FORMAT_UNSPECIFIED,
            authn_instant: now(),
            session_index: "_session-1",
            not_on_or_after: now() + Duration::minutes(5),
            email,
        },
        &signer,
    )
    .expect("build response");
    STANDARD.encode(xml)
}

fn verification<'a>(certificates: &'a [String]) -> ResponseVerification<'a> {
    ResponseVerification {
        expected_issuer: IDP_ENTITY_ID,
        sp_entity_id: SP_ENTITY_ID,
        expected_in_response_to: REQUEST_ID,
        certificates,
        now: now(),
    }
}

/// A real signed response (made by the IdP-side generator) verifies and its claims can be
/// extracted. That this passes also means the generator and verifier **agree on
/// canonicalization**.
#[test]
fn a_signed_response_round_trips_through_the_verifier() {
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    let response = signed_response(Some(REQUEST_ID), Some("user@example.com"));
    let assertion =
        consume_response(&response, &verification(&certificates)).expect("verify response");
    assert_eq!(assertion.issuer, IDP_ENTITY_ID);
    assert_eq!(assertion.name_id, "external-subject-1");
    assert_eq!(assertion.email.as_deref(), Some("user@example.com"));
    assert_eq!(assertion.in_response_to.as_deref(), Some(REQUEST_ID));
}

/// Changing even one byte makes it fail (the signature really works).
#[test]
fn a_tampered_assertion_is_rejected() {
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    let response = signed_response(Some(REQUEST_ID), Some("user@example.com"));
    let xml = String::from_utf8(STANDARD.decode(&response).unwrap()).unwrap();
    let tampered = xml.replace("external-subject-1", "external-subject-2");
    assert_ne!(tampered, xml, "the tampering did not take effect");
    let err = consume_response(&STANDARD.encode(tampered), &verification(&certificates))
        .expect_err("a tampered assertion must be rejected");
    assert!(format!("{err}").contains("digest"), "{err}");
}

/// A response signed with a different key fails (the certificate does not match).
#[test]
fn a_response_signed_by_another_key_is_rejected() {
    // A state where a different certificate (unrelated to this key) is configured instead of
    // the real one.
    let (other_private_pem, _) = crate::domain::jwt::generate_rsa_keypair().expect("keypair");
    let signer = SamlSigner::from_pem("RS256", &other_private_pem).expect("signer");
    let xml = build_signed_response_xml(
        &SamlResponseInput {
            response_id: &generate_saml_id(),
            assertion_id: &generate_saml_id(),
            issued_at: now(),
            idp_entity_id: IDP_ENTITY_ID,
            sp_entity_id: SP_ENTITY_ID,
            acs_url: "https://idp.example.com/t/external/corp/saml/acs",
            in_response_to: Some(REQUEST_ID),
            name_id: "external-subject-1",
            name_id_format: NAME_ID_FORMAT_UNSPECIFIED,
            authn_instant: now(),
            session_index: "_session-1",
            not_on_or_after: now() + Duration::minutes(5),
            email: None,
        },
        &signer,
    )
    .expect("build response");
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    assert!(
        consume_response(&STANDARD.encode(xml), &verification(&certificates)).is_err(),
        "a response signed by an unrelated key must be rejected"
    );
}

/// Unrequested responses (no `InResponseTo`) are not accepted. Accepting them would let an
/// attacker complete a login just by having the victim's browser POST an assertion the attacker
/// prepared.
#[test]
fn unsolicited_responses_are_rejected() {
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    let response = signed_response(None, None);
    let err = consume_response(&response, &verification(&certificates))
        .expect_err("unsolicited responses must be rejected");
    assert!(format!("{err}").contains("unsolicited"), "{err}");
}

/// A response to a different request cannot be reused.
#[test]
fn a_response_to_a_different_request_is_rejected() {
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    let response = signed_response(Some("_some-other-request"), None);
    let err = consume_response(&response, &verification(&certificates))
        .expect_err("a response to another request must be rejected");
    assert!(
        format!("{err}").contains("different authentication request"),
        "{err}"
    );
}

/// Expired assertions fail.
#[test]
fn an_expired_assertion_is_rejected() {
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    let response = signed_response(Some(REQUEST_ID), None);
    let mut verification = verification(&certificates);
    verification.now = now() + Duration::hours(1);
    let err = consume_response(&response, &verification)
        .expect_err("an expired assertion must be rejected");
    assert!(format!("{err}").contains("expired"), "{err}");
}

/// Assertions from an issuer other than the configured one fail (even if the certificate
/// matches).
#[test]
fn an_assertion_from_another_issuer_is_rejected() {
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    let response = signed_response(Some(REQUEST_ID), None);
    let mut verification = verification(&certificates);
    verification.expected_issuer = "https://attacker.example.com/saml";
    assert!(consume_response(&response, &verification).is_err());
}

/// Assertions not addressed to us (different `Audience`) fail.
#[test]
fn an_assertion_addressed_to_another_service_provider_is_rejected() {
    let certificates = vec![TEST_CERTIFICATE.to_string()];
    let response = signed_response(Some(REQUEST_ID), None);
    let mut verification = verification(&certificates);
    verification.sp_entity_id = "https://other.example.com/saml/sp";
    let err = consume_response(&response, &verification).expect_err("must be rejected");
    assert!(format!("{err}").contains("addressed"), "{err}");
}

/// The `AuthnRequest` is put on the destination with DEFLATE + base64 (HTTP-Redirect binding).
#[test]
fn the_authn_request_is_deflated_into_the_redirect_location() {
    let xml = build_authn_request_xml(&AuthnRequestInput {
        request_id: REQUEST_ID,
        issued_at: now(),
        sp_entity_id: SP_ENTITY_ID,
        acs_url: "https://idp.example.com/t/external/corp/saml/acs",
        sso_url: "https://idp.corp.example.com/sso",
        name_id_format: NAME_ID_FORMAT_UNSPECIFIED,
    });
    assert!(xml.contains(&format!(r#"ID="{REQUEST_ID}""#)), "{xml}");
    assert!(xml.contains(SP_ENTITY_ID), "{xml}");

    let location = redirect_binding_location("https://idp.corp.example.com/sso", &xml, "relay-1")
        .expect("location");
    assert!(location.starts_with("https://idp.corp.example.com/sso?SAMLRequest="));
    assert!(location.contains("&RelayState=relay%2D1"), "{location}");

    // The XML sent is in a form the receiver can inflate and read.
    let encoded = location
        .split("SAMLRequest=")
        .nth(1)
        .and_then(|v| v.split("&RelayState").next())
        .expect("SAMLRequest");
    let decoded = percent_encoding::percent_decode_str(encoded)
        .decode_utf8()
        .expect("percent decode");
    let restored =
        crate::domain::saml_authn_request::decode_redirect_binding(&decoded).expect("inflate");
    assert_eq!(restored, xml);
}
