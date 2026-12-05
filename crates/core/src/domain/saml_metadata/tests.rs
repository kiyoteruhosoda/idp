
use super::*;

const IDP_METADATA: &str = r#"<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                     entityID="https://idp.example.test/metadata">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>
            MIIBsigningCERTdata==
          </ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIBencryptONLY==</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                            Location="https://idp.example.test/sso/post"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                            Location="https://idp.example.test/sso/redirect"/>
  </md:IDPSSODescriptor>
  <md:Organization>
    <md:OrganizationDisplayName xml:lang="en">Example IdP</md:OrganizationDisplayName>
  </md:Organization>
</md:EntityDescriptor>"#;

#[test]
fn rejects_malformed_xml() {
    assert!(parse_sp_metadata("<EntityDescriptor><oops").is_err());
}

const SP_METADATA: &str = r#"<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                     entityID="https://sp.example.test/saml/metadata">
  <md:SPSSODescriptor AuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>
        MIIBspCERTdata==
      </ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                                 Location="https://sp.example.test/acs/redirect" index="1"/>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                                 Location="https://sp.example.test/acs/post" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
  <md:Organization>
    <md:OrganizationDisplayName xml:lang="en">Example SP</md:OrganizationDisplayName>
  </md:Organization>
</md:EntityDescriptor>"#;

#[test]
fn parses_sp_entity_acs_cert_and_prefers_post_binding() {
    let parsed = parse_sp_metadata(SP_METADATA).expect("parse");
    assert_eq!(parsed.entity_id, "https://sp.example.test/saml/metadata");
    // ACS prefers POST.
    assert_eq!(parsed.acs_url, "https://sp.example.test/acs/post");
    assert_eq!(parsed.x509_certificate, "MIIBspCERTdata==");
    assert_eq!(
        parsed.name_id_format.as_deref(),
        Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    );
    assert_eq!(parsed.display_name.as_deref(), Some("Example SP"));
}

#[test]
fn sp_metadata_without_acs_is_rejected() {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:sp">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>
</EntityDescriptor>"#;
    assert!(parse_sp_metadata(xml).is_err());
}

#[test]
fn sp_metadata_does_not_pick_idp_sso_service() {
    // Trying to import IdP metadata (SSO only, no ACS) as an SP fails.
    assert!(parse_sp_metadata(IDP_METADATA).is_err());
}

/// entityID, SSO URL, and signing certificates can be imported from external IdP metadata. The
/// SSO URL prefers HTTP-Redirect (because `AuthnRequest` is sent with the Redirect binding).
#[test]
fn parses_idp_entity_sso_and_signing_certificate() {
    let parsed = parse_idp_metadata(IDP_METADATA).expect("parse");
    assert_eq!(parsed.entity_id, "https://idp.example.test/metadata");
    assert_eq!(parsed.sso_url, "https://idp.example.test/sso/redirect");
    // Encryption certificates are not used for signature verification, so they are not mixed
    // in.
    assert_eq!(parsed.certificates, vec!["MIIBsigningCERTdata=="]);
    assert_eq!(parsed.display_name.as_deref(), Some("Example IdP"));
}

/// Metadata during a certificate rollover lists two signing certificates. If **both** cannot be
/// imported, logins stop the moment it switches.
#[test]
fn keeps_every_signing_certificate_for_rotation() {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
                                       xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                                       entityID="urn:idp">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>CURRENT==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>NEXT==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    let parsed = parse_idp_metadata(xml).expect("parse");
    assert_eq!(parsed.certificates, vec!["CURRENT==", "NEXT=="]);
}

/// A `KeyDescriptor` without `use` means usable for both signing and encryption, so it is
/// returned **alongside the signing ones**. Dropping it just because an explicit signing one
/// exists would stop logins the moment the other side signs with the `use`-less key during a
/// rollover. Only `use="encryption"` is excluded.
#[test]
fn keeps_certificates_without_a_use_attribute_alongside_signing_ones() {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
                                       xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                                       entityID="urn:idp">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>SIGNING==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>ANY==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>ENCRYPTION==</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    let parsed = parse_idp_metadata(xml).expect("parse");
    assert_eq!(parsed.certificates, vec!["SIGNING==", "ANY=="]);
    assert_eq!(parsed.sso_url, "https://idp.test/sso");
}

/// **Only SSO with the HTTP-Redirect binding is imported.** Login always starts by sending the
/// `AuthnRequest` with HTTP-Redirect, so importing URLs of other bindings would allow a
/// configuration where "registration succeeds, but every login sends in a form the other side
/// does not accept". It is dropped at import time.
#[test]
fn only_the_http_redirect_sso_endpoint_is_imported() {
    let with_both = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:idp">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/sso/post"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso/redirect"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    assert_eq!(
        parse_idp_metadata(with_both).expect("parse").sso_url,
        "https://idp.test/sso/redirect"
    );

    // Metadata with only POST, or only unsendable bindings like SOAP, is not imported.
    for unusable in [
        r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.test/sso"/>"#,
        r#"<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.test/soap"/>"#,
    ] {
        let xml = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:idp">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{unusable}</IDPSSODescriptor>
</EntityDescriptor>"#
        );
        assert!(
            parse_idp_metadata(&xml).is_err(),
            "a binding the login flow cannot send must not be imported: {unusable}"
        );
    }
}

/// **Never confuse the direction.** Trying to import SP metadata as an external IdP fails
/// (there is no `IDPSSODescriptor`). Letting it through would hide the mistake until login
/// time.
#[test]
fn idp_metadata_does_not_accept_an_sp_descriptor() {
    assert!(parse_idp_metadata(SP_METADATA).is_err());
}

#[test]
fn idp_metadata_without_entity_id_is_rejected() {
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    assert!(parse_idp_metadata(xml).is_err());
}

#[test]
fn build_idp_metadata_contains_idp_descriptor_sso_and_signing_key() {
    let key = IdpSigningKey::Rsa {
        modulus_b64: "AQABmodulus==".to_string(),
        exponent_b64: "AQAB".to_string(),
    };
    let xml = build_idp_metadata_xml(
        "https://idp.example.com/tenant-1",
        "https://idp.example.com/tenant-1/saml/sso?x=1&y=2",
        std::slice::from_ref(&key),
    );
    assert!(xml.contains(r#"entityID="https://idp.example.com/tenant-1""#));
    // It is IdP metadata (IDPSSODescriptor), not SP metadata.
    assert!(xml.contains("IDPSSODescriptor"));
    assert!(!xml.contains("SPSSODescriptor"));
    assert!(xml.contains("<md:SingleSignOnService"));
    assert!(!xml.contains("AssertionConsumerService"));
    // The signing key is embedded as RSAKeyValue.
    assert!(xml.contains(r#"<md:KeyDescriptor use="signing">"#));
    assert!(xml.contains("<ds:Modulus>AQABmodulus==</ds:Modulus>"));
    assert!(xml.contains("<ds:Exponent>AQAB</ds:Exponent>"));
    // The `&` in the query is escaped as an attribute value.
    assert!(xml.contains("saml/sso?x=1&amp;y=2"));
    // The generated XML is re-parsable (well-formed).
    let mut reader = Reader::from_str(&xml);
    while !matches!(reader.read_event().expect("well-formed"), Event::Eof) {}
}

#[test]
fn build_idp_metadata_embeds_ec_key_as_eckeyvalue() {
    let key = IdpSigningKey::Ec {
        named_curve_uri: "urn:oid:1.2.840.10045.3.1.7".to_string(),
        public_key_b64: "BParbitraryPoint==".to_string(),
    };
    let xml = build_idp_metadata_xml(
        "urn:idp",
        "https://idp.test/sso",
        std::slice::from_ref(&key),
    );
    assert!(xml.contains(r#"<md:KeyDescriptor use="signing">"#));
    // XMLDSIG 1.1 places it at `ds:KeyValue/ds11:ECKeyValue`. Unless wrapped in `ds:KeyValue`
    // like the RSA side, SPs that look only under `KeyInfo/KeyValue` cannot pick up EC keys.
    assert!(xml.contains("<ds:KeyValue>"));
    assert!(xml.contains("<ds11:ECKeyValue"));
    assert!(
        xml.contains(r#"<ds11:NamedCurve URI="urn:oid:1.2.840.10045.3.1.7"></ds11:NamedCurve>"#)
    );
    assert!(xml.contains("<ds11:PublicKey>BParbitraryPoint==</ds11:PublicKey>"));
    assert!(!xml.contains("RSAKeyValue"));
    let mut reader = Reader::from_str(&xml);
    while !matches!(reader.read_event().expect("well-formed"), Event::Eof) {}
}

#[test]
fn build_idp_metadata_omits_key_descriptor_when_no_signing_key() {
    let xml = build_idp_metadata_xml("urn:idp", "https://idp.test/sso", &[]);
    assert!(xml.contains("IDPSSODescriptor"));
    assert!(!xml.contains("KeyDescriptor"));
    let mut reader = Reader::from_str(&xml);
    while !matches!(reader.read_event().expect("well-formed"), Event::Eof) {}
}

/// Lists all published keys (ADR-0039 / T33).
///
/// Emitting only one would swap the certificate SPs see the moment signing switches, failing
/// verification until re-import. This is the core that removes, on the SAML side too, the
/// discontinuity ADR-0039 removed on the JWKS side.
#[test]
fn build_idp_metadata_lists_every_published_key_in_order() {
    let signing = IdpSigningKey::Rsa {
        modulus_b64: "AAAAsigning==".to_string(),
        exponent_b64: "AQAB".to_string(),
    };
    let successor = IdpSigningKey::Rsa {
        modulus_b64: "BBBBsuccessor==".to_string(),
        exponent_b64: "AQAB".to_string(),
    };
    let xml = build_idp_metadata_xml("urn:idp", "https://idp.test/sso", &[signing, successor]);

    assert_eq!(
        xml.matches(r#"<md:KeyDescriptor use="signing">"#).count(),
        2
    );
    // Listed in the given order as is (some SPs read only the first KeyDescriptor, so
    // "signing key first" is the caller's responsibility; no reordering here).
    let first = xml.find("AAAAsigning==").expect("signing key present");
    let second = xml.find("BBBBsuccessor==").expect("successor present");
    assert!(first < second, "the given order should be preserved: {xml}");

    let mut reader = Reader::from_str(&xml);
    while !matches!(reader.read_event().expect("well-formed"), Event::Eof) {}
}
