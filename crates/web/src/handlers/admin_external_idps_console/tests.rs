
use super::*;

fn form(secret: &str) -> ExternalIdpForm {
    ExternalIdpForm {
        provider_code: "corp".into(),
        display_name: "Corp IdP".into(),
        protocol: "oidc".into(),
        issuer: "https://idp.example.com".into(),
        authorization_endpoint: "https://idp.example.com/authorize".into(),
        token_endpoint: "https://idp.example.com/token".into(),
        jwks_uri: "https://idp.example.com/jwks".into(),
        client_id: "abc".into(),
        client_secret: secret.into(),
        scope_profile: None,
        scope_email: Some("1".into()),
        scopes_extra: String::new(),
        saml_sso_url: String::new(),
        saml_certificates: String::new(),
        saml_name_id_format: String::new(),
        enabled: Some("1".into()),
        allow_auto_link: None,
        csrf_token: "t".into(),
    }
}

fn saml_form() -> ExternalIdpForm {
    ExternalIdpForm {
        protocol: "saml".into(),
        issuer: "urn:idp:corp".into(),
        saml_sso_url: "https://idp.example.com/sso".into(),
        saml_certificates: "MIIB\nAAAA==\n\nMIIC\nBBBB==".into(),
        saml_name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into(),
        ..form("")
    }
}

/// Checked scopes become an array. **`openid` is always included** — without receiving an ID Token from the
/// external IdP, `iss` + `sub` cannot be obtained and the very basis of identity disappears.
#[test]
fn openid_is_always_requested_and_checked_scopes_follow() {
    assert_eq!(selected_scopes(&form("")), vec!["openid", "email"]);
    let none = ExternalIdpForm {
        scope_email: None,
        ..form("")
    };
    assert_eq!(selected_scopes(&none), vec!["openid"]);
}

/// Scopes defined by the peer are received as free input (options are not closed to fixed values). **Duplicates are collapsed** —
/// requesting the same scope twice makes some peers reject the request itself.
#[test]
fn extra_scopes_are_appended_without_duplicating_the_checked_ones() {
    let extra = ExternalIdpForm {
        scope_profile: Some("1".into()),
        scopes_extra: "  groups openid profile User.Read ".into(),
        ..form("")
    };
    assert_eq!(
        selected_scopes(&extra),
        vec!["openid", "profile", "email", "groups", "User.Read"]
    );
}

/// Certificates are separated by **blank lines**. Separating by line would split one wrapped PEM body
/// into several certificates, none of which could be read.
#[test]
fn certificates_are_split_on_blank_lines_not_line_breaks() {
    assert_eq!(
        parse_certificates("MIIB\nAAAA==\n\nMIIC\nBBBB=="),
        vec!["MIIBAAAA==", "MIICBBBB=="]
    );
    assert_eq!(parse_certificates("MIIB\nAAAA=="), vec!["MIIBAAAA=="]);
    assert!(parse_certificates("  \n\n  ").is_empty());
}

/// **Browsers send `textarea` newlines as CRLF.** Searching for separators by string match on `"\n\n"`
/// finds no blank lines, joining everything into one base64 so that **none can be read**
/// (failing exactly during a certificate rollover, which needs multiple certificates).
#[test]
fn crlf_from_a_browser_still_separates_the_certificates() {
    assert_eq!(
        parse_certificates("MIIB\r\nAAAA==\r\n\r\nMIIC\r\nBBBB=="),
        vec!["MIIBAAAA==", "MIICBBBB=="]
    );
    // Blank separator lines containing whitespace are still treated as separators (it slips in when pasting).
    assert_eq!(
        parse_certificates("MIIB\r\nAAAA==\r\n \t\r\nMIIC\r\nBBBB=="),
        vec!["MIIBAAAA==", "MIICBBBB=="]
    );
}

/// Only **the chosen protocol's fields** are sent. Sending both would let the api build a half-baked setting,
/// and the mistake would not surface until login.
#[test]
fn only_the_selected_protocols_fields_are_sent() {
    let oidc = common_fields(&form(""));
    assert_eq!(oidc["protocol"], json!("oidc"));
    assert_eq!(
        oidc["authorization_endpoint"],
        json!("https://idp.example.com/authorize")
    );
    assert!(oidc.get("saml_sso_url").is_none());

    let saml = common_fields(&saml_form());
    assert_eq!(saml["protocol"], json!("saml"));
    assert_eq!(saml["saml_sso_url"], json!("https://idp.example.com/sso"));
    assert_eq!(
        saml["saml_certificates"],
        json!(["MIIBAAAA==", "MIICBBBB=="])
    );
    assert!(saml.get("authorization_endpoint").is_none());
    assert!(saml.get("scopes").is_none());
}

/// `protocol` is always sent even on update. Without it the api does not replace protocol-specific settings,
/// so omitting it silently ignores endpoint changes.
#[test]
fn the_protocol_is_always_sent_so_endpoint_edits_are_not_ignored() {
    assert_eq!(common_fields(&form("s3cret"))["protocol"], json!("oidc"));
    // Unknown values are not rounded to the default (rounding would register settings meant for SAML as OIDC).
    let unknown = ExternalIdpForm {
        protocol: "ws-fed".into(),
        ..form("")
    };
    assert_eq!(common_fields(&unknown)["protocol"], json!("ws-fed"));
    // Only an empty field falls back to the default (oidc).
    let blank = ExternalIdpForm {
        protocol: String::new(),
        ..form("")
    };
    assert_eq!(common_fields(&blank)["protocol"], json!("oidc"));
}

/// Unchecked checkboxes are not submitted. Send them as `false` (leaving them unspecified would make the api's
/// partial update read "do not change", so unchecking could not disable it).
#[test]
fn unchecked_boxes_are_sent_as_false_not_omitted() {
    let body = common_fields(&form(""));
    assert_eq!(body["enabled"], serde_json::json!(true));
    assert_eq!(body["allow_auto_link"], serde_json::json!(false));
}

/// The secret is not among the form's shared fields. Since an empty field when editing means "do not change",
/// the presence decision is left to the caller (always including it here would make empty mean delete).
#[test]
fn the_client_secret_is_never_part_of_the_common_fields() {
    assert!(common_fields(&form("s3cret"))
        .get("client_secret")
        .is_none());
    assert!(common_fields(&form("")).get("client_secret").is_none());
}
