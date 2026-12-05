use super::*;

/// The `assay_contracts::admin` DTO used by the admin console (web) and the one here (the api-side DTO that
/// appears in OpenAPI) **must be the same JSON**. If they diverge, saving from the admin screen breaks
/// (the api can't decode what web sent). Both are round-tripped through JSON to pin the shapes together.
#[test]
fn authentication_policy_contract_matches_the_api_dto() {
    let shared = assay_contracts::admin::AuthenticationPolicyUpsertRequest {
        policy_code: "office-hours".to_string(),
        policy_name: "Office hours".to_string(),
        priority: 10,
        enabled: true,
        effect: "require_specific_method".to_string(),
        effect_params: Some(assay_contracts::admin::RequiredMethodsPayload {
            methods: vec!["webauthn".to_string()],
            user_verification: true,
        }),
        application_ids: vec!["01990000-0000-7000-8000-000000000001".to_string()],
        user_ids: vec!["019f8ea8-f5dd-7fc7-ac15-a7d4337e4610".to_string()],
        ip_cidrs: vec!["10.0.0.0/8".to_string()],
        time_windows: vec![assay_contracts::admin::TimeWindowPayload {
            days: vec![1, 2, 3, 4, 5],
            start_minute: 540,
            end_minute: 1080,
            utc_offset_minutes: 540,
        }],
        requested_acr: vec!["urn:example:high".to_string()],
    };
    let json = serde_json::to_value(&shared).expect("serialize the shared contract");
    let api: AuthenticationPolicyUpsertRequest =
        serde_json::from_value(json).expect("the api must accept what web sends");

    assert_eq!(api.policy_code, shared.policy_code);
    assert_eq!(api.priority, shared.priority);
    assert_eq!(api.enabled, shared.enabled);
    assert_eq!(api.effect, shared.effect);
    let params = api.effect_params.expect("effect_params must survive");
    assert_eq!(params.methods, vec!["webauthn".to_string()]);
    assert!(params.user_verification);
    assert_eq!(api.application_ids, shared.application_ids);
    assert_eq!(api.user_ids, shared.user_ids);
    assert_eq!(api.ip_cidrs, shared.ip_cidrs);
    assert_eq!(api.requested_acr, shared.requested_acr);
    assert_eq!(api.time_windows.len(), 1);
    assert_eq!(api.time_windows[0].days, vec![1, 2, 3, 4, 5]);
    assert_eq!(api.time_windows[0].start_minute, 540);
    assert_eq!(api.time_windows[0].end_minute, 1080);
    assert_eq!(api.time_windows[0].utc_offset_minutes, 540);
}

/// The method checkboxes the admin console draws must be **exactly the stored values** of the api's
/// `AuthenticationMethod` (so a chosen method is never rejected by the api).
#[test]
fn authentication_method_codes_match_the_contract() {
    use crate::domain::values::AuthenticationMethod;

    let expected = [
        AuthenticationMethod::Password,
        AuthenticationMethod::Totp,
        AuthenticationMethod::WebAuthn,
        AuthenticationMethod::RecoveryCode,
        AuthenticationMethod::EmailOtp,
        AuthenticationMethod::SmsOtp,
        AuthenticationMethod::ExternalIdp,
    ]
    .map(|m| m.as_str())
    .to_vec();
    assert_eq!(
        assay_contracts::admin::AUTHENTICATION_METHOD_CODES.to_vec(),
        expected
    );
    // Each code listed can actually be parsed (detects misspellings).
    for code in assay_contracts::admin::AUTHENTICATION_METHOD_CODES {
        assert!(
            AuthenticationMethod::parse(code).is_ok(),
            "unknown method code in the contract: {code}"
        );
    }
}

/// The login identifier type dropdown the admin console draws must be **exactly the stored values** of the api's
/// `LoginIdentifierType` (AP16; so a chosen type is never rejected by the api).
#[test]
fn login_identifier_type_codes_match_the_contract() {
    use crate::domain::login_identifier::LoginIdentifierType;

    let expected = [
        LoginIdentifierType::Username,
        LoginIdentifierType::Email,
        LoginIdentifierType::PhoneNumber,
        LoginIdentifierType::EmployeeNumber,
    ]
    .map(|t| t.as_str())
    .to_vec();
    assert_eq!(
        assay_contracts::admin::LOGIN_IDENTIFIER_TYPE_CODES.to_vec(),
        expected
    );
    for code in assay_contracts::admin::LOGIN_IDENTIFIER_TYPE_CODES {
        assert!(
            LoginIdentifierType::parse(code).is_ok(),
            "unknown login identifier type code in the contract: {code}"
        );
    }
}
