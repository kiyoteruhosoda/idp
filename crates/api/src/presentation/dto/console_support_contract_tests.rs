use super::*;

/// The JSON the api returns and the JSON web builds from the `assay_contracts` types are **identical down to the keys**.
/// If a field is added on only one side, web's decoding fails or OpenAPI shows a shape different from reality.
fn assert_same_json(api: &impl Serialize, shared: &impl Serialize) {
    assert_eq!(
        serde_json::to_value(api).expect("serialize the api dto"),
        serde_json::to_value(shared).expect("serialize the shared contract"),
    );
}

#[test]
fn whoami_contract_matches_the_api_dto() {
    assert_same_json(
        &WhoamiResponse {
            user_id: "019f8ea8-f5dd-7fc7-ac15-a7d4337e4610".to_string(),
            name: Some("Admin".to_string()),
            preferred_username: None,
            tenant_name: Some("Corp".to_string()),
            permissions: vec!["idp.tenant.admin".to_string()],
        },
        &assay_contracts::admin::WhoamiResponse {
            user_id: "019f8ea8-f5dd-7fc7-ac15-a7d4337e4610".to_string(),
            name: Some("Admin".to_string()),
            preferred_username: None,
            tenant_name: Some("Corp".to_string()),
            permissions: vec!["idp.tenant.admin".to_string()],
        },
    );
}

#[test]
fn client_status_contract_matches_the_api_dto() {
    assert_same_json(
        &ClientStatusResponse {
            client_id: "cid".to_string(),
            app_name: "App".to_string(),
            status: "ACTIVE".to_string(),
            scopes: vec!["openid".to_string()],
            last_used_at: None,
        },
        &assay_contracts::admin::ClientStatusResponse {
            client_id: "cid".to_string(),
            app_name: "App".to_string(),
            status: "ACTIVE".to_string(),
            scopes: vec!["openid".to_string()],
            last_used_at: None,
        },
    );
}

#[test]
fn available_permissions_contract_matches_the_api_dto() {
    assert_same_json(
        &AvailablePermissionsResponse {
            codes: vec!["idp.users:read".to_string()],
        },
        &assay_contracts::admin::AvailablePermissionsResponse {
            codes: vec!["idp.users:read".to_string()],
        },
    );
}

#[test]
fn user_summary_contract_matches_the_api_dto() {
    assert_same_json(
        &UserSummaryResponse {
            id: "019f8ea8-f5dd-7fc7-ac15-a7d4337e4610".to_string(),
            sub: "sub-1".to_string(),
            email: "a@example.com".to_string(),
            email_verified: true,
            preferred_username: Some("alice".to_string()),
            name: None,
            status: "ACTIVE".to_string(),
        },
        &assay_contracts::admin::UserSummaryResponse {
            id: "019f8ea8-f5dd-7fc7-ac15-a7d4337e4610".to_string(),
            sub: "sub-1".to_string(),
            email: "a@example.com".to_string(),
            email_verified: true,
            preferred_username: Some("alice".to_string()),
            name: None,
            status: "ACTIVE".to_string(),
        },
    );
}
