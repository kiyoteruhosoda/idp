//! E2E integration tests for the tenant creation and management API (MT11, ADR-0009 §4, §5, §6).
//!
//! Runs only when `TEST_DATABASE_URL` is set:
//!   TEST_DATABASE_URL='mysql://idp:idp@127.0.0.1:3306/idp' cargo test --test admin_tenants
//!
//! Guarantees checked (ADR-0009):
//! - Only `idp.system.admin` (granted to root by seed) can create tenants (§4). Without the permission, 403.
//! - On creation **the creator** becomes the new tenant's bootstrap admin: holds an ACTIVE GUEST membership
//!   scoped to the new tenant and `idp.tenant.admin` (§4). No initial admin user is
//!   generated automatically, and no plaintext password is returned.
//! - The creator can operate the new tenant's admin API (with their own SSO session).
//! - `idp.system.admin` does not exist in the new tenant's scope, so even the creator cannot create child tenants
//!   from there (§4; system.admin can exist only in root scope).

// Test code is outside the coding rules (tools/rules/check.py requires this exact list).
#![allow(
    clippy::too_many_lines,
    clippy::excessive_nesting,
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::struct_excessive_bools,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

mod support;

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Request, StatusCode};
use serde_json::json;
use sqlx::Row;
use support::{
    body_json, create_sso_session, exchange_admin_token, get as send_get, post as admin_post, send,
};

#[tokio::test]
async fn root_system_admin_creates_tenant_and_becomes_bootstrap_admin() {
    let Some(env) = support::setup("admin tenants").await else {
        return;
    };
    // Admin tokens are per tenant (`iss`/`aud` are the per-tenant issuer; ADR-0037). Exchange the same SSO
    // session for each tenant being operated on.
    let admin_sso = create_sso_session(&env.pool, &env.root_admin_id).await;
    let admin_tok = exchange_admin_token(&env.app, &env.root_tenant_id, &admin_sso).await;
    let tenants_uri = format!("/{}/admin/tenants", env.root_tenant_id);

    // Unauthenticated (no token) → 401.
    let res = send(
        &env.app,
        Request::builder()
            .method("POST")
            .uri(&tenants_uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "name": "Acme" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "no cookie -> 401");

    // Creation by system.admin → 201, returns the created tenant (no plaintext password).
    let res = send(
        &env.app,
        admin_post(&admin_tok, &tenants_uri, json!({ "name": "Acme Inc" })),
    )
    .await;
    assert_eq!(res.status(), StatusCode::CREATED, "create -> 201");
    let created = body_json(res).await;
    let new_tenant_id = created["id"].as_str().expect("tenant id").to_string();
    assert!(
        created.get("generated_password").is_none(),
        "no plaintext password is returned in the new flow"
    );
    assert!(
        created.get("admin_user_id").is_none(),
        "no separate admin user is minted"
    );
    assert_eq!(
        created["parent_tenant_id"].as_str(),
        Some(env.root_tenant_id.as_str())
    );

    // The new tenant exists as a child of root and is ACTIVE.
    let (parent, status): (Option<String>, String) =
        sqlx::query_as("SELECT parent_tenant_id, status FROM tenants WHERE id = ?")
            .bind(&new_tenant_id)
            .fetch_one(&env.pool)
            .await
            .expect("tenant row");
    assert_eq!(parent.as_deref(), Some(env.root_tenant_id.as_str()));
    assert_eq!(status, "ACTIVE");

    // The creator (root admin) has an ACTIVE GUEST membership in the new tenant.
    let (mtype, mstatus): (String, String) = sqlx::query_as(
        "SELECT membership_type, status FROM tenant_memberships WHERE tenant_id = ? AND user_id = ?",
    )
    .bind(&new_tenant_id)
    .bind(&env.root_admin_id)
    .fetch_one(&env.pool)
    .await
    .expect("bootstrap membership row");
    assert_eq!((mtype.as_str(), mstatus.as_str()), ("GUEST", "ACTIVE"));

    // The creator holds idp.tenant.admin scoped to the new tenant.
    let perm_count: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM user_permissions \
         WHERE user_id = ? AND permission_code = 'idp.tenant.admin' AND tenant_id = ?",
    )
    .bind(&env.root_admin_id)
    .bind(&new_tenant_id)
    .fetch_one(&env.pool)
    .await
    .expect("perm count")
    .get::<i64, _>("c");
    assert_eq!(
        perm_count, 1,
        "creator holds idp.tenant.admin for the new tenant"
    );

    // tenant.created is recorded in the audit log.
    let created_events: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM audit_log WHERE event_type = 'tenant.created' AND tenant_id = ?",
    )
    .bind(&new_tenant_id)
    .fetch_one(&env.pool)
    .await
    .expect("audit count")
    .get::<i64, _>("c");
    assert_eq!(created_events, 1, "tenant.created audit recorded");

    // The creator can operate the new tenant's admin API (bootstrap admin; re-exchange the same SSO session
    // for an admin token for the new tenant).
    let new_tenant_tok = exchange_admin_token(&env.app, &new_tenant_id, &admin_sso).await;
    let res = send(
        &env.app,
        send_get(&new_tenant_tok, &format!("/{new_tenant_id}/admin/members")),
    )
    .await;
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "creator can operate the new tenant as bootstrap admin"
    );

    // But idp.system.admin does not exist in the new tenant's scope, so child tenants cannot be created from there
    // (§4; system.admin can exist only in root scope).
    let res = send(
        &env.app,
        admin_post(
            &new_tenant_tok,
            &format!("/{new_tenant_id}/admin/tenants"),
            json!({ "name": "Sub" }),
        ),
    )
    .await;
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "tenant.admin cannot create tenants from a non-root scope (system.admin is root-scoped only)"
    );
}

/// Tenant provisioning unit of work (REF2): if it fails midway, **no tenant or membership row
/// remains** (everything rolled back in a single transaction). Makes the final permission grant step fail with a
/// code not in the `permissions` master and checks against a real DB that the two earlier INSERTs are rolled back.
#[tokio::test]
async fn provisioning_rolls_back_all_rows_when_a_step_fails() {
    use assay_api::domain::repositories::TenantProvisioningRepository;
    use assay_api::domain::tenant::{Tenant, TenantId};
    use assay_api::domain::tenant_membership::TenantMembership;
    use assay_api::domain::values::TenantStatus;
    use assay_api::infrastructure::repositories::tenant_provisioning::SqlxTenantProvisioningRepository;

    let Some(env) = support::setup("admin tenants rollback").await else {
        return;
    };
    let now = time::OffsetDateTime::now_utc();
    let parent = TenantId::from(uuid::Uuid::parse_str(&env.root_tenant_id).unwrap());
    let tenant = Tenant {
        id: TenantId::from(uuid::Uuid::now_v7()),
        parent_tenant_id: Some(parent),
        name: "Rollback Probe".to_string(),
        status: TenantStatus::Active,
        self_registration_enabled: false,
        email_login_enabled: false,
        created_at: now,
        updated_at: now,
    };
    // Membership making the creator (an existing root admin) the new tenant's bootstrap admin.
    let creator = uuid::Uuid::parse_str(&env.root_admin_id).unwrap();
    let membership = TenantMembership::new_active_guest(tenant.id, creator, now);

    let provisioning = SqlxTenantProvisioningRepository::new(env.pool.clone());
    let result = provisioning
        .provision(
            &tenant,
            &membership,
            "idp.no.such.permission", // code not in the permissions master → FK violation fails the final INSERT
            now,
        )
        .await;
    assert!(result.is_err(), "unknown permission code must fail");

    // Neither the tenant nor the membership inserted earlier remains (full rollback).
    let tenant_rows: i64 = sqlx::query("SELECT COUNT(*) AS c FROM tenants WHERE id = ?")
        .bind(tenant.id.as_uuid().to_string())
        .fetch_one(&env.pool)
        .await
        .expect("tenant count")
        .get::<i64, _>("c");
    assert_eq!(tenant_rows, 0, "tenant row rolled back");
    let membership_rows: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM tenant_memberships WHERE tenant_id = ? AND user_id = ?",
    )
    .bind(tenant.id.as_uuid().to_string())
    .bind(creator.to_string())
    .fetch_one(&env.pool)
    .await
    .expect("membership count")
    .get::<i64, _>("c");
    assert_eq!(membership_rows, 0, "membership row rolled back");
}
