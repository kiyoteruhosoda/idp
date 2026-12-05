use super::*;
use crate::application::admin_request::AdminRequest;
use crate::application::audit::RequestContext;
use crate::domain::audit::AuditEvent;
use crate::domain::error::Result as DomainResult;
use crate::domain::repositories::AuditLogSink;
use crate::domain::tenant::{Tenant, TenantId};
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::user::User;
use crate::domain::values::{TenantStatus, UserStatus};
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, OffsetDateTime};

fn fixed_now() -> OffsetDateTime {
    datetime!(2026-07-06 12:00:00 UTC)
}

fn test_tenant() -> TenantId {
    // Each test must align the user and tenant passed to service(), so these are fixed values.
    TenantId::from(Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_0000_0001))
}

fn tenant_ctx() -> TenantContext {
    TenantContext::new(test_tenant())
}

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

/// A tenant repository that only answers `find_root`. root is [`test_tenant`] ——each test passes
/// this tenant as the requested tenant, so by default it is "an operation in the root tenant".
struct FakeTenants;

fn root_tenant() -> Tenant {
    Tenant {
        id: test_tenant(),
        parent_tenant_id: None,
        name: "root".to_string(),
        status: TenantStatus::Active,
        self_registration_enabled: false,
        email_login_enabled: false,
        created_at: fixed_now(),
        updated_at: fixed_now(),
    }
}

fn not_needed(method: &str) -> DomainError {
    DomainError::Repository(format!("{method} is not used by these tests"))
}

#[async_trait]
impl TenantRepository for FakeTenants {
    async fn create(&self, _t: &Tenant) -> DomainResult<()> {
        Err(not_needed("create"))
    }
    async fn find_by_id(&self, id: TenantId) -> DomainResult<Option<Tenant>> {
        Ok((id == test_tenant()).then(root_tenant))
    }
    async fn find_root(&self) -> DomainResult<Option<Tenant>> {
        Ok(Some(root_tenant()))
    }
    async fn list_children(&self, _parent_id: TenantId) -> DomainResult<Vec<Tenant>> {
        Ok(Vec::new())
    }
    async fn update(&self, _t: &Tenant) -> DomainResult<()> {
        Err(not_needed("update"))
    }
    async fn delete(&self, _id: TenantId) -> DomainResult<()> {
        Err(not_needed("delete"))
    }
}

/// A sink that only collects audit events (for verifying that grants/revocations are recorded).
#[derive(Default)]
struct CapturingSink {
    events: Mutex<Vec<AuditEvent>>,
}
#[async_trait]
impl AuditLogSink for CapturingSink {
    async fn record(&self, event: &AuditEvent) -> DomainResult<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

struct FakeUsers {
    user: Option<User>,
}
#[async_trait]
impl UserRepository for FakeUsers {
    /// These tests don't go through the login failure path (SEC13 verification is in login / mfa_login).
    async fn record_login_failure(
        &self,
        _id: Uuid,
        _lockout: crate::domain::authentication_policy::LockoutPolicy,
        _now: time::OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        unreachable!()
    }
    async fn create(&self, _u: &User) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(self.user.clone().filter(|u| u.id == id))
    }
    async fn find_by_sub(&self, _s: Uuid) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_email(&self, tenant_id: TenantId, email: &str) -> DomainResult<Option<User>> {
        Ok(self
            .user
            .clone()
            .filter(|u| u.tenant_id == tenant_id && u.email == email))
    }
    async fn find_by_username(
        &self,
        tenant_id: TenantId,
        username: &str,
    ) -> DomainResult<Option<User>> {
        Ok(self
            .user
            .clone()
            .filter(|u| u.tenant_id == tenant_id)
            .filter(|u| u.preferred_username.as_deref() == Some(username)))
    }
    async fn update_login_state(
        &self,
        _id: Uuid,
        _c: i32,
        _l: Option<OffsetDateTime>,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_password(
        &self,
        _id: Uuid,
        _expected: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        unreachable!()
    }
    async fn reset_password_forced(
        &self,
        _id: Uuid,
        _expected: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        unreachable!()
    }
    async fn update_status(&self, _id: Uuid, _status: UserStatus) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn mark_email_verified(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_language(&self, _id: Uuid, _language: Option<&str>) -> DomainResult<()> {
        unreachable!()
    }
}

/// A fake treating the given (tenant, user) pairs as ACTIVE members (others are non-members).
#[derive(Default)]
struct FakeMemberships {
    active: Mutex<Vec<(TenantId, Uuid)>>,
}
impl FakeMemberships {
    fn with_active(pairs: Vec<(TenantId, Uuid)>) -> Self {
        Self {
            active: Mutex::new(pairs),
        }
    }
}
#[async_trait]
impl TenantMembershipRepository for FakeMemberships {
    async fn update_status(
        &self,
        _t: TenantId,
        _u: Uuid,
        _s: crate::domain::values::MembershipStatus,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn create(&self, _m: &TenantMembership) -> DomainResult<()> {
        unreachable!()
    }
    async fn find(&self, _t: TenantId, _u: Uuid) -> DomainResult<Option<TenantMembership>> {
        unreachable!()
    }
    async fn is_active_member(&self, tenant_id: TenantId, user_id: Uuid) -> DomainResult<bool> {
        Ok(self
            .active
            .lock()
            .unwrap()
            .iter()
            .any(|(t, u)| *t == tenant_id && *u == user_id))
    }
    async fn find_by_invitation_token_hash(
        &self,
        _h: &str,
    ) -> DomainResult<Option<TenantMembership>> {
        unreachable!()
    }
    async fn activate(&self, _t: TenantId, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _t: TenantId, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

/// A fake that records grant/revoke calls and keeps the holding state.
#[derive(Default)]
struct FakePermissions {
    granted: Mutex<Vec<(TenantId, Uuid, String)>>,
    reject_unknown: bool,
}
#[async_trait]
impl UserPermissionRepository for FakePermissions {
    async fn list_scoped_codes_for_user(
        &self,
        user_id: Uuid,
    ) -> DomainResult<Vec<(TenantId, String)>> {
        Ok(self
            .granted
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, u, _)| *u == user_id)
            .map(|(t, _, c)| (*t, c.clone()))
            .collect())
    }
    async fn list_available_codes(&self) -> DomainResult<Vec<String>> {
        Ok(vec!["idp.tenant.admin".to_string()])
    }
    async fn list_codes_for_user(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
    ) -> DomainResult<Vec<String>> {
        Ok(self
            .granted
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, u, _)| *t == tenant_id && *u == user_id)
            .map(|(_, _, c)| c.clone())
            .collect())
    }
    async fn has_permission(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        code: &str,
    ) -> DomainResult<bool> {
        Ok(self
            .granted
            .lock()
            .unwrap()
            .iter()
            .any(|(t, u, c)| *t == tenant_id && *u == user_id && c == code))
    }
    async fn grant(
        &self,
        tenant_id: TenantId,
        user_id: Uuid,
        code: &str,
        _g: OffsetDateTime,
    ) -> DomainResult<()> {
        if self.reject_unknown {
            return Err(DomainError::InvalidValue(format!(
                "unknown permission code or user: {code}"
            )));
        }
        let mut g = self.granted.lock().unwrap();
        if !g
            .iter()
            .any(|(t, u, c)| *t == tenant_id && *u == user_id && c == code)
        {
            g.push((tenant_id, user_id, code.to_string()));
        }
        Ok(())
    }
    async fn revoke(&self, tenant_id: TenantId, user_id: Uuid, code: &str) -> DomainResult<()> {
        self.granted
            .lock()
            .unwrap()
            .retain(|(t, u, c)| !(*t == tenant_id && *u == user_id && c == code));
        Ok(())
    }
    async fn revoke_all_for_user_in_tenant(
        &self,
        _t: TenantId,
        _u: Uuid,
    ) -> DomainResult<Vec<String>> {
        unreachable!()
    }
}

fn test_user(id: Uuid) -> User {
    User {
        id,
        tenant_id: test_tenant(),
        sub: Uuid::new_v4(),
        email: "target@example.com".to_string(),
        email_verified: true,
        preferred_username: Some("target".to_string()),
        name: None,
        language: None,
        theme: None,
        password_hash: "x".to_string(),
        must_change_password: false,
        password_changed_at: None,
        status: UserStatus::Active,
        pending_setup: false,
        failed_login_count: 0,
        locked_until: None,
        created_at: fixed_now(),
        updated_at: fixed_now(),
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

fn service_with(
    user: Option<User>,
    memberships: Arc<FakeMemberships>,
    perms: Arc<FakePermissions>,
    sink: Arc<CapturingSink>,
) -> PermissionManagementService {
    let audit = Arc::new(AuditService::new(sink, Arc::new(FixedClock(fixed_now()))));
    PermissionManagementService::new(
        Arc::new(FakeUsers { user }),
        memberships,
        perms,
        Arc::new(FakeTenants),
        audit,
        Arc::new(FixedClock(fixed_now())),
    )
}

/// By default registers the target user as an ACTIVE member of its home tenant (the normal HOME case).
fn service(
    user: Option<User>,
    perms: Arc<FakePermissions>,
    sink: Arc<CapturingSink>,
) -> PermissionManagementService {
    let active = user
        .as_ref()
        .map(|u| vec![(u.tenant_id, u.id)])
        .unwrap_or_default();
    service_with(
        user,
        Arc::new(FakeMemberships::with_active(active)),
        perms,
        sink,
    )
}

#[tokio::test]
async fn grant_persists_and_audits() {
    let target = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let perms = Arc::new(FakePermissions::default());
    let sink = Arc::new(CapturingSink::default());
    let svc = service(Some(test_user(target)), perms.clone(), sink.clone());

    let codes = svc
        .grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(actor), &ctx()),
            target,
            "idp.tenant.admin",
        )
        .await
        .expect("grant ok");
    assert_eq!(codes, vec!["idp.tenant.admin".to_string()]);

    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, AuditEventType::UserPermissionGranted);
    assert_eq!(events[0].user_id, Some(actor));
    assert_eq!(events[0].tenant_id, Some(test_tenant()));
    assert!(events[0]
        .reason
        .as_deref()
        .unwrap()
        .contains("idp.tenant.admin"));
}

#[tokio::test]
async fn revoke_removes_and_audits() {
    let target = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let perms = Arc::new(FakePermissions::default());
    perms
        .granted
        .lock()
        .unwrap()
        .push((test_tenant(), target, "idp.tenant.admin".to_string()));
    let sink = Arc::new(CapturingSink::default());
    let svc = service(Some(test_user(target)), perms.clone(), sink.clone());

    let codes = svc
        .revoke(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(actor), &ctx()),
            target,
            "idp.tenant.admin",
        )
        .await
        .expect("revoke ok");
    assert!(codes.is_empty());

    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, AuditEventType::UserPermissionRevoked);
}

#[tokio::test]
async fn grant_rejects_empty_code() {
    let target = Uuid::new_v4();
    let svc = service(
        Some(test_user(target)),
        Arc::new(FakePermissions::default()),
        Arc::new(CapturingSink::default()),
    );
    assert!(matches!(
        svc.grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            target,
            "  "
        )
        .await,
        Err(PermissionManagementError::Validation(_))
    ));
}

#[tokio::test]
async fn grant_unknown_code_is_validation_error() {
    let target = Uuid::new_v4();
    let perms = Arc::new(FakePermissions {
        reject_unknown: true,
        ..Default::default()
    });
    let sink = Arc::new(CapturingSink::default());
    let svc = service(Some(test_user(target)), perms, sink.clone());

    assert!(matches!(
        svc.grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            target,
            "idp.unknown"
        )
        .await,
        Err(PermissionManagementError::Validation(_))
    ));
    // No audit event on failure.
    assert!(sink.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn find_user_by_identifier_resolves_email_and_username() {
    let target = Uuid::new_v4();
    let svc = service(
        Some(test_user(target)),
        Arc::new(FakePermissions::default()),
        Arc::new(CapturingSink::default()),
    );
    // Resolved by email if it contains `@`, otherwise by user name.
    let by_email = svc
        .find_user_by_identifier(tenant_ctx(), "target@example.com")
        .await
        .expect("lookup ok");
    assert_eq!(by_email.map(|u| u.id), Some(target));
    let by_username = svc
        .find_user_by_identifier(tenant_ctx(), "  target  ")
        .await
        .expect("lookup ok");
    assert_eq!(by_username.map(|u| u.id), Some(target));
    // Unknown identifiers and empty strings give None.
    assert!(svc
        .find_user_by_identifier(tenant_ctx(), "nobody@example.com")
        .await
        .expect("lookup ok")
        .is_none());
    assert!(svc
        .find_user_by_identifier(tenant_ctx(), "   ")
        .await
        .expect("lookup ok")
        .is_none());
    // Not resolved in another tenant's scope (tenant isolation).
    let other = TenantContext::new(TenantId::from(Uuid::now_v7()));
    assert!(svc
        .find_user_by_identifier(other, "target@example.com")
        .await
        .expect("lookup ok")
        .is_none());
}

#[tokio::test]
async fn available_codes_come_from_master() {
    let svc = service(
        None,
        Arc::new(FakePermissions::default()),
        Arc::new(CapturingSink::default()),
    );
    assert_eq!(
        svc.available_codes().await.expect("ok"),
        vec!["idp.tenant.admin".to_string()]
    );
}

#[tokio::test]
async fn get_user_returns_not_found_when_absent() {
    let svc = service(
        None,
        Arc::new(FakePermissions::default()),
        Arc::new(CapturingSink::default()),
    );
    assert!(matches!(
        svc.get_user(tenant_ctx(), Uuid::new_v4()).await,
        Err(PermissionManagementError::NotFound)
    ));
}

#[tokio::test]
async fn missing_target_user_is_not_found() {
    let svc = service(
        None,
        Arc::new(FakePermissions::default()),
        Arc::new(CapturingSink::default()),
    );
    assert!(matches!(
        svc.grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            Uuid::new_v4(),
            "idp.tenant.admin"
        )
        .await,
        Err(PermissionManagementError::NotFound)
    ));
    assert!(matches!(
        svc.list(tenant_ctx(), Uuid::new_v4()).await,
        Err(PermissionManagementError::NotFound)
    ));
}

/// `idp.system.admin` can only exist in the root scope (ADR-0009 §4). So in a non-root tenant it can't be granted
/// **even if the actor is a root system admin**.
///
/// Leaving this to the actor's holding check alone would make the root-scope lookup return true, pass the check,
/// and proceed to a DB CHECK constraint violation (500). The tenant check is placed before the actor check.
#[tokio::test]
async fn system_admin_cannot_be_granted_outside_the_root_tenant() {
    let target = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let child = TenantId::from(Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_0000_0002));
    let perms = Arc::new(FakePermissions::default());
    let sink = Arc::new(CapturingSink::default());
    // The actor holds idp.system.admin in the root scope.
    perms
        .granted
        .lock()
        .unwrap()
        .push((test_tenant(), actor, "idp.system.admin".to_string()));
    // The target is an ACTIVE member of a child tenant (`ensure_user_in_tenant` passes).
    let svc = service_with(
        Some(test_user(target)),
        Arc::new(FakeMemberships::with_active(vec![(child, target)])),
        perms,
        sink.clone(),
    );

    assert!(matches!(
        svc.grant(
            AdminRequest::new(TenantContext::new(child), &AdminActor::User(actor), &ctx()),
            target,
            "idp.system.admin"
        )
        .await,
        Err(PermissionManagementError::Forbidden(_))
    ));
    assert!(sink.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn system_admin_grant_requires_system_admin_actor() {
    let target = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let perms = Arc::new(FakePermissions::default());
    let sink = Arc::new(CapturingSink::default());
    let svc = service(Some(test_user(target)), perms.clone(), sink.clone());

    // The actor doesn't hold idp.system.admin -> Forbidden (ADR-0009 §4).
    assert!(matches!(
        svc.grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(actor), &ctx()),
            target,
            "idp.system.admin"
        )
        .await,
        Err(PermissionManagementError::Forbidden(_))
    ));
    assert!(sink.events.lock().unwrap().is_empty());

    // If the actor holds it, it can be granted.
    perms
        .granted
        .lock()
        .unwrap()
        .push((test_tenant(), actor, "idp.system.admin".to_string()));
    let codes = svc
        .grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(actor), &ctx()),
            target,
            "idp.system.admin",
        )
        .await
        .expect("grant ok");
    assert_eq!(codes, vec!["idp.system.admin".to_string()]);
}

/// Granting to targets without an ACTIVE membership in the tenant, such as INVITED (not yet accepted) guests, falls
/// to nonexistent (404) (ADR-0009 §4; prevents cross-tenant existence guessing).
#[tokio::test]
async fn grant_rejects_non_active_member() {
    let target = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let perms = Arc::new(FakePermissions::default());
    let sink = Arc::new(CapturingSink::default());
    // The user exists, but has no ACTIVE member registration in the requested tenant (INVITED equivalent).
    let svc = service_with(
        Some(test_user(target)),
        Arc::new(FakeMemberships::default()),
        perms.clone(),
        sink.clone(),
    );

    assert!(matches!(
        svc.grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(actor), &ctx()),
            target,
            "idp.tenant.admin"
        )
        .await,
        Err(PermissionManagementError::NotFound)
    ));
    // On failure, neither grant nor audit record happens.
    assert!(perms.granted.lock().unwrap().is_empty());
    assert!(sink.events.lock().unwrap().is_empty());
    // list/revoke are also 404.
    assert!(matches!(
        svc.list(tenant_ctx(), target).await,
        Err(PermissionManagementError::NotFound)
    ));
    assert!(matches!(
        svc.revoke(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(actor), &ctx()),
            target,
            "idp.tenant.admin"
        )
        .await,
        Err(PermissionManagementError::NotFound)
    ));
}

/// A user belonging to another tenant stays 404 unless they are an ACTIVE member of the requested tenant
/// (prevents guessing identifiers outside the tenant).
#[tokio::test]
async fn grant_rejects_user_from_other_tenant_without_membership() {
    let target = Uuid::new_v4();
    // The home tenant (HOME) is another tenant.
    let other_tenant = TenantId::from(Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_0000_00FF));
    let mut guest = test_user(target);
    guest.tenant_id = other_tenant;
    let svc = service_with(
        Some(guest),
        // No membership in the requested tenant (test_tenant).
        Arc::new(FakeMemberships::default()),
        Arc::new(FakePermissions::default()),
        Arc::new(CapturingSink::default()),
    );

    assert!(matches!(
        svc.grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            target,
            "idp.tenant.admin"
        )
        .await,
        Err(PermissionManagementError::NotFound)
    ));
}

/// Even a GUEST whose home is another tenant can be granted if they are an ACTIVE member of the requested tenant
/// (not distinguished by origin. ADR-0009 §4). The grant scope is the requested tenant.
#[tokio::test]
async fn grant_succeeds_for_active_guest_from_other_tenant() {
    let target = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let other_tenant = TenantId::from(Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_0000_00FF));
    let mut guest = test_user(target);
    guest.tenant_id = other_tenant;
    let perms = Arc::new(FakePermissions::default());
    let sink = Arc::new(CapturingSink::default());
    // Registered as an ACTIVE GUEST member of the requested tenant (test_tenant).
    let svc = service_with(
        Some(guest),
        Arc::new(FakeMemberships::with_active(vec![(test_tenant(), target)])),
        perms.clone(),
        sink.clone(),
    );

    let codes = svc
        .grant(
            AdminRequest::new(tenant_ctx(), &AdminActor::User(actor), &ctx()),
            target,
            "idp.tenant.admin",
        )
        .await
        .expect("grant ok");
    assert_eq!(codes, vec!["idp.tenant.admin".to_string()]);
    // The grant scope is the requested tenant (not the home tenant).
    assert_eq!(
        perms.granted.lock().unwrap().clone(),
        vec![(test_tenant(), target, "idp.tenant.admin".to_string())]
    );
}
