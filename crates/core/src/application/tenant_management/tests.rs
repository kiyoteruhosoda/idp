use super::*;
use crate::application::admin_request::AdminRequest;
use crate::domain::audit::AuditEvent;
use crate::domain::error::Result as DomainResult;
use crate::domain::repositories::AuditLogSink;
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::values::{MembershipStatus, MembershipType};
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, OffsetDateTime};

fn now() -> OffsetDateTime {
    datetime!(2026-07-11 12:00:00 UTC)
}

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

struct SeqIds(Mutex<u128>);
impl IdGenerator for SeqIds {
    fn new_id(&self) -> Uuid {
        let mut n = self.0.lock().unwrap();
        *n += 1;
        Uuid::from_u128(*n)
    }
}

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

#[derive(Default)]
struct FakeTenants {
    rows: Mutex<Vec<Tenant>>,
}
#[async_trait]
impl TenantRepository for FakeTenants {
    async fn create(&self, t: &Tenant) -> DomainResult<()> {
        self.rows.lock().unwrap().push(t.clone());
        Ok(())
    }
    async fn find_by_id(&self, id: TenantId) -> DomainResult<Option<Tenant>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.id == id)
            .cloned())
    }
    async fn find_root(&self) -> DomainResult<Option<Tenant>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|t| t.is_root())
            .cloned())
    }
    async fn list_children(&self, parent: TenantId) -> DomainResult<Vec<Tenant>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|t| t.parent_tenant_id == Some(parent))
            .cloned()
            .collect())
    }
    async fn update(&self, t: &Tenant) -> DomainResult<()> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.iter_mut().find(|r| r.id == t.id) {
            *row = t.clone();
        }
        Ok(())
    }
    async fn delete(&self, id: TenantId) -> DomainResult<()> {
        self.rows.lock().unwrap().retain(|t| t.id != id);
        Ok(())
    }
}

/// Fake of the tenant provisioning unit of work. On success records all rows "together" (mimicking atomicity);
/// with `fail = true` it fails without writing anything (equivalent to a mid-way failure = full rollback).
/// A tenant without domains (default implementation as is). Existing tests do not go through the domain path.
struct NoTenantDomains;

#[async_trait]
impl crate::domain::repositories::TenantDomainRepository for NoTenantDomains {}

struct FakeProvisioning {
    tenants: Arc<FakeTenants>,
    memberships: Mutex<Vec<TenantMembership>>,
    granted: Mutex<Vec<(TenantId, Uuid, String)>>,
    fail: bool,
}
#[async_trait]
impl TenantProvisioningRepository for FakeProvisioning {
    async fn provision(
        &self,
        tenant: &Tenant,
        admin_membership: &TenantMembership,
        admin_permission_code: &str,
        _granted_at: OffsetDateTime,
    ) -> DomainResult<()> {
        if self.fail {
            return Err(DomainError::Repository(
                "simulated provisioning failure".to_string(),
            ));
        }
        self.tenants.rows.lock().unwrap().push(tenant.clone());
        self.memberships
            .lock()
            .unwrap()
            .push(admin_membership.clone());
        self.granted.lock().unwrap().push((
            admin_membership.tenant_id,
            admin_membership.user_id,
            admin_permission_code.to_string(),
        ));
        Ok(())
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

struct Harness {
    svc: TenantManagementService,
    tenants: Arc<FakeTenants>,
    provisioning: Arc<FakeProvisioning>,
    sink: Arc<CapturingSink>,
}

fn harness() -> Harness {
    harness_with(false)
}

fn harness_with(fail_provision: bool) -> Harness {
    let sink = Arc::new(CapturingSink::default());
    let audit = Arc::new(AuditService::new(sink.clone(), Arc::new(FixedClock(now()))));
    let tenants = Arc::new(FakeTenants::default());
    let provisioning = Arc::new(FakeProvisioning {
        tenants: tenants.clone(),
        memberships: Mutex::new(Vec::new()),
        granted: Mutex::new(Vec::new()),
        fail: fail_provision,
    });
    let svc = TenantManagementService::new(
        tenants.clone(),
        Arc::new(NoTenantDomains),
        provisioning.clone(),
        audit,
        Arc::new(FixedClock(now())),
        Arc::new(SeqIds(Mutex::new(0))),
    );
    Harness {
        svc,
        tenants,
        provisioning,
        sink,
    }
}

fn root() -> TenantContext {
    // Represents the creating tenant as root (not used for the parent match).
    TenantContext::new(TenantId::from(Uuid::from_u128(0xAAAA)))
}

#[tokio::test]
async fn create_tenant_adds_creator_as_bootstrap_guest_admin() {
    let h = harness();
    let actor = Uuid::new_v4();
    let tenant = h
        .svc
        .create_tenant(
            AdminRequest::new(root(), &AdminActor::User(actor), &ctx()),
            CreateTenantCommand {
                name: "  Acme  ".to_string(),
            },
        )
        .await
        .expect("created");

    assert_eq!(tenant.name, "Acme");
    assert_eq!(tenant.parent_tenant_id, Some(root().tenant_id()));
    // idp.tenant.admin scoped to the new tenant is granted to the creator.
    let granted = h.provisioning.granted.lock().unwrap().clone();
    assert_eq!(
        granted,
        vec![(tenant.id, actor, "idp.tenant.admin".to_string())]
    );
    // The creator's ACTIVE GUEST membership is included in the same unit of work.
    let memberships = h.provisioning.memberships.lock().unwrap();
    assert_eq!(memberships.len(), 1);
    assert_eq!(memberships[0].membership_type, MembershipType::Guest);
    assert_eq!(memberships[0].status, MembershipStatus::Active);
    assert_eq!(memberships[0].tenant_id, tenant.id);
    assert_eq!(memberships[0].user_id, actor);
    // tenant.created is recorded in the audit, and no initial admin user is created (no user.created).
    let events = h.sink.events.lock().unwrap();
    assert!(events
        .iter()
        .any(|e| e.event_type == AuditEventType::TenantCreated));
    assert!(events
        .iter()
        .all(|e| e.event_type != AuditEventType::UserCreated));
}

#[tokio::test]
async fn provision_failure_leaves_no_tenant_and_no_success_audit() {
    let h = harness_with(true);
    let result = h
        .svc
        .create_tenant(
            AdminRequest::new(root(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            CreateTenantCommand {
                name: "Acme".to_string(),
            },
        )
        .await;
    assert!(matches!(result, Err(TenantManagementError::Internal(_))));
    // If the unit of work fails, no tenant, membership or permission remains.
    assert!(h.tenants.rows.lock().unwrap().is_empty());
    assert!(h.provisioning.memberships.lock().unwrap().is_empty());
    assert!(h.provisioning.granted.lock().unwrap().is_empty());
    // The success audit (tenant.created) is not recorded either.
    assert!(h.sink.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn create_tenant_rejects_empty_name() {
    let h = harness();
    assert!(matches!(
        h.svc
            .create_tenant(
                AdminRequest::new(root(), &AdminActor::User(Uuid::new_v4()), &ctx()),
                CreateTenantCommand {
                    name: "   ".to_string(),
                }
            )
            .await,
        Err(TenantManagementError::Validation(_))
    ));
}

#[tokio::test]
async fn get_update_delete_scope_to_direct_children() {
    let h = harness();
    let created = h
        .svc
        .create_tenant(
            AdminRequest::new(root(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            CreateTenantCommand {
                name: "Child".to_string(),
            },
        )
        .await
        .unwrap();
    let child_id = created.id;

    // Not visible from another tenant (NotFound).
    let other = TenantContext::new(TenantId::from(Uuid::from_u128(0xBBBB)));
    assert!(matches!(
        h.svc.get_child(other, child_id).await,
        Err(TenantManagementError::NotFound)
    ));

    // A direct child can be fetched.
    assert_eq!(
        h.svc.get_child(root(), child_id).await.unwrap().id,
        child_id
    );

    // Update (display name, status).
    let updated = h
        .svc
        .update_tenant(
            AdminRequest::new(root(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            child_id,
            UpdateTenantCommand {
                name: Some("Renamed".to_string()),
                status: Some(TenantStatus::Disabled),
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "Renamed");
    assert_eq!(updated.status, TenantStatus::Disabled);

    // Can be deleted (the fake does not check children/users, but list_children is empty).
    h.svc
        .delete_tenant(
            AdminRequest::new(root(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            child_id,
        )
        .await
        .expect("deleted");
    assert!(h
        .tenants
        .rows
        .lock()
        .unwrap()
        .iter()
        .all(|t| t.id != child_id));
}

#[tokio::test]
async fn delete_rejects_tenant_with_children() {
    let h = harness();
    let parent = h
        .svc
        .create_tenant(
            AdminRequest::new(root(), &AdminActor::User(Uuid::new_v4()), &ctx()),
            CreateTenantCommand {
                name: "Parent".to_string(),
            },
        )
        .await
        .unwrap();
    // Create a grandchild under parent (with parent as requesting).
    h.svc
        .create_tenant(
            AdminRequest::new(
                TenantContext::new(parent.id),
                &AdminActor::User(Uuid::new_v4()),
                &ctx(),
            ),
            CreateTenantCommand {
                name: "Grandchild".to_string(),
            },
        )
        .await
        .unwrap();

    assert!(matches!(
        h.svc
            .delete_tenant(
                AdminRequest::new(root(), &AdminActor::User(Uuid::new_v4()), &ctx()),
                parent.id
            )
            .await,
        Err(TenantManagementError::Conflict(_))
    ));
}
