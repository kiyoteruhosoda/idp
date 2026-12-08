use super::test_support::NoApplications;
use super::*;
use crate::application::tenant_settings::testing::{
    tenant_settings as settings_fixture, tenant_settings_with_global,
};
use crate::domain::account::AccountRef;
use crate::domain::application::{
    ApplicationAssignment, ApplicationBinding, AssignedServiceAccount, AssignedUser, BindingTarget,
};
use crate::domain::audit::AuditEvent;
use crate::domain::clock::Clock;
use crate::domain::effective_tenant_settings::APPLICATION_ASSIGNMENT_ENFORCEMENT;
use crate::domain::error::Result;
use crate::domain::repositories::AuditLogSink;
use crate::domain::values::{ApplicationStatus, AssignmentMode};
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, OffsetDateTime};

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        datetime!(2026-09-15 00:00:00 UTC)
    }
}

#[derive(Default)]
struct RecordingSink {
    events: Mutex<Vec<AuditEvent>>,
}

#[async_trait]
impl AuditLogSink for RecordingSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

/// A repository holding a single "individual" app with no assignments.
struct OneIndividualApplication {
    application: Application,
    assigned: bool,
}

#[async_trait]
impl ApplicationRepository for OneIndividualApplication {
    async fn create(&self, _application: &Application) -> Result<()> {
        Ok(())
    }
    async fn find_by_id(&self, _tenant_id: TenantId, _id: Uuid) -> Result<Option<Application>> {
        Ok(Some(self.application.clone()))
    }
    async fn find_by_oidc_client_id(
        &self,
        _tenant_id: TenantId,
        _client_id: &str,
    ) -> Result<Option<Application>> {
        Ok(Some(self.application.clone()))
    }
    async fn find_by_saml_entity_id(
        &self,
        _tenant_id: TenantId,
        _entity_id: &str,
    ) -> Result<Option<Application>> {
        Ok(None)
    }
    async fn find_by_binding_target(
        &self,
        _tenant_id: TenantId,
        _target: BindingTarget,
    ) -> Result<Option<Application>> {
        Ok(None)
    }
    async fn list(&self, _tenant_id: TenantId) -> Result<Vec<Application>> {
        Ok(vec![self.application.clone()])
    }
    async fn update(
        &self,
        _tenant_id: TenantId,
        _id: Uuid,
        _display_name: &str,
        _status: ApplicationStatus,
        _assignment_mode: AssignmentMode,
        _updated_at: OffsetDateTime,
    ) -> Result<bool> {
        Ok(true)
    }
    async fn set_registered_device_required(
        &self,
        _tenant_id: TenantId,
        _id: Uuid,
        _required: bool,
        _updated_at: OffsetDateTime,
    ) -> Result<bool> {
        Ok(false)
    }
    async fn delete(&self, _tenant_id: TenantId, _id: Uuid) -> Result<bool> {
        Ok(true)
    }
    async fn list_bindings(&self, _application_id: Uuid) -> Result<Vec<ApplicationBinding>> {
        Ok(Vec::new())
    }
    async fn add_binding(&self, _binding: &ApplicationBinding) -> Result<()> {
        Ok(())
    }
    async fn remove_binding(&self, _application_id: Uuid, _binding_id: Uuid) -> Result<bool> {
        Ok(true)
    }
    async fn move_binding(
        &self,
        _binding_id: Uuid,
        _from_application_id: Uuid,
        _to_application_id: Uuid,
        _moved_at: OffsetDateTime,
    ) -> Result<bool> {
        Ok(false)
    }
    async fn list_tenant_bindings(&self, _tenant_id: TenantId) -> Result<Vec<ApplicationBinding>> {
        Ok(Vec::new())
    }
    async fn is_assigned(&self, _application_id: Uuid, _user_id: Uuid) -> Result<bool> {
        Ok(self.assigned)
    }
    async fn is_service_account_assigned(
        &self,
        _application_id: Uuid,
        _client_row_id: Uuid,
    ) -> Result<bool> {
        Ok(false)
    }
    async fn list_assigned_service_accounts(
        &self,
        _application_id: Uuid,
    ) -> Result<Vec<AssignedServiceAccount>> {
        Ok(Vec::new())
    }
    async fn list_assigned_users(&self, _application_id: Uuid) -> Result<Vec<AssignedUser>> {
        Ok(Vec::new())
    }
    async fn list_account_assignments(
        &self,
        _tenant_id: TenantId,
        _account: crate::domain::account::AccountRef,
    ) -> Result<Vec<crate::domain::application::AccountAssignment>> {
        Ok(Vec::new())
    }
    async fn count_assignments(&self, _application_id: Uuid) -> Result<i64> {
        Ok(0)
    }
    async fn assign(&self, _assignment: &ApplicationAssignment) -> Result<()> {
        Ok(())
    }
    async fn unassign(&self, _application_id: Uuid, _principal: AccountRef) -> Result<()> {
        Ok(())
    }
}

fn application(mode: AssignmentMode, status: ApplicationStatus) -> Application {
    Application {
        id: Uuid::from_u128(1),
        tenant_id: TenantId::from(Uuid::from_u128(2)),
        display_name: "photonest".to_string(),
        status,
        assignment_mode: mode,
        registered_device_required: false,
        created_at: FixedClock.now(),
        updated_at: FixedClock.now(),
    }
}

fn service(
    repo: Arc<dyn ApplicationRepository>,
    enforcement: AssignmentEnforcement,
) -> (ApplicationAccessService, Arc<RecordingSink>) {
    service_with_settings(
        repo,
        tenant_settings_with_global(&[(APPLICATION_ASSIGNMENT_ENFORCEMENT, enforcement.as_str())]),
    )
}

/// Builds the real resolution (tenant row > built-in default) with only the given tenant rows.
///
/// ⚠ Use this when testing different values per tenant. A resolver with only the global value makes a test
/// that "passes even when reading the global value".
fn tenant_settings(
    rows: &[(TenantId, &str, &str)],
) -> Arc<crate::application::tenant_settings::TenantSettingsService> {
    let fixture = settings_fixture();
    for (tenant_id, key, value) in rows {
        fixture.set_tenant(*tenant_id, key, value);
    }
    fixture.service
}

fn service_with_settings(
    repo: Arc<dyn ApplicationRepository>,
    settings: Arc<dyn EffectiveTenantSettings>,
) -> (ApplicationAccessService, Arc<RecordingSink>) {
    let sink = Arc::new(RecordingSink::default());
    let audit = Arc::new(AuditService::new(sink.clone(), Arc::new(FixedClock)));
    (
        ApplicationAccessService::new(
            repo,
            audit,
            settings,
            Arc::new(super::test_support::NoDevices),
            Arc::new(crate::domain::user_device::NoRequestDevice),
        ),
        sink,
    )
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

/// Pre-migration or migration-gap clients (no binding) pass. Refusing here would make misses look like
/// "correctly refused".
#[tokio::test]
async fn a_client_without_an_application_is_let_through() {
    let (svc, sink) = service(Arc::new(NoApplications), AssignmentEnforcement::Enforce);
    let gate = svc
        .check(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            Uuid::from_u128(3),
            &ctx(),
        )
        .await;
    assert_eq!(gate, ApplicationGate::Allowed);
    // Not refused, so no audit row either (do not mix it into the rows counting migration gaps).
    assert!(sink.events.lock().unwrap().is_empty());
}

/// During the "record only" period, it passes even without an assignment, but is still audited:
/// the count accumulated here is exactly the migration gap.
#[tokio::test]
async fn record_only_lets_the_user_through_but_leaves_a_row() {
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Individual, ApplicationStatus::Active),
        assigned: false,
    });
    let (svc, sink) = service(repo, AssignmentEnforcement::RecordOnly);
    let gate = svc
        .check(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            Uuid::from_u128(3),
            &ctx(),
        )
        .await;
    assert_eq!(gate, ApplicationGate::Allowed);
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].event_type,
        AuditEventType::ApplicationAccessDenied
    );
    // The passing side is success, so before and after the switch can be counted with the same query.
    assert_eq!(events[0].result, AuditResult::Success);
}

#[tokio::test]
async fn enforce_denies_and_carries_the_application_name() {
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Individual, ApplicationStatus::Active),
        assigned: false,
    });
    let (svc, sink) = service(repo, AssignmentEnforcement::Enforce);
    let gate = svc
        .check(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            Uuid::from_u128(3),
            &ctx(),
        )
        .await;
    assert_eq!(
        gate,
        ApplicationGate::Denied {
            application_name: "photonest".to_string(),
            access: ApplicationAccess::NotAssigned,
        }
    );
    let events = sink.events.lock().unwrap();
    assert_eq!(events[0].result, AuditResult::Failure);
}

#[tokio::test]
async fn an_assigned_user_passes() {
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Individual, ApplicationStatus::Active),
        assigned: true,
    });
    let (svc, sink) = service(repo, AssignmentEnforcement::Enforce);
    let gate = svc
        .check(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            Uuid::from_u128(3),
            &ctx(),
        )
        .await;
    assert_eq!(gate, ApplicationGate::Allowed);
    assert!(sink.events.lock().unwrap().is_empty());
}

/// An "everyone" app passes without looking up assignments.
#[tokio::test]
async fn everyone_passes_without_a_row() {
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Everyone, ApplicationStatus::Active),
        assigned: false,
    });
    let (svc, _) = service(repo, AssignmentEnforcement::Enforce);
    let gate = svc
        .check(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            Uuid::from_u128(3),
            &ctx(),
        )
        .await;
    assert_eq!(gate, ApplicationGate::Allowed);
}

/// Whether to refuse is decided by the tenant (ADR-0058 §4). Put different values in 2 tenants and check the same
/// "person without an assignment" is handled by each tenant's value; with only 1 tenant it would pass even when
/// reading the global value.
#[tokio::test]
async fn each_tenant_decides_whether_to_enforce() {
    let enforcing = TenantId::from(Uuid::from_u128(10));
    let recording = TenantId::from(Uuid::from_u128(11));
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Individual, ApplicationStatus::Active),
        assigned: false,
    });
    let (svc, sink) = service_with_settings(
        repo,
        tenant_settings(&[
            (enforcing, APPLICATION_ASSIGNMENT_ENFORCEMENT, "enforce"),
            (recording, APPLICATION_ASSIGNMENT_ENFORCEMENT, "record_only"),
        ]),
    );
    let user = Uuid::from_u128(3);

    let denied = svc.check(enforcing, "client-a", user, &ctx()).await;
    assert!(matches!(denied, ApplicationGate::Denied { .. }));
    let allowed = svc.check(recording, "client-a", user, &ctx()).await;
    assert_eq!(allowed, ApplicationGate::Allowed);

    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].tenant_id, Some(enforcing));
    assert_eq!(events[0].result, AuditResult::Failure);
    assert_eq!(events[1].tenant_id, Some(recording));
    assert_eq!(events[1].result, AuditResult::Success);
}

/// A tenant without rows defaults to "record only". ⚠ Falling to refusing without a roster would lock everyone out.
#[tokio::test]
async fn a_tenant_without_a_row_only_records() {
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Individual, ApplicationStatus::Active),
        assigned: false,
    });
    let (svc, sink) = service_with_settings(repo, tenant_settings(&[]));
    let gate = svc
        .check(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            Uuid::from_u128(3),
            &ctx(),
        )
        .await;
    assert_eq!(gate, ApplicationGate::Allowed);
    assert_eq!(sink.events.lock().unwrap()[0].result, AuditResult::Success);
}

/// Even when the setting cannot be fetched (stored value corrupted), nobody is locked out. It passes with only a record.
#[tokio::test]
async fn an_unreadable_setting_records_instead_of_locking_everyone_out() {
    let t = TenantId::from(Uuid::from_u128(2));
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Individual, ApplicationStatus::Active),
        assigned: false,
    });
    let (svc, sink) = service_with_settings(
        repo,
        tenant_settings(&[(t, APPLICATION_ASSIGNMENT_ENFORCEMENT, "enforce-ish")]),
    );
    let gate = svc.check(t, "client-a", Uuid::from_u128(3), &ctx()).await;
    assert_eq!(gate, ApplicationGate::Allowed);
    assert_eq!(sink.events.lock().unwrap()[0].result, AuditResult::Success);
}

/// A stopped app is refused regardless of assignment mode.
#[tokio::test]
async fn a_disabled_application_denies_even_in_everyone_mode() {
    let repo = Arc::new(OneIndividualApplication {
        application: application(AssignmentMode::Everyone, ApplicationStatus::Disabled),
        assigned: true,
    });
    let (svc, _) = service(repo, AssignmentEnforcement::Enforce);
    let gate = svc
        .check(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            Uuid::from_u128(3),
            &ctx(),
        )
        .await;
    assert_eq!(
        gate,
        ApplicationGate::Denied {
            application_name: "photonest".to_string(),
            access: ApplicationAccess::Disabled,
        }
    );
}

/// An app that requires registered devices refuses a sign-in without a registered device mark, even for a user who
/// is assigned, and says why (ADR-0083).
#[tokio::test]
async fn the_device_rule_refuses_a_sign_in_from_an_unregistered_device() {
    let mut app = application(AssignmentMode::Everyone, ApplicationStatus::Active);
    app.registered_device_required = true;
    let repo = Arc::new(OneIndividualApplication {
        application: app,
        assigned: true,
    });
    let (svc, sink) = service(repo, AssignmentEnforcement::Enforce);
    let gate = svc
        .check_sign_in(
            TenantId::from(Uuid::from_u128(2)),
            "client-a",
            SignInSubject {
                user_id: Uuid::from_u128(3),
                methods: &[AuthenticationMethod::Password],
            },
            &ctx(),
        )
        .await;
    assert_eq!(
        gate,
        ApplicationGate::Denied {
            application_name: "photonest".to_string(),
            access: ApplicationAccess::UnregisteredDevice,
        }
    );
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].result, AuditResult::Failure);
}

/// Authenticator-app approval passes the device rule (ADR-0083), and the refresh grant (`check`) never applies it.
#[tokio::test]
async fn app_approval_and_the_refresh_grant_pass_the_device_rule() {
    let mut app = application(AssignmentMode::Everyone, ApplicationStatus::Active);
    app.registered_device_required = true;
    let repo = Arc::new(OneIndividualApplication {
        application: app,
        assigned: true,
    });
    let (svc, sink) = service(repo, AssignmentEnforcement::Enforce);
    let tenant = TenantId::from(Uuid::from_u128(2));
    let approved = svc
        .check_sign_in(
            tenant,
            "client-a",
            SignInSubject {
                user_id: Uuid::from_u128(3),
                methods: &[AuthenticationMethod::AppApproval],
            },
            &ctx(),
        )
        .await;
    assert_eq!(approved, ApplicationGate::Allowed);
    let refresh = svc
        .check(tenant, "client-a", Uuid::from_u128(3), &ctx())
        .await;
    assert_eq!(refresh, ApplicationGate::Allowed);
    assert!(sink.events.lock().unwrap().is_empty());
}
