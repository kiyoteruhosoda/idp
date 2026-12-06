use super::*;
use crate::application::admin_request::AdminRequest;
use crate::domain::audit::AuditEvent;
use crate::domain::clock::Clock;
use crate::domain::repositories::AuditLogSink;
use crate::domain::tenant_context::TenantContext;
use std::sync::Mutex;
use uuid::Uuid;

fn request() -> RequestContext {
    RequestContext {
        correlation_id: "test".into(),
        ip_address: None,
        user_agent: None,
    }
}

const KEY: [u8; 32] = *b"unit-test-key-0123456789abcdef!!";

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> time::OffsetDateTime {
        assay_contracts::utc::from_unix_seconds(1_758_000_000).unwrap()
    }
}

#[derive(Default)]
struct MemorySystemSettings(Mutex<Vec<SystemSetting>>);
#[async_trait::async_trait]
impl SystemSettingsRepository for MemorySystemSettings {
    async fn load_all(&self) -> Result<Vec<SystemSetting>> {
        Ok(self.0.lock().unwrap().clone())
    }
    async fn upsert(&self, setting: &SystemSetting) -> Result<()> {
        let mut rows = self.0.lock().unwrap();
        rows.retain(|r| r.key != setting.key);
        rows.push(setting.clone());
        Ok(())
    }
}

#[derive(Default)]
struct MemoryTenantSettings(Mutex<Vec<TenantSetting>>);
#[async_trait::async_trait]
impl TenantSettingsRepository for MemoryTenantSettings {
    async fn load_for_tenant(&self, tenant_id: TenantId) -> Result<Vec<TenantSetting>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect())
    }
    async fn upsert(&self, setting: &TenantSetting) -> Result<()> {
        let mut rows = self.0.lock().unwrap();
        rows.retain(|r| !(r.tenant_id == setting.tenant_id && r.key == setting.key));
        rows.push(setting.clone());
        Ok(())
    }
    async fn delete(&self, tenant_id: TenantId, key: &str) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .retain(|r| !(r.tenant_id == tenant_id && r.key == key));
        Ok(())
    }
    async fn list_overrides_across_tenants(
        &self,
    ) -> Result<crate::domain::tenant_setting::TenantOverridesAcrossTenants> {
        Ok(Default::default())
    }
}

struct NullSink;
#[async_trait::async_trait]
impl AuditLogSink for NullSink {
    async fn record(&self, _event: &AuditEvent) -> Result<()> {
        Ok(())
    }
}

struct Fixture {
    service: SystemSettingsService,
    tenants: Arc<MemoryTenantSettings>,
}

/// A state containing the global route (with password).
async fn fixture() -> Fixture {
    let system = Arc::new(MemorySystemSettings::default());
    let tenants = Arc::new(MemoryTenantSettings::default());
    let service = SystemSettingsService::new(
        system,
        tenants.clone(),
        KEY,
        DeploymentState::default(),
        Arc::new(AuditService::new(Arc::new(NullSink), Arc::new(FixedClock))),
    );
    service
        .update_smtp(
            AdminRequest::new(TenantContext::new(tenant()), &actor(), &request()),
            UpdateSmtpCommand {
                host: "smtp.whole.example".into(),
                port: Some(587),
                username: "whole".into(),
                password: Some("whole-secret".into()),
                from_address: "noreply@whole.example".into(),
                use_tls: true,
            },
        )
        .await
        .unwrap();
    Fixture { service, tenants }
}

fn tenant() -> TenantId {
    Uuid::now_v7().into()
}

fn actor() -> AdminActor {
    AdminActor::User(Uuid::now_v7())
}

fn command(host: &str, password: Option<&str>) -> UpdateSmtpCommand {
    UpdateSmtpCommand {
        host: host.into(),
        port: Some(25),
        username: "tenant".into(),
        password: password.map(str::to_string),
        from_address: "noreply@tenant.example".into(),
        use_tls: false,
    }
}

#[tokio::test]
async fn a_tenant_without_its_own_route_sends_through_the_whole_idp_route() {
    let f = fixture().await;
    let t = tenant();
    let server = f.service.smtp_server_for(t).await.unwrap().unwrap();
    assert_eq!(server.host, "smtp.whole.example");
    assert_eq!(server.password, "whole-secret");
    assert!(f.service.get_tenant_smtp(t).await.unwrap().inherited);
}

#[tokio::test]
async fn a_tenant_route_is_used_as_a_whole() {
    let f = fixture().await;
    let t = tenant();
    f.service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            command("smtp.tenant.example", Some("tenant-secret")),
        )
        .await
        .unwrap();
    let server = f.service.smtp_server_for(t).await.unwrap().unwrap();
    assert_eq!(server.host, "smtp.tenant.example");
    assert_eq!(server.password, "tenant-secret");
    assert_eq!(server.from_address, "noreply@tenant.example");
}

/// A tenant route destination recognizably internal by its text is refused on save (task #740).
#[tokio::test]
async fn a_tenant_route_to_an_internal_host_is_refused_on_save() {
    let f = fixture().await;
    let t = tenant();
    for host in [
        "mariadb",
        "10.10.2.11",
        "127.0.0.1",
        "169.254.169.254",
        "a.svc",
        "localhost",
    ] {
        let refused = f
            .service
            .update_tenant_smtp(
                AdminRequest::new(TenantContext::new(t), &actor(), &request()),
                command(host, Some("secret")),
            )
            .await;
        assert!(
            matches!(refused, Err(DomainError::InvalidValue(_))),
            "{host}"
        );
    }
    assert!(f.service.get_tenant_smtp(t).await.unwrap().inherited);
}

/// The route distinction reaches sending (the destination is checked before sending only for tenant routes).
#[tokio::test]
async fn the_route_tells_where_the_config_came_from() {
    let f = fixture().await;
    let t = tenant();
    let whole = f.service.smtp_server_for(t).await.unwrap().unwrap();
    assert_eq!(whole.route, SmtpRoute::WholeIdp);
    f.service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            command("smtp.tenant.example", Some("tenant-secret")),
        )
        .await
        .unwrap();
    let own = f.service.smtp_server_for(t).await.unwrap().unwrap();
    assert_eq!(own.route, SmtpRoute::Tenant);
}

/// ⚠ The most important test. Even if a tenant has only `host` and leaves the password unset,
/// **the global password is not sent to that tenant's server** (no per-field fallback to global).
#[tokio::test]
async fn the_whole_idp_password_never_goes_to_a_tenant_server() {
    let f = fixture().await;
    let t = tenant();
    f.service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            command("smtp.attacker.example", None),
        )
        .await
        .unwrap();
    let server = f.service.smtp_server_for(t).await.unwrap().unwrap();
    assert_eq!(server.host, "smtp.attacker.example");
    assert_eq!(
        server.password, "",
        "the whole-IdP password must not be borrowed"
    );
    assert_eq!(server.username, "tenant");
}

/// If a route exists but `host` is empty, it does not fall back to global and mail cannot be sent.
#[tokio::test]
async fn an_incomplete_tenant_route_does_not_fall_back_to_the_whole_idp() {
    let f = fixture().await;
    let t = tenant();
    f.service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            command("", Some("tenant-secret")),
        )
        .await
        .unwrap();
    assert!(f.service.smtp_server_for(t).await.unwrap().is_none());
}

#[tokio::test]
async fn one_tenant_route_does_not_leak_into_another_tenant() {
    let f = fixture().await;
    let (a, b) = (tenant(), tenant());
    f.service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(a), &actor(), &request()),
            command("smtp.a.example", Some("a-secret")),
        )
        .await
        .unwrap();
    let server = f.service.smtp_server_for(b).await.unwrap().unwrap();
    assert_eq!(server.host, "smtp.whole.example");
}

/// The password is stored encrypted, and display shows only whether it is set.
#[tokio::test]
async fn the_tenant_password_is_stored_encrypted_and_never_shown() {
    let f = fixture().await;
    let t = tenant();
    let view = f
        .service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            command("smtp.tenant.example", Some("tenant-secret")),
        )
        .await
        .unwrap();
    assert!(view.settings.password_set);
    assert!(!view.inherited);
    let rows = f.tenants.0.lock().unwrap().clone();
    let stored = rows.iter().find(|r| r.key == SMTP_PASSWORD).unwrap();
    assert!(stored.is_secret);
    assert_ne!(stored.value, "tenant-secret");
}

/// Just saving an empty form does not stop mail (the row is deleted and the global route is followed).
#[tokio::test]
async fn saving_an_empty_form_returns_the_tenant_to_the_whole_idp_route() {
    let f = fixture().await;
    let t = tenant();
    f.service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            command("smtp.tenant.example", Some("tenant-secret")),
        )
        .await
        .unwrap();
    let empty = UpdateSmtpCommand {
        password: Some(String::new()),
        ..UpdateSmtpCommand::default()
    };
    let view = f
        .service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            empty,
        )
        .await
        .unwrap();
    assert!(view.inherited);
    assert!(f.tenants.0.lock().unwrap().is_empty());
    let server = f.service.smtp_server_for(t).await.unwrap().unwrap();
    assert_eq!(server.host, "smtp.whole.example");
}

#[tokio::test]
async fn clearing_returns_the_tenant_to_the_whole_idp_route() {
    let f = fixture().await;
    let t = tenant();
    f.service
        .update_tenant_smtp(
            AdminRequest::new(TenantContext::new(t), &actor(), &request()),
            command("smtp.tenant.example", Some("tenant-secret")),
        )
        .await
        .unwrap();
    let view = f
        .service
        .clear_tenant_smtp(AdminRequest::new(
            TenantContext::new(t),
            &actor(),
            &request(),
        ))
        .await
        .unwrap();
    assert!(view.inherited);
    assert_eq!(
        f.service.smtp_server_for(t).await.unwrap().unwrap().host,
        "smtp.whole.example"
    );
}
