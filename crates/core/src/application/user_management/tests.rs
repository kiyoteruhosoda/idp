use super::*;
use crate::application::audit::RequestContext;
use crate::domain::admin_actor::AdminActor;
use crate::domain::audit::AuditEvent;
use crate::domain::error::Result as DomainResult;
use crate::domain::password::PasswordHasher as PasswordHasherTrait;
use crate::domain::repositories::AuditLogSink;
use crate::domain::tenant::TenantId;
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

struct FixedIds(Mutex<u128>);
impl IdGenerator for FixedIds {
    fn new_id(&self) -> Uuid {
        let mut n = self.0.lock().unwrap();
        *n += 1;
        Uuid::from_u128(*n)
    }
}

struct PlainHasher;
impl PasswordHasherTrait for PlainHasher {
    fn hash(&self, password: &str) -> Result<String, DomainError> {
        Ok(format!("hash:{password}"))
    }
    fn verify(&self, password: &str, hash: &str) -> Result<bool, DomainError> {
        Ok(hash == format!("hash:{password}"))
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
struct FakeUsers {
    rows: Mutex<Vec<User>>,
}
#[async_trait]
impl UserRepository for FakeUsers {
    /// The production sqlx implementation increments in a single UPDATE (SEC13). The fake only runs in
    /// single-threaded tests, so a naive increment with the same result suffices.
    async fn record_login_failure(
        &self,
        id: Uuid,
        lockout: crate::domain::authentication_policy::LockoutPolicy,
        now: OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.iter_mut().find(|u| u.id == id) else {
            return Ok(crate::domain::user::LoginFailureRecord {
                failed_login_count: 0,
                locked_until: None,
            });
        };
        row.failed_login_count += 1;
        if let Some(until) = lockout.locked_until_after_failure(row.failed_login_count, now) {
            row.locked_until = Some(until);
        }
        Ok(crate::domain::user::LoginFailureRecord {
            failed_login_count: row.failed_login_count,
            locked_until: row.locked_until.filter(|u| *u > now),
        })
    }
    async fn create(&self, u: &User) -> DomainResult<()> {
        self.rows.lock().unwrap().push(u.clone());
        Ok(())
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.id == id)
            .cloned())
    }
    async fn find_by_sub(&self, _s: Uuid) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_email(&self, t: TenantId, e: &str) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.tenant_id == t && u.email == e)
            .cloned())
    }
    async fn find_by_username(&self, t: TenantId, name: &str) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|u| u.tenant_id == t && u.preferred_username.as_deref() == Some(name))
            .cloned())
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

#[derive(Default)]
struct FakeMemberships {
    rows: Mutex<Vec<TenantMembership>>,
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
    async fn create(&self, m: &TenantMembership) -> DomainResult<()> {
        self.rows.lock().unwrap().push(m.clone());
        Ok(())
    }
    async fn find(&self, _t: TenantId, _u: Uuid) -> DomainResult<Option<TenantMembership>> {
        unreachable!()
    }
    async fn is_active_member(&self, _t: TenantId, _u: Uuid) -> DomainResult<bool> {
        unreachable!()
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

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "corr-1".to_string(),
        ip_address: None,
        user_agent: None,
    }
}

/// A fake that only records written notes (ADR-0063).
#[derive(Default)]
struct FakeNotes {
    saved: Mutex<Vec<(TenantId, Uuid, String)>>,
}
#[async_trait]
impl AccountNoteRepository for FakeNotes {
    async fn save(
        &self,
        tenant_id: TenantId,
        account: AccountRef,
        text: &str,
        _updated_by: Option<Uuid>,
        _now: OffsetDateTime,
    ) -> DomainResult<()> {
        let user_id = account
            .user_id()
            .expect("user creation writes only a person's note");
        self.saved
            .lock()
            .unwrap()
            .push((tenant_id, user_id, text.to_string()));
        Ok(())
    }
    async fn clear(&self, _t: TenantId, _a: AccountRef) -> DomainResult<()> {
        unreachable!("creation never deletes a note")
    }
}

fn service(
    users: Arc<FakeUsers>,
    memberships: Arc<FakeMemberships>,
    sink: Arc<CapturingSink>,
) -> UserManagementService {
    service_with_notes(users, memberships, sink, Arc::new(FakeNotes::default()))
}

fn service_with_notes(
    users: Arc<FakeUsers>,
    memberships: Arc<FakeMemberships>,
    sink: Arc<CapturingSink>,
    notes: Arc<FakeNotes>,
) -> UserManagementService {
    let audit = Arc::new(AuditService::new(sink, Arc::new(FixedClock(now()))));
    UserManagementService::new(
        users,
        memberships,
        Arc::new(PlainHasher),
        crate::application::account_setup::testing::link_issuer(
            Arc::new(crate::application::account_setup::testing::FakeSetupTokens::default()),
            Arc::new(FixedClock(now())),
        ),
        notes,
        audit,
        Arc::new(FixedClock(now())),
        Arc::new(FixedIds(Mutex::new(0))),
    )
}

#[tokio::test]
async fn creates_user_with_generated_password_and_home_membership() {
    let tenant: TenantId = Uuid::now_v7().into();
    let users = Arc::new(FakeUsers::default());
    let memberships = Arc::new(FakeMemberships::default());
    let sink = Arc::new(CapturingSink::default());
    let svc = service(users.clone(), memberships.clone(), sink.clone());

    let created = svc
        .create_user(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::new_v4()),
                &ctx(),
            ),
            CreateUserCommand {
                email: "  new@example.com ".to_string(),
                preferred_username: Some("newbie".to_string()),
                name: None,
                note: None,
            },
        )
        .await
        .expect("created");

    // The link handed to the user is issued (ADR-0062). ⚠ **The generated password is not returned.**
    assert!(created.setup_link.token.len() >= 32);
    assert!(
        created
            .setup_link
            .url
            .starts_with("https://idp.example.com/"),
        "the link points at the web console: {}",
        created.setup_link.url
    );
    assert!(created.setup_link.url.contains(&created.setup_link.token));
    let stored = users.rows.lock().unwrap()[0].clone();
    // ⚠ **Filled with a password nobody knows** (neither admin nor user can get in. Decided via the link).
    assert!(stored.password_hash.starts_with("hash:"));
    assert!(stored.must_change_password);
    // ADR-0064: provisional until the user finishes setup.
    assert!(stored.pending_setup);
    assert!(!stored.is_active());
    assert_eq!(stored.email, "new@example.com");
    assert_eq!(stored.tenant_id, tenant);
    // The HOME membership is created.
    let m = memberships.rows.lock().unwrap()[0].clone();
    assert!(m.is_home());
    assert_eq!(m.tenant_id, tenant);
    // The link token has not leaked into the audit.
    assert!(sink.events.lock().unwrap().iter().all(|e| e
        .reason
        .as_deref()
        .map(|r| !r.contains(&created.setup_link.token))
        .unwrap_or(true)));
    assert_eq!(
        sink.events.lock().unwrap()[0].event_type,
        AuditEventType::UserCreated
    );
}

#[tokio::test]
async fn rejects_duplicate_email() {
    let tenant: TenantId = Uuid::now_v7().into();
    let users = Arc::new(FakeUsers::default());
    let svc = service(
        users.clone(),
        Arc::new(FakeMemberships::default()),
        Arc::new(CapturingSink::default()),
    );
    let cmd = || CreateUserCommand {
        email: "dup@example.com".to_string(),
        preferred_username: None,
        name: None,
        note: None,
    };
    svc.create_user(
        AdminRequest::new(
            TenantContext::new(tenant),
            &AdminActor::User(Uuid::new_v4()),
            &ctx(),
        ),
        cmd(),
    )
    .await
    .expect("first ok");
    assert!(matches!(
        svc.create_user(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::new_v4()),
                &ctx()
            ),
            cmd()
        )
        .await,
        Err(UserManagementError::Conflict(_))
    ));
}

#[tokio::test]
async fn rejects_invalid_email() {
    let tenant: TenantId = Uuid::now_v7().into();
    let svc = service(
        Arc::new(FakeUsers::default()),
        Arc::new(FakeMemberships::default()),
        Arc::new(CapturingSink::default()),
    );
    assert!(matches!(
        svc.create_user(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::new_v4()),
                &ctx()
            ),
            CreateUserCommand {
                email: "not-an-email".to_string(),
                preferred_username: None,
                name: None,
                note: None,
            }
        )
        .await,
        Err(UserManagementError::Validation(_))
    ));
}

/// ADR-0063: a note written together with creation attaches to the created user's HOME membership.
/// The audit has 2 entries, "created" and "wrote a note", and ⚠ the note content is not kept.
#[tokio::test]
async fn a_note_given_at_creation_goes_on_the_home_membership() {
    let tenant: TenantId = Uuid::now_v7().into();
    let sink = Arc::new(CapturingSink::default());
    let notes = Arc::new(FakeNotes::default());
    let svc = service_with_notes(
        Arc::new(FakeUsers::default()),
        Arc::new(FakeMemberships::default()),
        sink.clone(),
        notes.clone(),
    );
    let created = svc
        .create_user(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::new_v4()),
                &ctx(),
            ),
            CreateUserCommand {
                email: "family@example.com".to_string(),
                preferred_username: None,
                name: None,
                note: Some("\r\n 家族として作成\r\n".to_string()),
            },
        )
        .await
        .expect("created");

    let saved = notes.saved.lock().unwrap().clone();
    assert_eq!(
        saved,
        vec![(tenant, created.user_id, "家族として作成".to_string())]
    );
    let events = sink.events.lock().unwrap();
    let kinds: Vec<_> = events.iter().map(|e| e.event_type).collect();
    assert_eq!(
        kinds,
        vec![
            AuditEventType::UserCreated,
            AuditEventType::AccountNoteUpdated
        ]
    );
    assert!(events
        .iter()
        .all(|e| !e.reason.as_deref().unwrap_or("").contains("家族")));
}

/// An empty note means "no note". Neither rows nor audits increase.
#[tokio::test]
async fn a_blank_note_at_creation_writes_nothing() {
    let tenant: TenantId = Uuid::now_v7().into();
    let sink = Arc::new(CapturingSink::default());
    let notes = Arc::new(FakeNotes::default());
    let svc = service_with_notes(
        Arc::new(FakeUsers::default()),
        Arc::new(FakeMemberships::default()),
        sink.clone(),
        notes.clone(),
    );
    svc.create_user(
        AdminRequest::new(
            TenantContext::new(tenant),
            &AdminActor::User(Uuid::new_v4()),
            &ctx(),
        ),
        CreateUserCommand {
            email: "blank@example.com".to_string(),
            preferred_username: None,
            name: None,
            note: Some("  \n ".to_string()),
        },
    )
    .await
    .expect("created");
    assert!(notes.saved.lock().unwrap().is_empty());
    assert_eq!(sink.events.lock().unwrap().len(), 1);
}

/// ⚠ A too-long note is refused **before creating the user** (refusing after creating would be "created but errored").
#[tokio::test]
async fn a_too_long_note_is_rejected_before_anything_is_created() {
    let tenant: TenantId = Uuid::now_v7().into();
    let users = Arc::new(FakeUsers::default());
    let memberships = Arc::new(FakeMemberships::default());
    let sink = Arc::new(CapturingSink::default());
    let svc = service(users.clone(), memberships.clone(), sink.clone());
    let result = svc
        .create_user(
            AdminRequest::new(
                TenantContext::new(tenant),
                &AdminActor::User(Uuid::new_v4()),
                &ctx(),
            ),
            CreateUserCommand {
                email: "long@example.com".to_string(),
                preferred_username: None,
                name: None,
                note: Some("あ".repeat(crate::domain::account_note::ACCOUNT_NOTE_MAX_LEN + 1)),
            },
        )
        .await;
    assert!(matches!(result, Err(UserManagementError::Validation(_))));
    assert!(users.rows.lock().unwrap().is_empty());
    assert!(memberships.rows.lock().unwrap().is_empty());
    assert!(sink.events.lock().unwrap().is_empty());
}
