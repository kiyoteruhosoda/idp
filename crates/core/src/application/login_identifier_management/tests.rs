
use super::*;
use crate::domain::audit::AuditEvent;
use crate::domain::clock::Clock;
use crate::domain::error::Result as DomainResult;
use crate::domain::repositories::AuditLogSink;
use crate::domain::values::UserStatus;
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, OffsetDateTime};

struct FixedClock(OffsetDateTime);
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

/// A tenant without domains (default implementation). Existing tests don't go through the UPN interpretation check.
struct NoTenantDomains;

#[async_trait]
impl TenantDomainRepository for NoTenantDomains {}

struct FixedIds(Mutex<u128>);
impl IdGenerator for FixedIds {
    fn new_id(&self) -> Uuid {
        let mut n = self.0.lock().unwrap();
        *n += 1;
        Uuid::from_u128(*n)
    }
}

struct DiscardingSink;
#[async_trait]
impl AuditLogSink for DiscardingSink {
    async fn record(&self, _event: &AuditEvent) -> DomainResult<()> {
        Ok(())
    }
}

struct Users {
    rows: Vec<User>,
    /// `(user, identifier)` passed to `promote_primary_email`. The swap itself is owned by the DB
    /// transaction (`SqlxUserRepository`), so this only checks **that it was called with the
    /// right row**.
    promoted: Mutex<Vec<(Uuid, Uuid)>>,
}

#[async_trait]
impl UserRepository for Users {
    async fn create(&self, _user: &User) -> DomainResult<()> {
        Ok(())
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(self.rows.iter().find(|u| u.id == id).cloned())
    }
    async fn find_by_sub(&self, _sub: Uuid) -> DomainResult<Option<User>> {
        Ok(None)
    }
    async fn find_by_email(&self, t: TenantId, e: &str) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .iter()
            .find(|u| u.tenant_id == t && u.email.eq_ignore_ascii_case(e))
            .cloned())
    }
    async fn find_by_username(&self, t: TenantId, n: &str) -> DomainResult<Option<User>> {
        Ok(self
            .rows
            .iter()
            .find(|u| {
                u.tenant_id == t
                    && u.preferred_username
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case(n))
            })
            .cloned())
    }
    async fn update_login_state(
        &self,
        _id: Uuid,
        _c: i32,
        _l: Option<time::OffsetDateTime>,
    ) -> DomainResult<()> {
        Ok(())
    }
    async fn record_login_failure(
        &self,
        _id: Uuid,
        _lockout: crate::domain::authentication_policy::LockoutPolicy,
        _now: time::OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        unreachable!()
    }
    async fn update_password(
        &self,
        _id: Uuid,
        _expected: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        Ok(true)
    }
    async fn reset_password_forced(
        &self,
        _id: Uuid,
        _expected: &str,
        _password_hash: &str,
    ) -> DomainResult<bool> {
        Ok(true)
    }
    async fn update_status(&self, _id: Uuid, _s: UserStatus) -> DomainResult<()> {
        Ok(())
    }
    async fn delete(&self, _id: Uuid) -> DomainResult<()> {
        Ok(())
    }
    async fn mark_email_verified(&self, _id: Uuid) -> DomainResult<()> {
        Ok(())
    }
    async fn update_language(&self, _id: Uuid, _l: Option<&str>) -> DomainResult<()> {
        Ok(())
    }
    async fn promote_primary_email(
        &self,
        user_id: Uuid,
        identifier_id: Uuid,
    ) -> DomainResult<bool> {
        self.promoted.lock().unwrap().push((user_id, identifier_id));
        Ok(true)
    }
}

#[derive(Default)]
struct Identifiers {
    rows: Mutex<Vec<UserLoginIdentifier>>,
}

#[async_trait]
impl UserLoginIdentifierRepository for Identifiers {
    async fn create(&self, identifier: &UserLoginIdentifier) -> DomainResult<()> {
        let mut rows = self.rows.lock().unwrap();
        // Same check as the DB unique key (migration 0041 made it **not include the kind**;
        // the kind decides how to normalize, not who owns the value).
        // The comparison also ignores case —— the column collation is `utf8mb4_unicode_ci`, and the normalization
        // direction differs per kind (user names lowercased, employee numbers uppercased), so comparing with `==`
        // would let the fake pass an `alice` vs `ALICE` collision that the DB rejects.
        if rows.iter().any(|r| {
            r.tenant_id == identifier.tenant_id
                && r.normalized_value
                    .eq_ignore_ascii_case(&identifier.normalized_value)
        }) {
            return Err(DomainError::Conflict("duplicate".to_string()));
        }
        rows.push(identifier.clone());
        Ok(())
    }
    async fn list_for_user(&self, user_id: Uuid) -> DomainResult<Vec<UserLoginIdentifier>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.user_id == user_id)
            .cloned()
            .collect())
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<UserLoginIdentifier>> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.id == id)
            .cloned())
    }
    async fn set_active(&self, id: Uuid, user_id: Uuid, is_active: bool) -> DomainResult<bool> {
        let mut rows = self.rows.lock().unwrap();
        match rows.iter_mut().find(|r| r.id == id && r.user_id == user_id) {
            Some(row) => {
                row.is_active = is_active;
                Ok(true)
            }
            None => Ok(false),
        }
    }
    async fn delete(&self, id: Uuid, user_id: Uuid) -> DomainResult<bool> {
        let mut rows = self.rows.lock().unwrap();
        let before = rows.len();
        rows.retain(|r| !(r.id == id && r.user_id == user_id));
        Ok(rows.len() != before)
    }
}

fn tenant() -> TenantContext {
    TenantContext::new(TenantId::from(Uuid::from_u128(1)))
}

fn user(id: u128, username: &str, email: &str) -> User {
    let now = datetime!(2026-01-01 00:00:00 UTC);
    User {
        id: Uuid::from_u128(id),
        tenant_id: TenantId::from(Uuid::from_u128(1)),
        sub: Uuid::from_u128(id + 100),
        email: email.to_string(),
        email_verified: true,
        preferred_username: Some(username.to_string()),
        name: None,
        language: None,
        theme: None,
        password_hash: String::new(),
        must_change_password: false,
        password_changed_at: None,
        status: UserStatus::Active,
        pending_setup: false,
        failed_login_count: 0,
        locked_until: None,
        created_at: now,
        updated_at: now,
    }
}

fn service(
    users: Vec<User>,
) -> (
    LoginIdentifierManagementService,
    Arc<Identifiers>,
    Arc<Users>,
) {
    let clock = Arc::new(FixedClock(datetime!(2026-01-02 00:00:00 UTC)));
    let identifiers = Arc::new(Identifiers::default());
    let users = Arc::new(Users {
        rows: users,
        promoted: Mutex::new(Vec::new()),
    });
    let audit = Arc::new(AuditService::new(Arc::new(DiscardingSink), clock.clone()));
    let service = LoginIdentifierManagementService::new(
        identifiers.clone(),
        users.clone(),
        Arc::new(NoTenantDomains),
        audit,
        clock,
        Arc::new(FixedIds(Mutex::new(1000))),
    );
    (service, identifiers, users)
}

fn ctx() -> RequestContext {
    RequestContext {
        ip_address: None,
        user_agent: None,
        correlation_id: "test".to_string(),
    }
}

#[tokio::test]
async fn adds_a_phone_identifier_and_normalizes_it() {
    let (service, _, _) = service(vec![user(2, "alice", "alice@example.com")]);
    let added = service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::PhoneNumber,
                value: "090-1234-5678".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();
    // Displayed as registered, compared by the normalized value.
    assert_eq!(added.display_value, "090-1234-5678");
    assert_eq!(added.normalized_value, "09012345678");
}

#[tokio::test]
async fn rejects_a_value_that_resolves_to_another_user() {
    // bob's `preferred_username` can't become alice's identifier (login would return someone else).
    let (service, _, _) = service(vec![
        user(2, "alice", "alice@example.com"),
        user(3, "bob", "bob@example.com"),
    ]);
    let err = service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::Username,
                value: "BOB".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, LoginIdentifierManagementError::Conflict(_)));
}

#[tokio::test]
async fn rejects_another_users_email_even_though_email_is_not_a_login_route() {
    let (service, _, _) = service(vec![
        user(2, "alice", "alice@example.com"),
        user(3, "bob", "bob@example.com"),
    ]);
    let err = service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::Email,
                value: "Bob@Example.com".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, LoginIdentifierManagementError::Conflict(_)));
}

#[tokio::test]
async fn deactivating_keeps_the_row_so_nobody_else_can_claim_it() {
    let (service, repo, _) = service(vec![user(2, "alice", "alice@example.com")]);
    let added = service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::EmployeeNumber,
                value: "E-1001".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();
    let updated = service
        .set_active(
            tenant(),
            Uuid::from_u128(2),
            added.id,
            false,
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();
    assert!(!updated.is_active);
    assert_eq!(repo.rows.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn rejects_a_value_that_already_resolves_to_the_user_themselves() {
    // If your own `preferred_username` could also be added to the registry, disabling that row would still
    // let authentication pass via the fallback to `users` (an identifier that "is stopped yet still works").
    let (service, _, _) = service(vec![user(2, "alice", "alice@example.com")]);
    let err = service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::Username,
                value: "Alice".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, LoginIdentifierManagementError::Conflict(_)));
}

/// The list shows only registry rows (AP15b removed synthesized rows). The primary identifier comes first.
#[tokio::test]
async fn the_list_shows_registry_rows_with_the_primary_first() {
    let (service, identifiers, _) = service(vec![user(2, "alice", "alice@example.com")]);
    // The primary identifier exists as a registry row (`UserRepository` creates it; placed directly here).
    let now = time::OffsetDateTime::now_utc();
    identifiers
        .create(&UserLoginIdentifier {
            id: Uuid::from_u128(100),
            tenant_id: tenant().tenant_id(),
            user_id: Uuid::from_u128(2),
            identifier_type: LoginIdentifierType::Username,
            display_value: "alice".to_string(),
            normalized_value: "alice".to_string(),
            is_active: true,
            is_primary: true,
            is_primary_email: false,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::EmployeeNumber,
                value: "E-1001".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();

    let entries = service.list(tenant(), Uuid::from_u128(2)).await.unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries[0].is_primary);
    assert_eq!(entries[0].normalized_value, "alice");
    // The primary identifier is also a stored row, so it has an id. It can't be operated on per identifier
    // because the repository rejects it, not because there's no target.
    assert!(entries[0].id.is_some());
    assert!(!entries[1].is_primary);
    assert!(entries[1].id.is_some());
}

/// Promotion only works on email-kind rows. If a phone number could become the primary email, `users.email` would
/// hold a non-email string and password resets would go there.
#[tokio::test]
async fn only_an_email_identifier_can_become_the_primary_email() {
    let (service, _, users) = service(vec![user(2, "alice", "alice@example.com")]);
    let phone = service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::PhoneNumber,
                value: "090-1234-5678".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();
    let err = service
        .promote_email(
            tenant(),
            Uuid::from_u128(2),
            phone.id,
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, LoginIdentifierManagementError::Validation(_)));
    // It was refused, so the swap was never called.
    assert!(users.promoted.lock().unwrap().is_empty());
}

/// The promoted row is returned **active**. A primary email row can't be activated per identifier (the repository
/// rejects it), so promoting it while inactive would make a row that can never be activated the notification destination.
#[tokio::test]
async fn promoting_an_alias_email_returns_it_as_the_active_primary_email() {
    let (service, _, users) = service(vec![user(2, "alice", "alice@example.com")]);
    let alias = service
        .add(
            tenant(),
            Uuid::from_u128(2),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::Email,
                value: "Alice@Work.example".to_string(),
                is_active: false,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();
    assert!(!alias.is_active);

    let promoted = service
        .promote_email(
            tenant(),
            Uuid::from_u128(2),
            alias.id,
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();
    assert!(promoted.is_primary_email);
    assert!(promoted.is_active);
    assert_eq!(promoted.display_value, "Alice@Work.example");
    assert_eq!(
        users.promoted.lock().unwrap().as_slice(),
        [(Uuid::from_u128(2), alias.id)]
    );
}

/// Someone else's row can't be promoted (`find_owned` checks the owner).
#[tokio::test]
async fn cannot_promote_an_identifier_that_belongs_to_someone_else() {
    let (service, _, users) = service(vec![
        user(2, "alice", "alice@example.com"),
        user(3, "bob", "bob@example.com"),
    ]);
    let bobs = service
        .add(
            tenant(),
            Uuid::from_u128(3),
            AddLoginIdentifierCommand {
                identifier_type: LoginIdentifierType::Email,
                value: "bob@work.example".to_string(),
                is_active: true,
            },
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap();
    let err = service
        .promote_email(
            tenant(),
            Uuid::from_u128(2),
            bobs.id,
            &AdminActor::User(Uuid::from_u128(9)),
            &ctx(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, LoginIdentifierManagementError::NotFound));
    assert!(users.promoted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn does_not_touch_users_from_another_tenant() {
    let mut outsider = user(3, "carol", "carol@example.com");
    outsider.tenant_id = TenantId::from(Uuid::from_u128(2));
    let (service, _, _) = service(vec![outsider]);
    let err = service
        .list(tenant(), Uuid::from_u128(3))
        .await
        .unwrap_err();
    assert!(matches!(err, LoginIdentifierManagementError::NotFound));
}
