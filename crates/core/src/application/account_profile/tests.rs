//! Task #1207 item 9: every self-service path that resolves the user from the SSO session also requires the
//! user to be **active**, so a disabled user whose SSO session is still alive is treated as signed out.
//! (Disabling a user normally ends their sessions too; see `UserLifecycleService::set_status`.)

use super::*;
use crate::application::account_language::{
    AccountLanguageService, UpdateLanguageCommand, UpdateLanguageOutcome,
};
use crate::application::account_tenants::{AccountTenantsService, ListTenantsOutcome};
use crate::application::account_theme::{
    AccountThemeService, UpdateThemeCommand, UpdateThemeOutcome,
};
use crate::domain::crypto;
use crate::domain::error::Result as DomainResult;
use crate::domain::repositories::{TenantMembershipRepository, TenantRepository};
use crate::domain::sso_session::SsoSession;
use crate::domain::tenant::{Tenant, TenantId};
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::values::{AuthenticationMethod, MembershipStatus, UserStatus};
use async_trait::async_trait;
use std::sync::Mutex;
use time::{macros::datetime, Duration, OffsetDateTime};
use uuid::Uuid;

const COOKIE: &str = "sso-cookie";
const USER: Uuid = Uuid::from_u128(1);

fn now() -> OffsetDateTime {
    datetime!(2026-12-06 12:00:00 UTC)
}

struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
    }
}

/// One live SSO session of [`USER`].
struct FakeSessions;
#[async_trait]
impl SsoSessionRepository for FakeSessions {
    async fn create(&self, _s: &SsoSession) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_hash(&self, hash: &str) -> DomainResult<Option<SsoSession>> {
        let session = SsoSession::establish(
            crypto::sha256_hex(COOKIE),
            USER,
            now(),
            Duration::hours(1),
            Duration::hours(8),
            vec![AuthenticationMethod::Password],
            None,
            None,
        );
        Ok((session.session_hash == hash).then_some(session))
    }
    async fn extend_idle(&self, _h: &str, _t: OffsetDateTime) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _h: &str) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete_all_for_user(&self, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

/// [`USER`], **disabled**. Records the theme and language writes.
#[derive(Default)]
struct DisabledUser {
    themes: Mutex<Vec<String>>,
    languages: Mutex<Vec<String>>,
}
#[async_trait]
impl UserRepository for DisabledUser {
    async fn create(&self, _u: &User) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, id: Uuid) -> DomainResult<Option<User>> {
        Ok(Some(User {
            id,
            tenant_id: TenantId::from(Uuid::from_u128(9)),
            sub: Uuid::from_u128(3),
            email: "u@example.com".to_string(),
            email_verified: true,
            preferred_username: Some("u".to_string()),
            name: None,
            language: None,
            theme: None,
            password_hash: "hash:x".to_string(),
            must_change_password: false,
            password_changed_at: None,
            status: UserStatus::Disabled,
            pending_setup: false,
            failed_login_count: 0,
            locked_until: None,
            created_at: now(),
            updated_at: now(),
        }))
    }
    async fn find_by_sub(&self, _s: Uuid) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_email(&self, _t: TenantId, _e: &str) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn find_by_username(&self, _t: TenantId, _n: &str) -> DomainResult<Option<User>> {
        unreachable!()
    }
    async fn update_login_state(
        &self,
        _id: Uuid,
        _c: i32,
        _l: Option<OffsetDateTime>,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn record_login_failure(
        &self,
        _id: Uuid,
        _lockout: crate::domain::authentication_policy::LockoutPolicy,
        _now: OffsetDateTime,
    ) -> DomainResult<crate::domain::user::LoginFailureRecord> {
        unreachable!()
    }
    async fn update_password(&self, _id: Uuid, _e: &str, _h: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn reset_password_forced(&self, _id: Uuid, _e: &str, _h: &str) -> DomainResult<bool> {
        unreachable!()
    }
    async fn update_status(&self, _id: Uuid, _s: UserStatus) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn mark_email_verified(&self, _id: Uuid) -> DomainResult<()> {
        unreachable!()
    }
    async fn update_language(&self, _id: Uuid, language: Option<&str>) -> DomainResult<()> {
        self.languages
            .lock()
            .unwrap()
            .push(language.unwrap_or_default().to_string());
        Ok(())
    }
    async fn update_theme(&self, _id: Uuid, theme: Option<&str>) -> DomainResult<()> {
        self.themes
            .lock()
            .unwrap()
            .push(theme.unwrap_or_default().to_string());
        Ok(())
    }
}

/// No memberships (the default `list_active_for_user` returns none); nothing else is reached.
struct NoMemberships;
#[async_trait]
impl TenantMembershipRepository for NoMemberships {
    async fn create(&self, _m: &TenantMembership) -> DomainResult<()> {
        unreachable!()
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
    async fn update_status(
        &self,
        _t: TenantId,
        _u: Uuid,
        _s: MembershipStatus,
    ) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _t: TenantId, _u: Uuid) -> DomainResult<()> {
        unreachable!()
    }
}

struct UnreachableTenants;
#[async_trait]
impl TenantRepository for UnreachableTenants {
    async fn create(&self, _t: &Tenant) -> DomainResult<()> {
        unreachable!()
    }
    async fn find_by_id(&self, _id: TenantId) -> DomainResult<Option<Tenant>> {
        unreachable!()
    }
    async fn find_root(&self) -> DomainResult<Option<Tenant>> {
        unreachable!()
    }
    async fn list_children(&self, _p: TenantId) -> DomainResult<Vec<Tenant>> {
        unreachable!()
    }
    async fn update(&self, _t: &Tenant) -> DomainResult<()> {
        unreachable!()
    }
    async fn delete(&self, _id: TenantId) -> DomainResult<()> {
        unreachable!()
    }
}

/// Contrast: the profile treats a disabled user's live session as signed out.
#[tokio::test]
async fn the_profile_refuses_a_disabled_user_with_a_live_session() {
    let svc = AccountProfileService::new(
        Arc::new(FakeSessions),
        Arc::new(DisabledUser::default()),
        Arc::new(FixedClock),
    );
    assert!(matches!(
        svc.get(COOKIE).await,
        ProfileOutcome::SessionExpired
    ));
}

#[tokio::test]
async fn the_theme_refuses_a_disabled_user_with_a_live_session() {
    let users = Arc::new(DisabledUser::default());
    let svc = AccountThemeService::new(Arc::new(FakeSessions), users.clone(), Arc::new(FixedClock));
    let outcome = svc
        .update(UpdateThemeCommand {
            sso_session_id: COOKIE.to_string(),
            theme: "dark".to_string(),
        })
        .await;
    assert!(matches!(outcome, UpdateThemeOutcome::SessionExpired));
    assert!(users.themes.lock().unwrap().is_empty(), "nothing saved");
}

#[tokio::test]
async fn the_language_refuses_a_disabled_user_with_a_live_session() {
    let users = Arc::new(DisabledUser::default());
    let svc =
        AccountLanguageService::new(Arc::new(FakeSessions), users.clone(), Arc::new(FixedClock));
    let outcome = svc
        .update(UpdateLanguageCommand {
            sso_session_id: COOKIE.to_string(),
            language: "en".to_string(),
        })
        .await;
    assert!(matches!(outcome, UpdateLanguageOutcome::SessionExpired));
    assert!(users.languages.lock().unwrap().is_empty(), "nothing saved");
}

/// The tenant list reads the user row too: a disabled user gets "session expired", not the list.
#[tokio::test]
async fn the_tenant_list_refuses_a_disabled_user_with_a_live_session() {
    let svc = AccountTenantsService::new(
        Arc::new(FakeSessions),
        Arc::new(DisabledUser::default()),
        Arc::new(NoMemberships),
        Arc::new(UnreachableTenants),
        Arc::new(FixedClock),
    );
    assert!(matches!(
        svc.list(COOKIE).await,
        ListTenantsOutcome::SessionExpired
    ));
}
