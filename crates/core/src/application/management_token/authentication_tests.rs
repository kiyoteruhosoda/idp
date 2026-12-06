//! `ManagementTokenService::authenticate` / `authorize`: which presented management tokens are accepted
//! (task #1194). Tokens are signed here with a test key, so each test can choose the claims.

use super::*;
use crate::application::key_service::KeyService;
use crate::application::sign_in_fakes::{now, FakeSsoSessions, FakeUsers, FixedClock, SignInWorld};
use crate::application::token::{userinfo_audience, TokenLifetimes};
use crate::domain::client::Client;
use crate::domain::error::Result;
use crate::domain::jwt::generate_ec_keypair;
use crate::domain::repositories::{TenantMembershipRepository, UserPermissionRepository};
use crate::domain::revoked_access_token::RevokedAccessToken;
use crate::domain::signing_key::SigningKey;
use crate::domain::tenant::TenantId;
use crate::domain::tenant_membership::TenantMembership;
use crate::domain::values::{MembershipStatus, SigningKeyStatus, UserStatus};
use async_trait::async_trait;
use time::OffsetDateTime;

const BASE_ISSUER: &str = "https://idp.example.com";
const KID: &str = "kid-1";
const CLOCK_SKEW_SECS: i64 = 60;

/// Holds the one test key.
struct FakeKeys(SigningKey);

#[async_trait]
impl SigningKeyRepository for FakeKeys {
    async fn insert(&self, _key: &SigningKey) -> Result<()> {
        unreachable!()
    }
    async fn insert_if_no_active(&self, _key: &SigningKey) -> Result<bool> {
        unreachable!()
    }
    async fn find_active(&self) -> Result<Option<SigningKey>> {
        unreachable!()
    }
    async fn list_published(&self) -> Result<Vec<SigningKey>> {
        unreachable!()
    }
    async fn find_by_kid(&self, kid: &str) -> Result<Option<SigningKey>> {
        Ok((kid == self.0.kid).then(|| self.0.clone()))
    }
    async fn list_all(&self) -> Result<Vec<SigningKey>> {
        unreachable!()
    }
    async fn update_status(&self, _kid: &str, _status: SigningKeyStatus) -> Result<()> {
        unreachable!()
    }
    async fn delete(&self, _kid: &str) -> Result<()> {
        unreachable!()
    }
}

/// The revocation list: the jti values given at construction.
struct FakeRevocations(Vec<String>);

#[async_trait]
impl RevokedAccessTokenRepository for FakeRevocations {
    async fn revoke(&self, _token: &RevokedAccessToken) -> Result<()> {
        unreachable!()
    }
    async fn is_revoked(&self, jti: &str) -> Result<bool> {
        Ok(self.0.iter().any(|revoked| revoked == jti))
    }
}

/// Only user actors are tested, and issuing from a session is not, so these stores are never read.
struct NoClients;
struct NoPermissions;
struct NoMemberships;

#[async_trait]
impl ClientRepository for NoClients {
    async fn find_by_client_id(
        &self,
        _tenant_id: TenantId,
        _client_id: &str,
    ) -> Result<Option<Client>> {
        unreachable!()
    }
    async fn create(&self, _client: &Client) -> Result<()> {
        unreachable!()
    }
    async fn list(&self, _tenant_id: TenantId) -> Result<Vec<Client>> {
        unreachable!()
    }
    async fn update(&self, _client: &Client) -> Result<()> {
        unreachable!()
    }
}

#[async_trait]
impl UserPermissionRepository for NoPermissions {
    async fn list_available_codes(&self) -> Result<Vec<String>> {
        unreachable!()
    }
    async fn list_codes_for_user(
        &self,
        _tenant_id: TenantId,
        _user_id: Uuid,
    ) -> Result<Vec<String>> {
        unreachable!()
    }
    async fn list_scoped_codes_for_user(&self, _user_id: Uuid) -> Result<Vec<(TenantId, String)>> {
        unreachable!()
    }
    async fn has_permission(
        &self,
        _tenant_id: TenantId,
        _user_id: Uuid,
        _code: &str,
    ) -> Result<bool> {
        unreachable!()
    }
    async fn grant(
        &self,
        _tenant_id: TenantId,
        _user_id: Uuid,
        _code: &str,
        _granted_at: OffsetDateTime,
    ) -> Result<()> {
        unreachable!()
    }
    async fn revoke(&self, _tenant_id: TenantId, _user_id: Uuid, _code: &str) -> Result<()> {
        unreachable!()
    }
    async fn revoke_all_for_user_in_tenant(
        &self,
        _tenant_id: TenantId,
        _user_id: Uuid,
    ) -> Result<Vec<String>> {
        unreachable!()
    }
}

#[async_trait]
impl TenantMembershipRepository for NoMemberships {
    async fn create(&self, _membership: &TenantMembership) -> Result<()> {
        unreachable!()
    }
    async fn find(&self, _tenant_id: TenantId, _user_id: Uuid) -> Result<Option<TenantMembership>> {
        unreachable!()
    }
    async fn is_active_member(&self, _tenant_id: TenantId, _user_id: Uuid) -> Result<bool> {
        unreachable!()
    }
    async fn find_by_invitation_token_hash(
        &self,
        _token_hash: &str,
    ) -> Result<Option<TenantMembership>> {
        unreachable!()
    }
    async fn activate(&self, _tenant_id: TenantId, _user_id: Uuid) -> Result<()> {
        unreachable!()
    }
    async fn update_status(
        &self,
        _tenant_id: TenantId,
        _user_id: Uuid,
        _status: MembershipStatus,
    ) -> Result<()> {
        unreachable!()
    }
    async fn delete(&self, _tenant_id: TenantId, _user_id: Uuid) -> Result<()> {
        unreachable!()
    }
}

struct Harness {
    service: ManagementTokenService,
    tenant: TenantContext,
    user_id: Uuid,
    users: Arc<FakeUsers>,
    private_pem: String,
}

const REVOKED_JTI: &str = "revoked-jti";

fn harness() -> Harness {
    let w = SignInWorld::setup();
    let (private_pem, public_pem) = generate_ec_keypair().expect("generate a test key");
    let key = SigningKey {
        kid: KID.to_string(),
        algorithm: "ES256".to_string(),
        public_key: public_pem,
        private_key_encrypted: String::new(),
        status: SigningKeyStatus::Active,
        not_before: now(),
        not_after: now() + time::Duration::days(30),
        created_at: now(),
        updated_at: now(),
    };
    let keys: Arc<dyn SigningKeyRepository> = Arc::new(FakeKeys(key));
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let lifetimes = TokenLifetimes {
        access: StdDuration::from_secs(300),
        id: StdDuration::from_secs(300),
        refresh: StdDuration::from_secs(3600),
        management: StdDuration::from_secs(300),
    };
    let service = ManagementTokenService::new(
        Arc::new(AdminAccessService::new(
            Arc::new(FakeSsoSessions::default()),
            w.users.clone(),
            Arc::new(NoPermissions),
            Arc::new(NoMemberships),
            clock.clone(),
        )),
        Arc::new(TokenSigner::new(
            Arc::new(KeyService::new(keys.clone(), clock.clone(), [7u8; 32])),
            BASE_ISSUER.to_string(),
            lifetimes,
        )),
        keys,
        w.users.clone(),
        Arc::new(NoClients),
        Arc::new(FakeRevocations(vec![REVOKED_JTI.to_string()])),
        clock,
        StdDuration::from_secs(CLOCK_SKEW_SECS as u64),
    );
    Harness {
        service,
        tenant: w.tenant,
        user_id: w.user().id,
        users: w.users.clone(),
        private_pem,
    }
}

impl Harness {
    fn issuer(&self) -> String {
        crate::domain::issuer::tenant_issuer(BASE_ISSUER, self.tenant.tenant_id())
    }

    /// Claims of a valid management token for the user, holding `idp.users:read`.
    fn claims(&self) -> AccessTokenClaims {
        let issuer = self.issuer();
        AccessTokenClaims {
            aud: management_audience(&issuer),
            iss: issuer,
            sub: self.user_id.to_string(),
            client_id: String::new(),
            scope: String::new(),
            exp: now().unix_timestamp() + 300,
            iat: now().unix_timestamp(),
            jti: "fresh-jti".to_string(),
            sub_type: None,
            perms: Some("idp.users:read".to_string()),
            cnf: None,
        }
    }

    fn sign(&self, claims: &AccessTokenClaims) -> String {
        jwt::sign(&self.private_pem, KID, "at+jwt", "ES256", claims).expect("sign a test token")
    }

    async fn authenticate(&self, claims: &AccessTokenClaims) -> ManagementAccess {
        let token = self.sign(claims);
        self.service.authenticate(self.tenant, Some(&token)).await
    }
}

fn granted(access: &ManagementAccess) -> bool {
    matches!(access, ManagementAccess::Granted(_))
}

#[tokio::test]
async fn an_unexpired_token_of_an_active_user_is_granted() {
    let h = harness();
    match h.authenticate(&h.claims()).await {
        ManagementAccess::Granted(principal) => {
            assert_eq!(principal.actor, AdminActor::User(h.user_id));
            assert_eq!(principal.permission_codes, ["idp.users:read"]);
        }
        other => panic!("expected Granted, got {other:?}"),
    }
}

/// Expiry allows the clock skew: a token is refused once `exp + skew` is not after now.
#[tokio::test]
async fn a_token_is_refused_once_past_its_expiry_and_the_clock_skew() {
    let h = harness();
    let mut claims = h.claims();
    claims.exp = now().unix_timestamp() - CLOCK_SKEW_SECS + 1;
    assert!(granted(&h.authenticate(&claims).await), "inside the skew");
    claims.exp = now().unix_timestamp() - CLOCK_SKEW_SECS;
    assert_eq!(
        h.authenticate(&claims).await,
        ManagementAccess::Unauthenticated
    );
}

#[tokio::test]
async fn a_revoked_token_is_refused() {
    let h = harness();
    let mut claims = h.claims();
    claims.jti = REVOKED_JTI.to_string();
    assert_eq!(
        h.authenticate(&claims).await,
        ManagementAccess::Unauthenticated
    );
}

#[tokio::test]
async fn a_token_for_userinfo_is_refused() {
    let h = harness();
    let mut claims = h.claims();
    claims.aud = userinfo_audience(&h.issuer());
    assert_eq!(
        h.authenticate(&claims).await,
        ManagementAccess::Unauthenticated
    );
}

#[tokio::test]
async fn a_token_issued_for_another_tenant_is_refused() {
    let h = harness();
    let other: TenantId = Uuid::now_v7().into();
    let other_issuer = crate::domain::issuer::tenant_issuer(BASE_ISSUER, other);
    let mut claims = h.claims();
    claims.aud = management_audience(&other_issuer);
    claims.iss = other_issuer;
    assert_eq!(
        h.authenticate(&claims).await,
        ManagementAccess::Unauthenticated
    );
}

#[tokio::test]
async fn a_token_without_the_at_jwt_type_is_refused() {
    let h = harness();
    let token = jwt::sign(&h.private_pem, KID, "JWT", "ES256", &h.claims()).unwrap();
    assert_eq!(
        h.service.authenticate(h.tenant, Some(&token)).await,
        ManagementAccess::Unauthenticated
    );
}

#[tokio::test]
async fn a_disabled_user_is_refused_for_the_rest_of_the_token_lifetime() {
    let h = harness();
    h.users.rows.lock().unwrap()[0].status = UserStatus::Disabled;
    assert_eq!(
        h.authenticate(&h.claims()).await,
        ManagementAccess::Unauthenticated
    );
}

#[tokio::test]
async fn a_valid_token_without_the_required_permission_is_forbidden() {
    let h = harness();
    let token = h.sign(&h.claims());
    assert_eq!(
        h.service
            .authorize(h.tenant, Some(&token), "idp.users:write")
            .await,
        ManagementAccess::Forbidden
    );
    assert!(granted(
        &h.service
            .authorize(h.tenant, Some(&token), "idp.users:read")
            .await
    ));
}
