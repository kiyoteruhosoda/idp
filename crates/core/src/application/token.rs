//! Token issuance use case (`POST /token`, design spec §4.4, §5, §9.1).
//!
//! - `authorization_code` grant: client authentication -> atomic one-time consumption of the code ->
//!   various match checks -> PKCE S256 verification -> issue ID Token / Access Token (RS256).
//!   If the scope includes `offline_access`, a Refresh Token is issued too.
//! - `refresh_token` grant: client authentication -> Refresh Token verification -> rotation ->
//!   reuse detection -> issue new Access Token / ID Token.
//! - `client_credentials` grant (G4): client authentication -> grant permission check -> scope validation ->
//!   issue only an Access Token. It is a flow without a user, so **neither ID Token nor Refresh Token is issued**
//!   (OIDC Core defines the ID Token as "the result of end-user authentication", and it must not be issued to a principal
//!   that did not authenticate). `sub` is the client itself (`client_id`), and the `sub_type` claim makes this explicit
//!   so it is not confused with user-principal tokens.

use crate::application::application_access::{ApplicationAccessService, ApplicationGate};
use crate::application::audit::{AuditService, RequestContext};
use crate::application::client_authentication::{
    ClientAuthError, ClientAuthFailure, ClientAuthOutcome, ClientAuthenticator,
    PresentedClientCredentials,
};
use crate::application::dpop_proof_verification::{DpopProofFailure, DpopProofVerifier};
use crate::application::key_service::KeyService;
use crate::application::sign_in_history::log_history_error;
use crate::domain::application::{ApplicationAccess, BindingTarget};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::authorization_code::{AuthorizationCodeValue, CodeRedemptionRejection};
use crate::domain::client::Client;
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::dpop::VerifiedDpopProof;
use crate::domain::error::OAuthErrorCode;
use crate::domain::issuer::tenant_issuer;
use crate::domain::jwt;
use crate::domain::pkce;
use crate::domain::refresh_token::RefreshToken;
use crate::domain::repositories::{
    ApplicationRepository, AuthorizationCodeRepository, ClientPermissionRepository,
    ClientRepository, ProtectedResourceRepository, RefreshTokenRepository, SignInHistoryRepository,
    TenantRepository, UserRepository,
};
use crate::domain::tenant_context::TenantContext;
use crate::domain::values::{AuthenticationMethod, AuthenticationStrength, Scope};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

mod client_credentials;
mod code;
mod refresh;

/// ID Token claims (design spec §5.1). Optional claims are added according to scope.
#[derive(Debug, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub auth_time: i64,
    /// Included only when the authorization request had a `nonce` (OIDC Core 2 "should not be included if absent").
    /// ⚠ **Never include an empty string**: returning `""` to a party that did not send `nonce`
    /// makes strictly verifying implementations read it as "mismatch".
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub nonce: String,
    pub jti: String,
    /// SSO session identifier (OIDC Back-Channel Logout 1.0 §2.1. G5). RPs match this value against
    /// "which session the logout notification is for", and can revoke per session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Authentication strength (ADR-0043). One of the 2 reserved words. RPs can compare it with the value requested in `acr_values`
    /// to check whether the request took effect.
    ///
    /// **`None` means "unknown", not "single factor".** It happens only when exchanging a code / refresh token
    /// issued before this claim was introduced. Do not claim by guessing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Authentication methods actually used (RFC 8176. ADR-0043 decision 4).
    ///
    /// **Do not let it be used to judge strength.** Via an external IdP (`fed`), assay does not know what was used
    /// beyond it, so whether it was multi-factor cannot be read from the list of values. Judge by `acr`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Derives the ID Token's `acr` / `amr` from the recorded authentication methods (ADR-0043).
///
/// **If nothing is recorded, neither is included.** Reading an empty record as "authenticated with a single factor" would
/// claim something unknown. RPs can notice by the requested `acr` not coming back.
///
/// `amr` collapses duplicates (`email_otp` and `sms_otp` are both `otp` in RFC 8176).
fn authentication_claims(
    methods: Option<&Vec<AuthenticationMethod>>,
) -> (Option<String>, Option<Vec<String>>) {
    let Some(methods) = methods.filter(|m| !m.is_empty()) else {
        return (None, None);
    };
    let acr = AuthenticationStrength::from_methods(methods)
        .acr()
        .to_string();
    let mut amr: Vec<String> = Vec::with_capacity(methods.len());
    for value in methods.iter().map(|m| m.amr()) {
        if !amr.iter().any(|v| v == value) {
            amr.push(value.to_string());
        }
    }
    (Some(acr), Some(amr))
}

/// Value of the `sub_type` claim: the principal is the client itself (`client_credentials` grant. G4).
///
/// When the claim is absent, it is an end-user principal (conventional tokens). Distinguishing by **presence** rather than value
/// lets tokens issued before this claim was introduced continue to be treated as user principals.
pub const SUBJECT_TYPE_CLIENT: &str = "client";

/// Access Token claims (design spec §5.2). `aud` is fixed to `/userinfo`.
#[derive(Debug, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub client_id: String,
    pub scope: String,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    /// Principal kind (G4). Only tokens issued via `client_credentials` have
    /// [`SUBJECT_TYPE_CLIENT`]. Omitted = end-user principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_type: Option<String>,
    /// Permission codes for assay's own admin API (space-separated. ADR-0037).
    ///
    /// **Included only in tokens whose `aud` is [`management_audience`].** Permission codes are for protecting assay's
    /// API, not other resource servers' permission systems (ADR-0033). Fixing `aud` to
    /// the admin API removes any path for permission codes to flow into tokens for external apps.
    ///
    /// It is separated from the OIDC `scope` for the same reason. `scope` is a value used to control ID claims, and
    /// RPs may depend on its content. Mixing them would leak admin permissions into RPs' authorization decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perms: Option<String>,
    /// The key bound via DPoP (`cnf.jkt` of RFC 9449 §6.1. ADR-0075). A token with it can only be used together with
    /// a proof from that key. Omitted = not bound (Bearer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<KeyConfirmation>,
}

/// The access token's `cnf` (confirmation method of RFC 7800). assay only puts DPoP's `jkt` in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyConfirmation {
    /// The key's JWK Thumbprint (RFC 7638. base64url of SHA-256).
    pub jkt: String,
}

impl AccessTokenClaims {
    /// Fingerprint of the DPoP-bound key (`cnf.jkt`). A Bearer token if absent.
    pub fn dpop_jkt(&self) -> Option<&str> {
        self.cnf.as_ref().map(|c| c.jkt.as_str())
    }

    /// Whether the principal is the client itself (whether the token was issued via `client_credentials`).
    pub fn subject_is_client(&self) -> bool {
        self.sub_type.as_deref() == Some(SUBJECT_TYPE_CLIENT)
    }
}

/// Builds the `aud` of an Access Token for `/userinfo` (issuer without trailing slash).
pub fn userinfo_audience(issuer: &str) -> String {
    format!("{issuer}/userinfo")
}

/// Builds the `aud` of an Access Token for assay's own admin API (ADR-0037).
///
/// The key point is making it a different value from the one for `/userinfo`. With the same `aud`, an RP could carry a token
/// received at user sign-in straight into the admin API (even though it would not pass with empty `perms`,
/// the premise "the audience matches" should not be shared with the admin side).
pub fn management_audience(issuer: &str) -> String {
    format!("{issuer}/admin")
}

#[derive(Debug, Default)]
pub struct TokenCommand {
    pub grant_type: Option<String>,
    /// For the `authorization_code` grant only.
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    /// The presented client credentials (`Authorization: Basic` / body `client_id`, `client_secret`).
    pub credentials: PresentedClientCredentials,
    /// For the `refresh_token` grant only.
    pub refresh_token: Option<String>,
    /// Scopes requested in the `client_credentials` grant (space-separated). When omitted, the default set is derived from the client's
    /// registered scopes (G4).
    pub scope: Option<String>,
    /// The requested resource indicator (RFC 8707 `resource`. ADR-0037).
    ///
    /// System clients calling assay's admin API specify `{issuer}/admin` to
    /// receive an admin token. When omitted, a token for `/userinfo` is issued as before.
    /// **The caller is made to write which one it wants** because implicitly switching what is issued based on the client's registered
    /// permissions would change the token's `aud` the moment a single permission is granted.
    pub resource: Option<String>,
    /// The proof from the `DPoP` header (RFC 9449. ADR-0075). Looked at only for `authorization_code` and `refresh_token`.
    pub dpop_proof: Option<String>,
}

/// Errors of the token endpoint (returned in RFC 6749 §5.2 format).
#[derive(Debug)]
pub struct TokenError {
    pub code: OAuthErrorCode,
    pub description: String,
}

impl TokenError {
    fn new(code: OAuthErrorCode, description: &str) -> Self {
        Self {
            code,
            description: description.to_string(),
        }
    }
}

pub struct IssuedTokens {
    pub access_token: String,
    /// Issued only for grants that authenticated a user (`authorization_code` / `refresh_token`).
    /// `None` for `client_credentials` since there is no user (G4).
    pub id_token: Option<String>,
    pub expires_in: u64,
    pub scope: String,
    /// Issued only when the `offline_access` scope is included.
    pub refresh_token: Option<String>,
    /// Whether it was bound to a key via DPoP (`token_type` is returned as `DPoP`. RFC 9449 §5).
    pub bound_to_key: bool,
}

/// How long each kind of token this IdP signs stays valid (design spec §5, ADR-0037).
///
/// The four lifetimes come from separate settings, but they are always read together as one value: which one applies
/// is decided by the kind of token being signed, not by who signs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenLifetimes {
    /// Access tokens for `/userinfo` and registered audiences.
    pub access: std::time::Duration,
    /// ID Tokens.
    pub id: std::time::Duration,
    /// Refresh tokens (issued with `offline_access`). Rotation carries the expiry over instead of sliding it.
    pub refresh: std::time::Duration,
    /// Access tokens for the admin API (`resource={issuer}/admin`, ADR-0037). Kept shorter than `access`.
    pub management: std::time::Duration,
}

pub struct TokenService {
    clients: Arc<dyn ClientRepository>,
    users: Arc<dyn UserRepository>,
    /// Held to look at the state of the user's **home** tenant (ADR-0009 §8). Resolution of the requested tenant
    /// is already done by presentation (`TenantResolver`), so only the home tenant is looked at here.
    tenants: Arc<dyn TenantRepository>,
    codes: Arc<dyn AuthorizationCodeRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    /// Admin API permission codes held by system clients (ADR-0037). Looked up only for `client_credentials`
    /// with the admin API specified in `resource`.
    client_permissions: Arc<dyn ClientPermissionRepository>,
    /// Registered audiences (values placed in `aud`. ADR-0042). Looked up only for `client_credentials`
    /// with something other than assay itself specified in `resource`.
    resources: Arc<dyn ProtectedResourceRepository>,
    /// Apps and their identities/assignments (ADR-0059). Looks up whether an admin API token may be issued to a
    /// service account without permission codes (= whether it is some app's identity), and whether an audience token may be issued
    /// (= whether it is assigned to the audience's app).
    applications: Arc<dyn ApplicationRepository>,
    /// Whether the user may use the app (ADR-0054). Rechecked not only when issuing a code but **on every refresh**
    /// (task #582), so that removed people or stopped apps do not keep getting new tokens
    /// with the refresh tokens they hold.
    application_access: Arc<ApplicationAccessService>,
    keys: Arc<KeyService>,
    /// Client authentication (secret matching, assertion verification). Per-method branching is
    /// consolidated in `client_authentication` (ADR-0030).
    client_auth: Arc<ClientAuthenticator>,
    /// DPoP proofs (ADR-0075). Used only for `authorization_code` and `refresh_token`.
    dpop: Arc<DpopProofVerifier>,
    audit: Arc<AuditService>,
    /// Sign-in history the user sees (task #879). Which apps tokens were issued to, and how refresh was used.
    sign_in_history: Arc<dyn SignInHistoryRepository>,
    clock: Arc<dyn Clock>,
    /// Base issuer (`https://<host>`). `iss` is composed per tenant as `<base>/<tenant_id>`
    /// (ADR-0009 §6. `domain::issuer::tenant_issuer`).
    base_issuer: String,
    lifetimes: TokenLifetimes,
}

impl TokenService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        clients: Arc<dyn ClientRepository>,
        users: Arc<dyn UserRepository>,
        tenants: Arc<dyn TenantRepository>,
        codes: Arc<dyn AuthorizationCodeRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        client_permissions: Arc<dyn ClientPermissionRepository>,
        resources: Arc<dyn ProtectedResourceRepository>,
        applications: Arc<dyn ApplicationRepository>,
        application_access: Arc<ApplicationAccessService>,
        keys: Arc<KeyService>,
        client_auth: Arc<ClientAuthenticator>,
        dpop: Arc<DpopProofVerifier>,
        audit: Arc<AuditService>,
        sign_in_history: Arc<dyn SignInHistoryRepository>,
        clock: Arc<dyn Clock>,
        base_issuer: String,
        lifetimes: TokenLifetimes,
    ) -> Self {
        Self {
            clients,
            users,
            tenants,
            codes,
            refresh_tokens,
            client_permissions,
            resources,
            applications,
            application_access,
            keys,
            client_auth,
            dpop,
            audit,
            sign_in_history,
            clock,
            base_issuer,
            lifetimes,
        }
    }

    /// Sign-in history: a used-up refresh token came again (task #879).
    async fn note_refresh_reuse(
        &self,
        stored: &RefreshToken,
        client_id: &str,
        now: time::OffsetDateTime,
    ) {
        if let Some(sid) = stored.sid.as_deref() {
            log_history_error(
                self.sign_in_history
                    .record_refresh_reuse(sid, client_id, now)
                    .await,
                "refresh reuse",
            );
        }
    }

    pub async fn exchange(
        &self,
        tenant: TenantContext,
        cmd: TokenCommand,
        ctx: &RequestContext,
    ) -> Result<IssuedTokens, TokenError> {
        // Only `client_credentials` interprets `resource` (RFC 8707) (ADR-0037).
        // Grants that authenticated a user never issue admin tokens, so silently ignoring it would cause
        // a failure whose cause is invisible from the requesting side: "asked for an admin token, got one for `/userinfo`, and got 401 at the admin API".
        // Refuse at request time.
        if cmd
            .resource
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty())
            && cmd.grant_type.as_deref() != Some("client_credentials")
        {
            return Err(TokenError::new(
                OAuthErrorCode::InvalidTarget,
                "the `resource` parameter is only supported for the client_credentials grant",
            ));
        }
        match cmd.grant_type.as_deref() {
            Some("authorization_code") => {
                let proof = self.verify_dpop_proof(tenant, &cmd).await?;
                self.exchange_code(tenant, cmd, proof, ctx).await
            }
            Some("refresh_token") => {
                let proof = self.verify_dpop_proof(tenant, &cmd).await?;
                self.exchange_refresh_token(tenant, cmd, proof, ctx).await
            }
            Some("client_credentials") => self.issue_client_credentials(tenant, cmd, ctx).await,
            _ => Err(TokenError::new(
                OAuthErrorCode::UnsupportedGrantType,
                "grant_type must be `authorization_code`, `refresh_token` or `client_credentials`",
            )),
        }
    }

    /// Verifies the proof in the `DPoP` header (ADR-0075). `None` if absent (issued as Bearer, as before).
    ///
    /// Looked at before processing the grant. A broken proof (e.g. device clock skew) alone should not use up the authorization
    /// code: the app can rebuild and resend it.
    async fn verify_dpop_proof(
        &self,
        tenant: TenantContext,
        cmd: &TokenCommand,
    ) -> Result<Option<VerifiedDpopProof>, TokenError> {
        let Some(proof) = cmd.dpop_proof.as_deref() else {
            return Ok(None);
        };
        let token_endpoint = format!(
            "{}/token",
            tenant_issuer(&self.base_issuer, tenant.tenant_id())
        );
        match self.dpop.verify(proof, "POST", &token_endpoint, None).await {
            Ok(verified) => Ok(Some(verified)),
            Err(DpopProofFailure::Rejected(rejection)) => Err(TokenError::new(
                OAuthErrorCode::InvalidDpopProof,
                rejection.reason(),
            )),
            Err(DpopProofFailure::Unavailable(e)) => Err(internal(&e)),
        }
    }

    async fn sign_id_token(&self, claims: &IdTokenClaims) -> Result<String, TokenError> {
        let key = self
            .keys
            .active_signing_key()
            .await
            .map_err(|e| internal(&e))?;
        jwt::sign(&key.private_pem, &key.kid, "JWT", &key.algorithm, claims)
            .map_err(|e| internal(&e))
    }

    async fn sign_access_token(&self, claims: &AccessTokenClaims) -> Result<String, TokenError> {
        let key = self
            .keys
            .active_signing_key()
            .await
            .map_err(|e| internal(&e))?;
        jwt::sign(&key.private_pem, &key.kid, "at+jwt", &key.algorithm, claims)
            .map_err(|e| internal(&e))
    }

    /// Client authentication (design spec §4.4, RFC 6749 §2.3.1).
    ///
    /// Both the choice of credentials to check (Basic / body / assertion) and the check itself are
    /// consolidated in `client_authentication` (G3, ADR-0030). This only handles audit recording.
    async fn authenticate_client(
        &self,
        tenant: TenantContext,
        client: &Client,
        cmd: &TokenCommand,
        ctx: &RequestContext,
    ) -> Result<(), TokenError> {
        match self
            .client_auth
            .authenticate(tenant, client, &cmd.credentials)
            .await
        {
            // Public clients (`none`) pass without authentication.
            Ok(ClientAuthOutcome::NotRequired | ClientAuthOutcome::Authenticated) => Ok(()),
            Err(ClientAuthError::Failed(failure)) => Err(self
                .client_auth_failed(tenant, &client.client_id, failure.as_str(), ctx)
                .await),
            Err(ClientAuthError::Internal(message)) => Err(internal(&message)),
        }
    }

    async fn load_active_client(
        &self,
        tenant: TenantContext,
        client_id: &str,
        ctx: &RequestContext,
    ) -> Result<Client, TokenError> {
        match self
            .clients
            .find_by_client_id(tenant.tenant_id(), client_id)
            .await
        {
            Ok(Some(c)) if c.is_active() => Ok(c),
            Ok(Some(_)) => Err(self
                .client_auth_failed(tenant, client_id, "client_not_active", ctx)
                .await),
            Ok(None) => Err(self
                .client_auth_failed(tenant, client_id, "unknown_client", ctx)
                .await),
            Err(e) => Err(internal(&e)),
        }
    }

    /// Whether the user may be issued tokens (common to both grants. Both code exchange and refresh go through this).
    ///
    /// In addition to the user's own status, also checks that **the home tenant is `ACTIVE`** (ADR-0009 §8).
    /// Disabling a tenant is an operation that stops that organization's use, and it would not count as stopped if refreshing
    /// with issued refresh tokens kept working. The disabled tenant's own `/{tenant_id}/token` is
    /// stopped with 404 by `TenantResolver`, but `/{tenant_id}/token` of **other tenants** where that user participates as a guest
    /// is alive, and only this check blocks it.
    ///
    /// **Looks at the DB every time without a cache.** This is a revocation-like check, and disabling should take effect immediately
    /// (putting it in the tenant resolution TTL cache would let refreshes pass for up to the TTL). Token
    /// issuance already reads client, code/token, user and signing key, so one more primary-key lookup is enough.
    async fn load_active_user(
        &self,
        user_id: uuid::Uuid,
        _ctx: &RequestContext,
    ) -> Result<crate::domain::user::User, TokenError> {
        let user = match self.users.find_by_id(user_id).await {
            Ok(Some(u)) if u.is_active() => u,
            Ok(Some(_)) => {
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidGrant,
                    "user is not active",
                ))
            }
            Ok(None) => {
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidGrant,
                    "user no longer exists",
                ))
            }
            Err(e) => return Err(internal(&e)),
        };
        match self.tenants.find_by_id(user.tenant_id).await {
            Ok(Some(home)) if home.is_active() => Ok(user),
            // Missing (deleted with the tenant) and `DISABLED` are not distinguished. From the RP's view both are
            // "can no longer issue for this user", handled the same.
            Ok(_) => Err(TokenError::new(
                OAuthErrorCode::InvalidGrant,
                "the user's home tenant is not active",
            )),
            Err(e) => Err(internal(&e)),
        }
    }

    async fn client_auth_failed(
        &self,
        tenant: TenantContext,
        client_id: &str,
        reason: &str,
        ctx: &RequestContext,
    ) -> TokenError {
        self.audit
            .record(
                AuditEventType::ClientAuthenticationFailed,
                AuditResult::Failure,
                Some(tenant.tenant_id()),
                None,
                Some(client_id),
                Some(reason),
                ctx,
            )
            .await;
        TokenError::new(
            OAuthErrorCode::InvalidClient,
            "client authentication failed",
        )
    }
}

/// Resolves client_id with the Basic header taking precedence.
fn resolve_client_id(cmd: &TokenCommand) -> Result<String, TokenError> {
    // RFC 6749 §2.3.1: multiple authentication methods must not be used in one request (G3). Rejected before looking up the client.
    cmd.credentials.ensure_single_method().map_err(|_| {
        TokenError::new(
            OAuthErrorCode::InvalidRequest,
            "client credentials must be presented with a single authentication method",
        )
    })?;
    match cmd.credentials.resolve_client_id() {
        Ok(client_id) => Ok(client_id),
        Err(ClientAuthFailure::ClientIdMismatch) => Err(TokenError::new(
            OAuthErrorCode::InvalidRequest,
            "client_id mismatch between Authorization header and body",
        )),
        Err(_) => Err(TokenError::new(
            OAuthErrorCode::InvalidClient,
            "client authentication is required",
        )),
    }
}

/// Decides the scope of `client_credentials` (G4).
///
/// - With a request: all must be a subset of the client's registered scopes (same exact-match check as `/authorize`).
/// - Without a request: the default is the registered scopes **minus user-oriented scopes**. `openid` is
///   a scope requesting "end-user authentication", and `profile` / `email` refer to user claims,
///   meaningless in tokens without a user. `offline_access` is a Refresh Token request, and
///   this grant can re-present credentials (= no need to refresh), so it is always rejected.
fn resolve_client_credentials_scopes(
    client: &Client,
    requested: Option<&str>,
) -> Result<Vec<String>, TokenError> {
    let user_bound = [
        Scope::OpenId.as_str(),
        Scope::Profile.as_str(),
        Scope::Email.as_str(),
    ];
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let scopes: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
            if scopes.iter().any(|s| s == Scope::OfflineAccess.as_str()) {
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidScope,
                    "offline_access is not available for the client_credentials grant",
                ));
            }
            // User-oriented scopes are rejected even if requested. Dropping them when omitted but letting explicit requests
            // through would allow issuing **tokens that claim user claims without a user**.
            if scopes.iter().any(|s| user_bound.contains(&s.as_str())) {
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidScope,
                    "user-bound scopes are not available for the client_credentials grant",
                ));
            }
            if !client.allows_scopes(&scopes) {
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidScope,
                    "requested scope exceeds the scopes registered for this client",
                ));
            }
            Ok(scopes)
        }
        None => Ok(client
            .scopes
            .iter()
            .filter(|s| {
                s.as_str() != Scope::OfflineAccess.as_str() && !user_bound.contains(&s.as_str())
            })
            .cloned()
            .collect()),
    }
}

fn internal<E: std::fmt::Display>(e: &E) -> TokenError {
    tracing::error!(error = %e, "token endpoint internal error");
    TokenError {
        code: OAuthErrorCode::ServerError,
        description: "internal server error".to_string(),
    }
}

#[cfg(test)]
mod tests;
