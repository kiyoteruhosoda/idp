//! Repository traits (DIP boundary).
//!
//! The Application layer depends only on these traits, and the Infrastructure layer (sqlx)
//! implements them. `#[async_trait]` is used so they can be injected as trait objects
//! (`Arc<dyn ...>`). Methods are extended as needed when each phase is implemented.
//!
//! # Tenant isolation (ADR-0009 §8)
//!
//! MariaDB has no RLS, so the app layer is the only isolation defense. Methods that read or search
//! tenant-scoped tables take `tenant_id: TenantId`, and implementations always include it in the
//! WHERE clause. The following intentionally take no tenant_id:
//!
//! - **Resolving a user by a globally unique key** (`users.id` / `users.sub`): with guest
//!   participation (§3) the flow's tenant ≠ the home tenant, so the tenant boundary is enforced by
//!   membership checks and the home check (the use case's responsibility).
//! - **SSO sessions**: designed to be shared per host (§8). The boundary is enforced by membership
//!   verification.
//! - **Per-user security operations** (revoking all sessions, all codes / refresh tokens):
//!   these act on the user's own state, and revoking everything across tenants is the safe side.
//! - **Tables without a tenant column** (signing keys, jti revocation list, TOTP, WebAuthn,
//!   challenges).
#![allow(dead_code)]

use crate::domain::account::{AccountFilter, AccountPage, AccountRef, ServiceAccount};
use crate::domain::application::{
    AccountAssignment, Application, ApplicationAssignment, ApplicationBinding,
    ApplicationUserFacts, AssignedServiceAccount, AssignedUser, BindingTarget,
};
use crate::domain::application_log::{
    ApplicationLogEntry, ApplicationLogFilter, ApplicationLogRecord,
};
use crate::domain::audit::{AuditEvent, AuditLogEntry, AuditLogFilter};
use crate::domain::auth_session::{
    AuthSession, AuthSessionIdHash, AuthenticationCompletion, HandoffExchange, HandoffHandleHash,
    PasswordVerification,
};
use crate::domain::authentication_policy::{AuthenticationPolicy, LockoutPolicy};
use crate::domain::authorization_code::{AuthorizationCode, AuthorizationCodeHash};
use crate::domain::backchannel_logout::BackchannelLogoutDelivery;
use crate::domain::client::Client;
use crate::domain::consent::ClientConsent;
use crate::domain::email_verification::EmailVerificationToken;
use crate::domain::error::Result;
use crate::domain::external_idp::{
    ExternalIdentity, ExternalIdentityProvider, ExternalLoginRequest,
};
use crate::domain::login_identifier::{LoginIdentifierMatch, UserLoginIdentifier};
use crate::domain::paging::{Page, PageRequest};
use crate::domain::passkey_challenge::PasskeyChallenge;
use crate::domain::password_reset::PasswordResetToken;
use crate::domain::refresh_token::RefreshToken;
use crate::domain::resource::ProtectedResource;
use crate::domain::revoked_access_token::RevokedAccessToken;
use crate::domain::saml_service_provider::SamlServiceProvider;
use crate::domain::saml_sso_request::SamlSsoRequest;
use crate::domain::session_key::SessionKeyBinding;
use crate::domain::sign_in_history::{SignInAppUse, SignInFailure, SignInRecord, SignInSuccess};
use crate::domain::signing_key::SigningKey;
use crate::domain::ssh_key::{DistributedSshKey, UserSshKey};
use crate::domain::sso_session::SsoSession;
use crate::domain::system_setting::SystemSetting;
use crate::domain::tenant::{Tenant, TenantId};
use crate::domain::tenant_domain::TenantDomain;
use crate::domain::tenant_membership::{TenantMemberFilter, TenantMemberPage, TenantMembership};
use crate::domain::tenant_setting::{TenantOverridesAcrossTenants, TenantSetting};
use crate::domain::totp_secret::TotpSecret;
use crate::domain::user::{LoginFailureRecord, User};
use crate::domain::user_authenticator::{
    AuthenticatorStatus, AuthenticatorType, UserAuthenticator,
};
use crate::domain::user_device::{CountryCode, DeviceRef, UserDevice};
use crate::domain::values::{
    ApplicationStatus, AssignmentMode, AuthenticationMethod, GrantType, MembershipStatus,
    ResourceStatus, SigningKeyStatus, UserStatus,
};
use crate::domain::webauthn_credential::WebAuthnCredential;
use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

mod applications;
mod audit;
mod authenticators;
mod clients;
mod sessions;
mod tenants;
mod tokens;
mod users;

pub use applications::*;
pub use audit::*;
pub use authenticators::*;
pub use clients::*;
pub use sessions::*;
pub use tenants::*;
pub use tokens::*;
pub use users::*;
