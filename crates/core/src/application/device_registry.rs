//! The user's device list, and alerts for logins from unregistered devices (task #872. ADR-0071).
//!
//! # Flow
//!
//! 1. **Login**: all five login paths end with web setting the SSO session cookie. web attaches the device marker
//!    (cookie) to that response and calls [`DeviceRegistryService::observe_sign_in`]. This binds the device to the
//!    session, checks whether it is registered, and if not, records it in the audit log and sends an alert.
//! 2. **Registration**: the user calls [`DeviceRegistryService::register`] from "Devices" in "Account security".
//!    Allowed only **within 5 minutes after verifying the person with a passkey** (password confirmation doesn't count).
//! 3. **Revocation**: [`DeviceRegistryService::revoke`]. Also ends the login state created on that device.
//! 4. **Expiry**: devices unused for 180 days are removed by [`DeviceRegistryService::purge_unused`].
//!
//! Alerts ([`SecurityAlertSink`]) are sent only when `UNREGISTERED_DEVICE_ALERTS_ENABLED` of the user's home tenant
//! is enabled. The audit log records it regardless.
//!
//! # Don't block the login
//!
//! Whether binding, checking or alerting fails, the login has already succeeded (web has returned its response).
//! There is no way to refuse here, and it shouldn't. Failures are returned as errors and web logs them.

use crate::application::audit::{AuditService, RequestContext};
use crate::domain::audit::{AuditEventType, AuditResult};
use crate::domain::clock::Clock;
use crate::domain::crypto;
use crate::domain::effective_tenant_settings::EffectiveTenantSettings;
use crate::domain::error::DomainError;
use crate::domain::repositories::{
    RefreshTokenRepository, SsoSessionRepository, UserDeviceRepository, UserRepository,
};
use crate::domain::security_alert::{SecurityAlert, SecurityAlertKind, SecurityAlertSink};
use crate::domain::sso_session::{self, SsoSession};
use crate::domain::tenant::TenantId;
use crate::domain::tenant_context::TenantContext;
use crate::domain::user::User;
use crate::domain::user_device::{
    normalize_device_name, passkey_verified_recently, unused_device_cutoff, CountryCode, DeviceRef,
    UserDevice, OBSERVATION_WINDOW_SECS,
};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Request to bind a login (from web).
pub struct ObserveSignIn<'a> {
    /// Value of the SSO session cookie web just set (plaintext).
    pub sso_session_id: &'a str,
    /// Device marker (cookie value). `None` if it didn't arrive.
    pub device_token: Option<&'a str>,
    /// `CF-IPCountry` (only values web judged trustworthy).
    pub country: Option<&'a str>,
}

/// Result of binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserveOutcome {
    /// It was a registered device.
    Registered,
    /// It was an unregistered device (recorded in the audit log and alerted if enabled).
    Unregistered,
    /// Did nothing (no session, stale, or already bound).
    Ignored,
}

/// What is shown in the "Devices" section.
#[derive(Debug, Clone)]
pub struct DeviceOverview {
    /// Registration of the browser being used now (`None` if not registered).
    pub current_device_id: Option<Uuid>,
    /// Whether the current browser has a device marker (without one it can't be registered).
    pub current_device_identified: bool,
    /// Whether the passkey identity verification is still valid (if so, "register this device" can be pressed directly).
    pub passkey_fresh: bool,
    pub devices: Vec<UserDevice>,
    /// Whether alerts for "unregistered devices" are enabled in this organization (to vary guidance on screen).
    pub alerts_enabled: bool,
}

#[derive(Debug)]
pub enum DeviceOverviewOutcome {
    Ok(Box<DeviceOverview>),
    SessionExpired,
    Internal(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterDeviceOutcome {
    Registered,
    /// More than 5 minutes since verifying with a passkey (or never verified with a passkey).
    PasskeyRequired,
    /// This browser is already registered.
    AlreadyRegistered,
    /// Name empty, too long, or containing control characters.
    InvalidName,
    /// This browser has no device marker (doesn't accept cookies, etc.).
    DeviceUnidentified,
    SessionExpired,
    Internal(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum RevokeDeviceOutcome {
    /// Revoked (ended `sessions` login states created on that device).
    Revoked {
        sessions: usize,
    },
    NotFound,
    SessionExpired,
    Internal(String),
}

pub struct DeviceRegistryService {
    devices: Arc<dyn UserDeviceRepository>,
    sso_sessions: Arc<dyn SsoSessionRepository>,
    users: Arc<dyn UserRepository>,
    refresh_tokens: Arc<dyn RefreshTokenRepository>,
    settings: Arc<dyn EffectiveTenantSettings>,
    alerts: Arc<dyn SecurityAlertSink>,
    audit: Arc<AuditService>,
    clock: Arc<dyn Clock>,
}

/// The current authenticated session and user.
struct ActiveSession {
    session: SsoSession,
    user: User,
}

impl DeviceRegistryService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub fn new(
        devices: Arc<dyn UserDeviceRepository>,
        sso_sessions: Arc<dyn SsoSessionRepository>,
        users: Arc<dyn UserRepository>,
        refresh_tokens: Arc<dyn RefreshTokenRepository>,
        settings: Arc<dyn EffectiveTenantSettings>,
        alerts: Arc<dyn SecurityAlertSink>,
        audit: Arc<AuditService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            devices,
            sso_sessions,
            users,
            refresh_tokens,
            settings,
            alerts,
            audit,
            clock,
        }
    }

    pub fn tenant_context(tenant_id: TenantId) -> TenantContext {
        TenantContext::new(tenant_id)
    }

    /// Binds the device to a session that just logged in and checks whether it is registered.
    pub async fn observe_sign_in(
        &self,
        cmd: ObserveSignIn<'_>,
        ctx: &RequestContext,
    ) -> Result<ObserveOutcome, DomainError> {
        let now = self.clock.now();
        let session_hash = crypto::sha256_hex(cmd.sso_session_id);
        let Some(session) = self.sso_sessions.find_by_hash(&session_hash).await? else {
            return Ok(ObserveOutcome::Ignored);
        };
        // Only handle sessions that were just created (don't let a device be bound to an old session afterwards).
        if !session.is_valid_at(now)
            || now - session.created_at > Duration::seconds(OBSERVATION_WINDOW_SECS)
        {
            return Ok(ObserveOutcome::Ignored);
        }
        let Some(user) = self.users.find_by_id(session.user_id).await? else {
            return Ok(ObserveOutcome::Ignored);
        };
        let country = cmd.country.and_then(CountryCode::parse);
        let device = cmd.device_token.and_then(DeviceRef::from_token);

        let registered = match &device {
            Some(device) => {
                if !self
                    .devices
                    .link_session(&session_hash, device, country.as_ref(), now)
                    .await?
                {
                    // Already bound (a duplicate request for the same login). Don't alert twice.
                    return Ok(ObserveOutcome::Ignored);
                }
                self.devices.find(user.id, device).await?
            }
            None => None,
        };

        if let Some(registered) = registered {
            self.devices
                .touch(
                    registered.id,
                    now,
                    country.as_ref(),
                    ctx.ip_address.as_deref(),
                )
                .await?;
            return Ok(ObserveOutcome::Registered);
        }

        let first_seen = match &device {
            Some(device) => {
                !self
                    .devices
                    .seen_before(user.id, device, &session_hash)
                    .await?
            }
            None => true,
        };
        self.audit
            .record(
                AuditEventType::UnregisteredDeviceSignIn,
                AuditResult::Success,
                Some(user.tenant_id),
                Some(user.id),
                None,
                Some(&format!(
                    "first_seen={first_seen} device_cookie={} country={}",
                    device.is_some(),
                    country.as_ref().map(CountryCode::as_str).unwrap_or("-")
                )),
                ctx,
            )
            .await;
        self.alert(
            &user,
            SecurityAlertKind::UnregisteredDeviceSignIn {
                first_seen,
                methods: session.authentication_methods.clone(),
            },
            now,
            country,
            ctx,
            device.as_ref(),
        )
        .await;
        Ok(ObserveOutcome::Unregistered)
    }

    /// Contents of the "Devices" section.
    pub async fn overview(
        &self,
        sso_session_id: &str,
        device_token: Option<&str>,
    ) -> DeviceOverviewOutcome {
        let now = self.clock.now();
        let active = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return DeviceOverviewOutcome::SessionExpired,
            Err(e) => return DeviceOverviewOutcome::Internal(e),
        };
        let devices = match self.devices.list_for_user(active.user.id).await {
            Ok(rows) => rows,
            Err(e) => return DeviceOverviewOutcome::Internal(e.to_string()),
        };
        let current = device_token.and_then(DeviceRef::from_token);
        let current_device_id = current
            .as_ref()
            .and_then(|c| devices.iter().find(|d| &d.device == c))
            .map(|d| d.id);
        let passkey_fresh = match self.passkey_is_fresh(&active.session, now).await {
            Ok(fresh) => fresh,
            Err(e) => return DeviceOverviewOutcome::Internal(e.to_string()),
        };
        let alerts_enabled = match self
            .settings
            .unregistered_device_alerts_enabled(active.user.tenant_id)
            .await
        {
            Ok(enabled) => enabled,
            Err(e) => return DeviceOverviewOutcome::Internal(e.to_string()),
        };
        DeviceOverviewOutcome::Ok(Box::new(DeviceOverview {
            current_device_id,
            current_device_identified: current.is_some(),
            passkey_fresh,
            devices,
            alerts_enabled,
        }))
    }

    /// Registers the current browser as a device.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn register(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        device_token: Option<&str>,
        name: &str,
        country: Option<&str>,
        ctx: &RequestContext,
    ) -> RegisterDeviceOutcome {
        let now = self.clock.now();
        let active = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return RegisterDeviceOutcome::SessionExpired,
            Err(e) => return RegisterDeviceOutcome::Internal(e),
        };
        let Some(device) = device_token.and_then(DeviceRef::from_token) else {
            return RegisterDeviceOutcome::DeviceUnidentified;
        };
        let Some(name) = normalize_device_name(name) else {
            return RegisterDeviceOutcome::InvalidName;
        };
        match self.passkey_is_fresh(&active.session, now).await {
            Ok(true) => {}
            Ok(false) => return RegisterDeviceOutcome::PasskeyRequired,
            Err(e) => return RegisterDeviceOutcome::Internal(e.to_string()),
        }
        let country = country.and_then(CountryCode::parse);
        let registered = UserDevice::register(
            Uuid::now_v7(),
            active.user.id,
            device.clone(),
            name.clone(),
            ctx.user_agent.clone(),
            country.clone(),
            ctx.ip_address.clone(),
            now,
        );
        match self.devices.insert(&registered).await {
            Ok(()) => {}
            Err(DomainError::Conflict(_)) => return RegisterDeviceOutcome::AlreadyRegistered,
            Err(e) => return RegisterDeviceOutcome::Internal(e.to_string()),
        }
        self.audit
            .record(
                AuditEventType::DeviceRegistered,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(active.user.id),
                None,
                Some(&format!("device_id={}", registered.id)),
                ctx,
            )
            .await;
        self.alert(
            &active.user,
            SecurityAlertKind::DeviceRegistered { device_name: name },
            now,
            country,
            ctx,
            Some(&device),
        )
        .await;
        RegisterDeviceOutcome::Registered
    }

    /// Revokes a device registration and ends the login states created on that device.
    pub async fn revoke(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        device_id: Uuid,
        ctx: &RequestContext,
    ) -> RevokeDeviceOutcome {
        let now = self.clock.now();
        let active = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return RevokeDeviceOutcome::SessionExpired,
            Err(e) => return RevokeDeviceOutcome::Internal(e),
        };
        let removed = match self.devices.delete(active.user.id, device_id).await {
            Ok(Some(device)) => device,
            Ok(None) => return RevokeDeviceOutcome::NotFound,
            Err(e) => return RevokeDeviceOutcome::Internal(e.to_string()),
        };
        let sessions = match self
            .end_device_sessions(&active, &removed.device, now)
            .await
        {
            Ok(count) => count,
            Err(e) => return RevokeDeviceOutcome::Internal(e.to_string()),
        };
        self.audit
            .record(
                AuditEventType::DeviceRevoked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(active.user.id),
                None,
                Some(&format!("device_id={} sessions={sessions}", removed.id)),
                ctx,
            )
            .await;
        self.alert(
            &active.user,
            SecurityAlertKind::DeviceRevoked {
                device_name: removed.name.clone(),
            },
            now,
            None,
            ctx,
            Some(&removed.device),
        )
        .await;
        RevokeDeviceOutcome::Revoked { sessions }
    }

    /// Deletes registrations of devices unused for 180 days. Returns the number deleted.
    pub async fn purge_unused(&self) -> Result<usize, DomainError> {
        let now = self.clock.now();
        let expired = self
            .devices
            .delete_unused_before(unused_device_cutoff(now))
            .await?;
        let ctx = RequestContext {
            correlation_id: format!("device-expiry-{}", now.unix_timestamp()),
            ip_address: None,
            user_agent: None,
        };
        for device in &expired {
            let Some(user) = self.users.find_by_id(device.user_id).await? else {
                continue;
            };
            self.audit
                .record(
                    AuditEventType::DeviceExpired,
                    AuditResult::Success,
                    Some(user.tenant_id),
                    Some(user.id),
                    None,
                    Some(&format!("device_id={}", device.id)),
                    &ctx,
                )
                .await;
            self.alert(
                &user,
                SecurityAlertKind::DeviceExpired {
                    device_name: device.name.clone(),
                },
                now,
                None,
                &ctx,
                Some(&device.device),
            )
            .await;
        }
        Ok(expired.len())
    }

    /// Ends the current user's login states created on that device (excluding the session being viewed now).
    async fn end_device_sessions(
        &self,
        active: &ActiveSession,
        device: &DeviceRef,
        now: OffsetDateTime,
    ) -> Result<usize, DomainError> {
        let hashes = self
            .devices
            .sessions_for_device(active.user.id, device)
            .await?;
        let mut ended = 0;
        for hash in hashes {
            // Keep the current screen's session (don't kick the user off right after revoking their own device;
            // from then on that session is treated as "an unregistered device").
            if hash == active.session.session_hash {
                continue;
            }
            self.sso_sessions.delete(&hash).await?;
            // Also drop refresh tokens issued from those sessions (ADR-0044; deleting only the session rows would
            // let apps keep refreshing).
            self.refresh_tokens
                .revoke_all_for_session(active.user.id, &sso_session::sid_of(&hash), now)
                .await?;
            ended += 1;
        }
        Ok(ended)
    }

    /// Whether within 5 minutes after verifying with a passkey (right after a passkey login or passkey step-up).
    async fn passkey_is_fresh(
        &self,
        session: &SsoSession,
        now: OffsetDateTime,
    ) -> Result<bool, DomainError> {
        let verified_at = self
            .sso_sessions
            .passkey_verified_at(&session.session_hash)
            .await?;
        Ok(passkey_verified_recently(session, verified_at, now))
    }

    async fn active_session(
        &self,
        sso_session_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<ActiveSession>, String> {
        let hash = crypto::sha256_hex(sso_session_id);
        let session = match self.sso_sessions.find_by_hash(&hash).await {
            Ok(Some(s)) if s.is_valid_at(now) => s,
            Ok(_) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        match self.users.find_by_id(session.user_id).await {
            Ok(Some(user)) if user.is_active() => Ok(Some(ActiveSession { session, user })),
            Ok(_) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Sends an alert (when alerts are enabled in the home tenant, or the organization is limited to registered devices. task #916).
    /// If the setting can't be read, falls to the side of alerting.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    async fn alert(
        &self,
        user: &User,
        kind: SecurityAlertKind,
        now: OffsetDateTime,
        country: Option<CountryCode>,
        ctx: &RequestContext,
        device: Option<&DeviceRef>,
    ) {
        let alerts = self
            .settings
            .unregistered_device_alerts_enabled(user.tenant_id)
            .await;
        let required = self
            .settings
            .registered_device_required(user.tenant_id)
            .await;
        let enabled = match (alerts, required) {
            (Ok(alerts), Ok(required)) => Ok(alerts || required),
            (Err(e), _) | (_, Err(e)) => Err(e),
        };
        let enabled = match enabled {
            Ok(enabled) => enabled,
            Err(e) => {
                tracing::warn!(error = %e, "device alert setting could not be read; sending anyway");
                true
            }
        };
        if !enabled {
            return;
        }
        let username = user
            .preferred_username
            .clone()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| format!("利用者 {}", &user.sub.simple().to_string()[..8]));
        self.alerts
            .send(SecurityAlert {
                kind,
                tenant_id: user.tenant_id,
                user_id: user.id,
                username,
                occurred_at: now,
                country,
                ip_address: ctx.ip_address.clone(),
                user_agent: ctx.user_agent.clone(),
                group_key: device
                    .map(|d| d.as_str()[..16].to_string())
                    .unwrap_or_else(|| "no-device-cookie".to_string()),
            })
            .await;
    }
}

#[cfg(test)]
mod tests;
