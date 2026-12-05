//! SSH keys and devices on the security page: registering and revoking.

use super::*;

/// Contents of the "SSH keys" section (carried until rendering).
pub(super) struct SshKeysSection {
    pub(super) enabled: bool,
    pub(super) passkey_fresh: bool,
    pub(super) keys: Vec<SecuritySshKeyView>,
}

/// Registers an SSH public key (`POST /{tenant_id}/settings/security/register-ssh-key`. task #885).
///
/// Allowed only **within 5 minutes after a passkey check**. If not yet, redirect to the re-authentication screen (passkey only),
/// and on return the user pastes and presses again (the form contents are not carried over).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn register_ssh_key(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<RegisterSshKeyForm>,
) -> Response {
    let base = format!("{}/settings/security", tenant.prefix());
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    if !console_csrf_valid(&sso, &form.csrf_token, state.config.csrf_secret()) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "ssh key registration rejected: csrf token mismatch"
        );
        return see_other(&format!("{base}?error=csrf"));
    }
    // Refuse anything that looks like a private key here without passing it to the api (the pasted value goes nowhere; the api refuses with the same check).
    if form.public_key.contains("PRIVATE KEY") {
        tracing::warn!(
            correlation_id = %correlation.0,
            "ssh key registration refused: a private key was pasted"
        );
        return see_other(&format!("{base}?error=ssh-key-private#ssh-keys"));
    }
    if let Err(response) = step_up::require_step_up(
        &state,
        &correlation,
        &tenant,
        &headers,
        step_up::MANAGE_SSH_KEYS,
        &format!("{base}#ssh-keys"),
    )
    .await
    {
        return response;
    }

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let request = InternalAccountRegisterSshKeyRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
        public_key: form.public_key,
        name: form.name,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    let error = |code: &str| see_other(&format!("{base}?error={code}#ssh-keys"));
    match state
        .api
        .account_register_ssh_key(&ctx.correlation_id, &request)
        .await
    {
        Ok(InternalAccountRegisterSshKeyResponse::Registered { .. }) => {
            see_other(&format!("{base}?saved=ssh-key-registered#ssh-keys"))
        }
        Ok(InternalAccountRegisterSshKeyResponse::Disabled) => error("ssh-key-disabled"),
        Ok(InternalAccountRegisterSshKeyResponse::PasskeyRequired) => {
            error("ssh-key-passkey-required")
        }
        Ok(InternalAccountRegisterSshKeyResponse::InvalidName) => error("ssh-key-invalid-name"),
        Ok(InternalAccountRegisterSshKeyResponse::PrivateKey) => error("ssh-key-private"),
        Ok(InternalAccountRegisterSshKeyResponse::NotSecurityKey) => {
            error("ssh-key-not-security-key")
        }
        Ok(InternalAccountRegisterSshKeyResponse::Malformed) => error("ssh-key-malformed"),
        Ok(InternalAccountRegisterSshKeyResponse::AlreadyRegistered) => {
            error("ssh-key-already-registered")
        }
        Ok(InternalAccountRegisterSshKeyResponse::TooMany) => error("ssh-key-too-many"),
        Ok(InternalAccountRegisterSshKeyResponse::SessionExpired) => {
            found(&format!("{}/login", tenant.prefix()))
        }
        Ok(InternalAccountRegisterSshKeyResponse::Internal) => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "ssh key registration call to api failed");
            internal_call_status(&e).into_response()
        }
    }
}

/// Revokes an SSH public key (`POST /{tenant_id}/settings/security/revoke-ssh-key`. task #885).
///
/// Revocation too is only within 5 minutes of a passkey check (so a thief cannot remove the owner's key to lock them out).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn revoke_ssh_key(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<RevokeSshKeyForm>,
) -> Response {
    let base = format!("{}/settings/security", tenant.prefix());
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    if !console_csrf_valid(&sso, &form.csrf_token, state.config.csrf_secret()) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "ssh key revocation rejected: csrf token mismatch"
        );
        return see_other(&format!("{base}?error=csrf"));
    }
    if let Err(response) = step_up::require_step_up(
        &state,
        &correlation,
        &tenant,
        &headers,
        step_up::MANAGE_SSH_KEYS,
        &format!("{base}#ssh-keys"),
    )
    .await
    {
        return response;
    }

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let request = InternalAccountRevokeSshKeyRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
        key_id: form.key_id,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    match state
        .api
        .account_revoke_ssh_key(&ctx.correlation_id, &request)
        .await
    {
        Ok(InternalAccountRevokeSshKeyResponse::Revoked) => {
            see_other(&format!("{base}?saved=ssh-key-revoked#ssh-keys"))
        }
        Ok(InternalAccountRevokeSshKeyResponse::PasskeyRequired) => {
            see_other(&format!("{base}?error=ssh-key-passkey-required#ssh-keys"))
        }
        Ok(InternalAccountRevokeSshKeyResponse::NotFound) => {
            see_other(&format!("{base}?error=ssh-key-not-found#ssh-keys"))
        }
        Ok(InternalAccountRevokeSshKeyResponse::SessionExpired) => {
            found(&format!("{}/login", tenant.prefix()))
        }
        Ok(InternalAccountRevokeSshKeyResponse::Internal) => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "ssh key revocation call to api failed");
            internal_call_status(&e).into_response()
        }
    }
}

/// Contents of the "devices" section (carried until rendering).
#[expect(clippy::struct_excessive_bools, reason = "legacy")]
pub(super) struct DevicesSection {
    pub(super) devices: Vec<SecurityDeviceView>,
    pub(super) current_registered: bool,
    pub(super) current_identified: bool,
    pub(super) passkey_fresh: bool,
    pub(super) alerts_enabled: bool,
}

/// Registers the current browser as a device (`POST /{tenant_id}/settings/security/register-device`. task #872).
///
/// Allowed only **within 5 minutes after a passkey check**. If not yet, redirect to the re-authentication screen (passkey only),
/// carrying the typed name (`resume_device`) in the return destination. If the check is fresh and this browser is unregistered,
/// the returned screen submits the registration form automatically (task #916; it used to require pressing again, which got forgotten).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn register_device(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<RegisterDeviceForm>,
) -> Response {
    let base = format!("{}/settings/security", tenant.prefix());
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    if !console_csrf_valid(&sso, &form.csrf_token, state.config.csrf_secret()) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "device registration rejected: csrf token mismatch"
        );
        return see_other(&format!("{base}?error=csrf"));
    }
    // Re-authentication passable only by passkey (decided by the api; a password check does not satisfy it).
    // Carry the typed name to the return destination, and the returned screen completes registration automatically (task #916; one press).
    let resume = format!(
        "{base}?resume_device={}#devices",
        percent_encoding::utf8_percent_encode(form.name.trim(), percent_encoding::NON_ALPHANUMERIC)
    );
    if let Err(response) = step_up::require_step_up(
        &state,
        &correlation,
        &tenant,
        &headers,
        step_up::REGISTER_DEVICE,
        &resume,
    )
    .await
    {
        return response;
    }

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let country = if state.config.trust_forwarded_headers() {
        headers
            .get("cf-ipcountry")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    } else {
        None
    };
    let request = InternalAccountRegisterDeviceRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
        device_token: cookies::get(&headers, DEVICE_COOKIE),
        name: form.name,
        country,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    match state
        .api
        .account_register_device(&ctx.correlation_id, &request)
        .await
    {
        Ok(InternalAccountRegisterDeviceResponse::Registered) => {
            see_other(&format!("{base}?saved=device-registered#devices"))
        }
        Ok(InternalAccountRegisterDeviceResponse::PasskeyRequired) => {
            see_other(&format!("{base}?error=device-passkey-required#devices"))
        }
        Ok(InternalAccountRegisterDeviceResponse::AlreadyRegistered) => {
            see_other(&format!("{base}?error=device-already-registered#devices"))
        }
        Ok(InternalAccountRegisterDeviceResponse::InvalidName) => {
            see_other(&format!("{base}?error=device-invalid-name#devices"))
        }
        Ok(InternalAccountRegisterDeviceResponse::DeviceUnidentified) => {
            see_other(&format!("{base}?error=device-unidentified#devices"))
        }
        Ok(InternalAccountRegisterDeviceResponse::SessionExpired) => {
            found(&format!("{}/login", tenant.prefix()))
        }
        Ok(InternalAccountRegisterDeviceResponse::Internal) => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "device registration call to api failed");
            internal_call_status(&e).into_response()
        }
    }
}

/// Revokes a device registration (`POST /{tenant_id}/settings/security/revoke-device`. task #872).
///
/// It also ends signed-in states created on that device, so re-authentication is required as for session revocation
/// (prevents a thief from locking out the owner's device first).
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn revoke_device(
    State(state): State<WebState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(client_ip): Extension<ClientIp>,
    Extension(tenant): Extension<WebTenant>,
    headers: HeaderMap,
    Form(form): Form<RevokeDeviceForm>,
) -> Response {
    let base = format!("{}/settings/security", tenant.prefix());
    let Some(sso) = cookies::get(&headers, cookies::SSO_SESSION_COOKIE) else {
        return found(&format!("{}/login", tenant.prefix()));
    };
    if !console_csrf_valid(&sso, &form.csrf_token, state.config.csrf_secret()) {
        tracing::warn!(
            correlation_id = %correlation.0,
            "device revocation rejected: csrf token mismatch"
        );
        return see_other(&format!("{base}?error=csrf"));
    }
    if let Err(response) = step_up::require_step_up(
        &state,
        &correlation,
        &tenant,
        &headers,
        step_up::REVOKE_SESSION,
        &format!("{base}#devices"),
    )
    .await
    {
        return response;
    }

    let ctx = forwarded_context(&headers, &correlation, &client_ip);
    let request = InternalAccountRevokeDeviceRequest {
        tenant_id: Some(tenant.0.clone()),
        sso_session_id: sso,
        device_id: form.device_id,
        ip_address: ctx.ip_address,
        user_agent: ctx.user_agent,
    };
    match state
        .api
        .account_revoke_device(&ctx.correlation_id, &request)
        .await
    {
        Ok(InternalAccountRevokeDeviceResponse::Revoked { .. }) => {
            see_other(&format!("{base}?saved=device-revoked#devices"))
        }
        Ok(InternalAccountRevokeDeviceResponse::NotFound) => {
            see_other(&format!("{base}?error=device-not-found#devices"))
        }
        Ok(InternalAccountRevokeDeviceResponse::SessionExpired) => {
            found(&format!("{}/login", tenant.prefix()))
        }
        Ok(InternalAccountRevokeDeviceResponse::Internal) => {
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "device revocation call to api failed");
            internal_call_status(&e).into_response()
        }
    }
}
