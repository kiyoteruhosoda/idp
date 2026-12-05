//! Building what the security page shows: sign-in history, session status, belongings and app tokens.

use super::*;

/// Maps PRG query values to translation keys (unknown values are not displayed = arbitrary strings cannot reach the screen).
pub(super) fn saved_key_for(value: &str) -> Option<&'static str> {
    match value {
        "session-revoked" => Some("user-security-saved-session-revoked"),
        "consent-revoked" => Some("user-security-saved-consent-revoked"),
        "tokens-reissued" => Some("user-security-saved-tokens-reissued"),
        "tokens-none" => Some("user-security-saved-tokens-none"),
        "device-registered" => Some("user-security-saved-device-registered"),
        "device-revoked" => Some("user-security-saved-device-revoked"),
        "approver-key-revoked" => Some("user-security-saved-approver-key-revoked"),
        "ssh-key-registered" => Some("user-security-saved-ssh-key-registered"),
        "ssh-key-revoked" => Some("user-security-saved-ssh-key-revoked"),
        _ => None,
    }
}

pub(super) fn error_key_for(value: &str) -> Option<&'static str> {
    match value {
        "csrf" => Some("user-security-error-csrf"),
        "session-not-found" => Some("user-security-error-session-not-found"),
        "current-session" => Some("user-security-error-current-session"),
        "device-passkey-required" => Some("user-security-error-device-passkey-required"),
        "device-already-registered" => Some("user-security-error-device-already-registered"),
        "device-invalid-name" => Some("user-security-error-device-invalid-name"),
        "device-unidentified" => Some("user-security-devices-unidentified"),
        "device-not-found" => Some("user-security-error-device-not-found"),
        "approver-key-not-found" => Some("user-security-error-approver-key-not-found"),
        "ssh-key-disabled" => Some("user-security-error-ssh-key-disabled"),
        "ssh-key-passkey-required" => Some("user-security-error-ssh-key-passkey-required"),
        "ssh-key-invalid-name" => Some("user-security-error-ssh-key-invalid-name"),
        "ssh-key-private" => Some("user-security-error-ssh-key-private"),
        "ssh-key-not-security-key" => Some("user-security-error-ssh-key-not-security-key"),
        "ssh-key-malformed" => Some("user-security-error-ssh-key-malformed"),
        "ssh-key-already-registered" => Some("user-security-error-ssh-key-already-registered"),
        "ssh-key-too-many" => Some("user-security-error-ssh-key-too-many"),
        "ssh-key-not-found" => Some("user-security-error-ssh-key-not-found"),
        _ => None,
    }
}

/// Number of rows per login history page (task #879).
pub(super) const SIGN_IN_HISTORY_PAGE_SIZE: u32 = 10;

/// One api row to one screen row (wording as keys; translation is left to the template).
pub(super) fn sign_in_view(e: AccountSignInEntry) -> SignInView {
    let succeeded = e.outcome == "succeeded";
    let user_agent = e.user_agent.unwrap_or_default();
    SignInView {
        outcome_key: outcome_key(&e.outcome),
        succeeded,
        failure_key: e.failure_kind.as_deref().map(failure_key),
        ip_address: e.ip_address.unwrap_or_default(),
        country: e.country.unwrap_or_default(),
        browser_summary: browser_summary(&user_agent),
        user_agent,
        method_keys: e.methods.iter().map(|m| method_key(m)).collect(),
        attempted_app: if succeeded {
            String::new()
        } else {
            e.app_name.or(e.client_id).unwrap_or_default()
        },
        current: e.current,
        device_registered: e.device_registered,
        occurred_at: e.occurred_at,
        apps: e
            .apps
            .into_iter()
            .map(|a| SignInAppView {
                app_name: a.app_name.unwrap_or(a.client_id),
                last_issued_at: a.last_issued_at,
                refresh: a.refresh.map(|r| {
                    let last_user_agent = r.last_user_agent.unwrap_or_default();
                    SignInRefreshView {
                        use_count: r.use_count.to_string(),
                        last_used_at: r.last_used_at.unwrap_or_default(),
                        last_ip_address: r.last_ip_address.unwrap_or_default(),
                        last_browser_summary: browser_summary(&last_user_agent),
                        last_user_agent,
                        reuse_detected_at: r.reuse_detected_at.unwrap_or_default(),
                        state_key: refresh_state_key(&r.state),
                        active: r.state == "active",
                        revoked_at: r.revoked_at.unwrap_or_default(),
                    }
                }),
            })
            .collect(),
    }
}

pub(super) fn outcome_key(outcome: &str) -> &'static str {
    match outcome {
        "succeeded" => "user-security-signins-outcome-succeeded",
        "locked" => "user-security-signins-outcome-locked",
        "denied" => "user-security-signins-outcome-denied",
        _ => "user-security-signins-outcome-failed",
    }
}

pub(super) fn failure_key(kind: &str) -> &'static str {
    match kind {
        "wrong_password" => "user-security-signins-failure-wrong-password",
        "wrong_passkey" => "user-security-signins-failure-wrong-passkey",
        "wrong_code" => "user-security-signins-failure-wrong-code",
        "too_many_failures" => "user-security-signins-failure-too-many",
        "account_locked" => "user-security-signins-failure-locked",
        "account_not_active" => "user-security-signins-failure-not-active",
        "rate_limited" => "user-security-signins-failure-rate-limited",
        "policy_denied" => "user-security-signins-failure-policy",
        "external_failed" => "user-security-signins-failure-external",
        _ => "user-security-signins-failure-other",
    }
}

/// One signed-in state of "status" to the screen shape (task #896).
pub(super) fn session_status_view(s: AccountSessionStatus) -> SessionStatusView {
    let user_agent = s.user_agent.unwrap_or_default();
    SessionStatusView {
        browser: browser_summary(&user_agent),
        user_agent,
        id: s.id,
        current: s.current,
        auth_time: s.auth_time,
        expires_at: s.expires_at,
        method_keys: s.methods.iter().map(|m| method_key(m)).collect(),
        multi_factor: s.multi_factor,
        ip_address: s.ip_address.unwrap_or_default(),
        country: s.country.unwrap_or_default(),
        device_identified: s.device_identified,
        device_name: s.device_name.unwrap_or_default(),
        device_registered_at: s.device_registered_at.unwrap_or_default(),
        device_last_used_at: s.device_last_used_at.unwrap_or_default(),
        binding_key: match s.binding.as_str() {
            "device_key" => "user-security-status-binding-device-key",
            "app_approval" => "user-security-status-binding-app-approval",
            _ => "user-security-status-binding-unbound",
        },
        long_lifetime: matches!(
            s.lifetime_basis.as_str(),
            "bound_on_registered_device" | "app_approval"
        ),
        basis_key: basis_keys(&s.lifetime_basis).0,
        basis_short_key: basis_keys(&s.lifetime_basis).1,
        key_algorithm: s.key_algorithm.unwrap_or_default(),
        key_thumbprint_head: s
            .key_thumbprint
            .unwrap_or_default()
            .chars()
            .take(12)
            .collect(),
        key_bound_at: s.key_bound_at.unwrap_or_default(),
        key_refreshed_at: s.key_refreshed_at.unwrap_or_default(),
        approver_device_name: s.approver_device_name.unwrap_or_default(),
        approver_level_key: match s.approver_security_level.as_deref() {
            Some("strongbox") => "app-approver-level-strongbox",
            Some("tee") => "app-approver-level-tee",
            Some(_) => "app-approver-level-software",
            None => "",
        },
        passkey_fresh_until: s.passkey_fresh_until.unwrap_or_default(),
    }
}

/// Turns the organization's length setting (seconds) into a readable form like "30 days".
pub(super) fn length_label(messages: &Messages, secs: i64) -> String {
    duration_label(messages, u64::try_from(secs).unwrap_or(0)).unwrap_or_else(|| secs.to_string())
}

/// Wording keys for the basis of the length (a long phrasing and a short one for a table row).
pub(super) fn basis_keys(basis: &str) -> (&'static str, &'static str) {
    match basis {
        "bound_on_registered_device" => (
            "user-security-status-basis-bound-registered",
            "user-security-status-basis-bound-registered-short",
        ),
        "app_approval" => (
            "user-security-status-basis-app-approval",
            "user-security-status-basis-app-approval-short",
        ),
        "bound_on_unregistered_device" => (
            "user-security-status-basis-bound-unregistered",
            "user-security-status-basis-bound-unregistered-short",
        ),
        "not_extended_by_setting" => (
            "user-security-status-basis-not-extended",
            "user-security-status-basis-not-extended-short",
        ),
        _ => (
            "user-security-status-basis-unbound",
            "user-security-status-basis-unbound-short",
        ),
    }
}

/// One possession to the screen shape (task #896). Decides "what it is used for" and "strength" per kind.
pub(super) fn belonging_view(b: AccountBelonging) -> BelongingView {
    let (kind_key, use_key, strength_key) = match b.kind.as_str() {
        "passkey" => (
            "user-security-status-kind-passkey",
            "user-security-status-use-passkey",
            "user-security-status-strength-phishing-resistant",
        ),
        "totp" => (
            "user-security-status-kind-totp",
            "user-security-status-use-totp",
            "user-security-status-strength-second-factor",
        ),
        "approver_key" => (
            "user-security-status-kind-approver-key",
            "user-security-status-use-approver-key",
            "user-security-status-strength-phishing-resistant",
        ),
        "device" => (
            "user-security-status-kind-device",
            "user-security-status-use-device",
            "user-security-status-strength-marker",
        ),
        _ => (
            "user-security-status-kind-ssh-key",
            "user-security-status-use-ssh-key",
            "user-security-status-strength-hardware",
        ),
    };
    let (detail, detail_key) = match (b.kind.as_str(), b.detail) {
        ("approver_key", Some(level)) => (
            String::new(),
            match level.as_str() {
                "strongbox" => "app-approver-level-strongbox",
                "tee" => "app-approver-level-tee",
                _ => "app-approver-level-software",
            },
        ),
        ("device", Some(ua)) => (browser_summary(&ua), ""),
        (_, detail) => (detail.unwrap_or_default(), ""),
    };
    BelongingView {
        last_use_invisible: b.kind == "ssh_key",
        kind_key,
        use_key,
        strength_key,
        name: b.name,
        detail,
        detail_key,
        registered_at: b.registered_at,
        last_used_at: b.last_used_at.unwrap_or_default(),
        expires_at: b.expires_at.unwrap_or_default(),
    }
}

/// One app's token kind to the screen shape (task #896).
pub(super) fn app_tokens_view(a: AccountAppTokens) -> AppTokensView {
    let token_key = if a.active_refresh_tokens == 0 {
        "user-security-status-token-none"
    } else if a.dpop_bound_refresh_tokens == a.active_refresh_tokens {
        "user-security-status-token-dpop"
    } else if a.dpop_bound_refresh_tokens == 0 {
        "user-security-status-token-bearer"
    } else {
        "user-security-status-token-mixed"
    };
    let sender = match (a.refresh_last_ip, a.refresh_last_user_agent) {
        (Some(ip), Some(ua)) => {
            let summary = browser_summary(&ua);
            if summary.is_empty() {
                ip
            } else {
                format!("{ip}（{summary}）")
            }
        }
        (Some(ip), None) => ip,
        (None, Some(ua)) => browser_summary(&ua),
        (None, None) => String::new(),
    };
    AppTokensView {
        app_name: a.app_name,
        scopes: a.scopes.join(" "),
        active_refresh_tokens: a.active_refresh_tokens,
        dpop_bound_refresh_tokens: a.dpop_bound_refresh_tokens,
        token_key,
        last_issued_at: a.last_issued_at.unwrap_or_default(),
        refresh_use_count: a.refresh_use_count,
        refresh_last_used_at: a.refresh_last_used_at.unwrap_or_default(),
        refresh_last_sender: sender,
        refresh_reuse_detected_at: a.refresh_reuse_detected_at.unwrap_or_default(),
    }
}

pub(super) fn method_key(method: &str) -> &'static str {
    match method {
        "password" => "user-security-signins-method-password",
        "totp" => "user-security-signins-method-totp",
        "webauthn" => "user-security-signins-method-passkey",
        "recovery_code" => "user-security-signins-method-recovery-code",
        "email_otp" => "user-security-signins-method-email-otp",
        "sms_otp" => "user-security-signins-method-sms-otp",
        "external_idp" => "user-security-signins-method-external",
        "app_approval" => "user-security-signins-method-app-approval",
        _ => "user-security-signins-method-other",
    }
}

pub(super) fn refresh_state_key(state: &str) -> &'static str {
    match state {
        "active" => "user-security-signins-refresh-state-active",
        "revoked" => "user-security-signins-refresh-state-revoked",
        _ => "user-security-signins-refresh-state-expired",
    }
}
