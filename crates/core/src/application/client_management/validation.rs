//! Validation of what a client registers: auth method and keys, redirect and logout URIs, scopes.

use super::*;

/// Validates the client authentication method of a confidential client (G3).
///
/// Defaults to `private_key_jwt` when omitted (ADR-0036). OIDC Registration 1.0's default is `client_secret_basic`,
/// but falling back to that would silently turn "registrations that didn't state a method" into shared-secret clients. The
/// stronger one is the default, and choosing the weaker one must be explicit. `none` (= no authentication) can't be chosen
/// for confidential —— if it could, a client that anyone can call `/token` with while holding a secret could be created
/// from the admin UI.
pub(super) fn validate_confidential_auth_method(
    requested: Option<TokenEndpointAuthMethod>,
) -> Result<TokenEndpointAuthMethod, ClientManagementError> {
    match requested {
        None => Ok(TokenEndpointAuthMethod::PrivateKeyJwt),
        Some(TokenEndpointAuthMethod::ClientSecretBasic) => {
            Ok(TokenEndpointAuthMethod::ClientSecretBasic)
        }
        Some(TokenEndpointAuthMethod::ClientSecretPost) => {
            Ok(TokenEndpointAuthMethod::ClientSecretPost)
        }
        Some(TokenEndpointAuthMethod::PrivateKeyJwt) => Ok(TokenEndpointAuthMethod::PrivateKeyJwt),
        Some(TokenEndpointAuthMethod::None) => Err(ClientManagementError::Validation(
            MessageKey::new("api-client-auth-method-invalid"),
        )),
    }
}

/// Matches the verification keys at registration against the chosen authentication method (ADR-0030).
///
/// Required for `private_key_jwt`, refused otherwise (silently discarding them would tell an admin who thought they
/// registered keys that "it was registered").
pub(super) fn validate_jwks_for_method(
    method: TokenEndpointAuthMethod,
    raw: Option<&str>,
) -> Result<Option<ClientJwks>, ClientManagementError> {
    match (method, raw) {
        (TokenEndpointAuthMethod::PrivateKeyJwt, Some(raw)) => Ok(Some(parse_jwks(raw)?)),
        (TokenEndpointAuthMethod::PrivateKeyJwt, None) => Err(ClientManagementError::Validation(
            MessageKey::new("api-client-jwks-required"),
        )),
        (_, Some(_)) => Err(ClientManagementError::Validation(MessageKey::new(
            "api-client-jwks-not-applicable",
        ))),
        (_, None) => Ok(None),
    }
}

pub(super) fn parse_jwks(raw: &str) -> Result<ClientJwks, ClientManagementError> {
    parse_registration_jwks(raw).map_err(|e| ClientManagementError::Validation(e.message_key()))
}

/// Don't give one client two purposes (ADR-0032 decision 3).
///
/// If `client_credentials` and redirect_uri coexist, the screen's "purpose" can't represent that state,
/// and merely opening and saving in the console would silently drop one. By not allowing unrepresentable states,
/// the purpose is uniquely determined by the registration. Separating per purpose also separates revocation scope and audit granularity in incidents.
///
/// **Refused unconditionally on both registration and update.** ADR-0032 had put a grace in `update` that "lets updates
/// through for rows where both already coexist" (otherwise a leaked client couldn't be set to DISABLED),
/// but it was removed on 2026-08-27 after confirming no such rows exist in either prod or stg
/// (ADR-0032 Revised). Keeping the grace would keep the check dependent on "the current shape".
pub(super) fn validate_single_usage(
    allows_client_credentials: bool,
    redirect_uris: &[String],
) -> Result<(), ClientManagementError> {
    if allows_client_credentials && !redirect_uris.is_empty() {
        return Err(ClientManagementError::Validation(MessageKey::new(
            "api-client-usage-conflict",
        )));
    }
    Ok(())
}

/// Decides the set of grant_types given to a client (G4).
///
/// `authorization_code` is the basic permission shared by all clients. `client_credentials` is added only for confidential
/// clients when an admin explicitly enables it (not added for public clients even if requested). `refresh_token`
/// is controlled by consent to the `offline_access` scope and not narrowed by grant_types (as before).
pub(super) fn grant_types_for(
    client_type: ClientType,
    allow_client_credentials: bool,
    has_redirect_uris: bool,
) -> Vec<String> {
    let mut grants = Vec::new();
    // The authorization flow can't work for a client without redirect_uri (`/authorize` matches the requested
    // redirect_uri against the registered values). Adding it would only leave an unusable permission, so it isn't added.
    if has_redirect_uris {
        grants.push(GrantType::AuthorizationCode.as_str().to_string());
    }
    if allow_client_credentials && client_type == ClientType::Confidential {
        grants.push(GrantType::ClientCredentials.as_str().to_string());
    }
    grants
}

pub(super) fn validate_app_name(app_name: String) -> Result<String, ClientManagementError> {
    let trimmed = app_name.trim().to_string();
    if trimmed.is_empty() {
        return Err(ClientManagementError::Validation(MessageKey::new(
            "api-client-app-name-empty",
        )));
    }
    Ok(trimmed)
}

/// Validates redirect URIs. At least one, no duplicates, and each URI satisfies the constraints of §2.3.
pub(super) fn validate_redirect_uris(
    uris: &[String],
    system_client: bool,
) -> Result<Vec<String>, ClientManagementError> {
    if uris.is_empty() {
        // Allowing empty for non-system clients would create "a client that can do nothing", usable for neither
        // the authorization flow nor `client_credentials`.
        return if system_client {
            Ok(Vec::new())
        } else {
            Err(ClientManagementError::Validation(MessageKey::new(
                "api-client-redirect-uris-empty",
            )))
        };
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(uris.len());
    for uri in uris {
        validate_redirect_uri(uri)?;
        if !seen.insert(uri.as_str()) {
            return Err(ClientManagementError::Validation(MessageKey::with_value(
                "api-client-redirect-uri-duplicate",
                uri,
            )));
        }
        out.push(uri.clone());
    }
    Ok(out)
}

/// Bundle of translation keys for validation errors per URI kind.
///
/// `MessageKey` keys are limited to static strings (dynamic keys silently increase missing translations), so
/// the validation logic is shared while only the wording is swapped per kind.
pub(super) struct UriMessageKeys {
    pub(super) invalid: &'static str,
    pub(super) scheme: &'static str,
    pub(super) fragment: &'static str,
    pub(super) wildcard: &'static str,
    pub(super) duplicate: &'static str,
}

pub(super) const REDIRECT_URI_KEYS: UriMessageKeys = UriMessageKeys {
    invalid: "api-client-redirect-uri-invalid",
    scheme: "api-client-redirect-uri-scheme",
    fragment: "api-client-redirect-uri-fragment",
    wildcard: "api-client-redirect-uri-wildcard",
    duplicate: "api-client-redirect-uri-duplicate",
};

/// Key bundle for logout URIs (`post_logout_redirect_uris` / `frontchannel_logout_uri` /
/// `backchannel_logout_uri`).
pub(super) const LOGOUT_URI_KEYS: UriMessageKeys = UriMessageKeys {
    invalid: "api-client-logout-uri-invalid",
    scheme: "api-client-logout-uri-scheme",
    fragment: "api-client-logout-uri-fragment",
    wildcard: "api-client-logout-uri-wildcard",
    duplicate: "api-client-logout-uri-duplicate",
};

/// Constraints on a single redirect URI (design spec §2.3): absolute http(s) URL, no fragment, no wildcard.
pub(super) fn validate_redirect_uri(uri: &str) -> Result<(), ClientManagementError> {
    validate_absolute_web_uri(uri, &REDIRECT_URI_KEYS).map(|_| ())
}

/// Validates absolute http(s) URL, no fragment, no wildcard, and returns the parsed URL.
pub(super) fn validate_absolute_web_uri(
    uri: &str,
    keys: &UriMessageKeys,
) -> Result<url::Url, ClientManagementError> {
    if uri.contains('*') {
        return Err(ClientManagementError::Validation(MessageKey::with_value(
            keys.wildcard,
            uri,
        )));
    }
    let parsed = url::Url::parse(uri).map_err(|_| {
        ClientManagementError::Validation(MessageKey::with_value(keys.invalid, uri))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ClientManagementError::Validation(MessageKey::with_value(
            keys.scheme,
            uri,
        )));
    }
    if parsed.fragment().is_some() {
        return Err(ClientManagementError::Validation(MessageKey::with_value(
            keys.fragment,
            uri,
        )));
    }
    Ok(parsed)
}

/// Validates `post_logout_redirect_uris` (SEC2). Zero entries are allowed (feature not used).
///
/// They are browser redirect destinations with the same risks as `redirect_uris` (open redirect,
/// scheme abuse), so the same constraints apply.
pub(super) fn validate_post_logout_redirect_uris(
    uris: &[String],
) -> Result<Vec<String>, ClientManagementError> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(uris.len());
    for uri in uris {
        let uri = uri.trim();
        if uri.is_empty() {
            continue;
        }
        validate_absolute_web_uri(uri, &LOGOUT_URI_KEYS)?;
        if !seen.insert(uri.to_string()) {
            return Err(ClientManagementError::Validation(MessageKey::with_value(
                LOGOUT_URI_KEYS.duplicate,
                uri,
            )));
        }
        out.push(uri.to_string());
    }
    Ok(out)
}

/// Validates `frontchannel_logout_uri` (SEC2). An empty string is treated as "not set".
///
/// It is a URL the browser loads in an iframe, so the same constraints as redirect destinations suffice
/// (the IdP's server doesn't connect to it, so it's not SSRF).
pub(super) fn validate_frontchannel_logout_uri(
    uri: Option<String>,
) -> Result<Option<String>, ClientManagementError> {
    let Some(uri) = uri.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) else {
        return Ok(None);
    };
    validate_absolute_web_uri(&uri, &LOGOUT_URI_KEYS)?;
    Ok(Some(uri))
}

/// Validates `backchannel_logout_uri` (SEC2). An empty string is treated as "not set".
///
/// **It is the only outbound URI the api POSTs to from the server side**, and if a tenant admin could register any
/// destination it would be an authenticated blind SSRF (reaching cloud metadata or internal admin APIs).
/// In addition to the same format constraints as redirect destinations, address literals such as private, loopback
/// and link-local are refused.
///
/// Note this is a check at registration time and can't prevent reaching internal addresses via DNS resolution
/// (including DNS rebinding). Deployments that need it closed should also use egress control at the front proxy.
pub(super) fn validate_backchannel_logout_uri(
    uri: Option<String>,
) -> Result<Option<String>, ClientManagementError> {
    let Some(uri) = uri.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) else {
        return Ok(None);
    };
    validate_absolute_web_uri(&uri, &LOGOUT_URI_KEYS)?;
    if is_internal_destination(&uri) {
        return Err(ClientManagementError::Validation(MessageKey::with_value(
            "api-client-backchannel-logout-uri-internal-host",
            &uri,
        )));
    }
    Ok(Some(uri))
}

/// Validates scopes. At least one, only known OIDC scopes, including `openid`, and no duplicates.
pub(super) fn validate_scopes(scopes: &[String]) -> Result<Vec<String>, ClientManagementError> {
    if scopes.is_empty() {
        return Err(ClientManagementError::Validation(MessageKey::new(
            "api-client-scopes-empty",
        )));
    }
    let mut seen = std::collections::HashSet::new();
    for scope in scopes {
        Scope::parse(scope).map_err(|_| {
            ClientManagementError::Validation(MessageKey::with_value(
                "api-client-scope-unsupported",
                scope,
            ))
        })?;
        if !seen.insert(scope.as_str()) {
            return Err(ClientManagementError::Validation(MessageKey::with_value(
                "api-client-scope-duplicate",
                scope,
            )));
        }
    }
    if !scopes.iter().any(|s| s == Scope::OpenId.as_str()) {
        return Err(ClientManagementError::Validation(MessageKey::new(
            "api-client-scopes-missing-openid",
        )));
    }
    Ok(scopes.to_vec())
}
