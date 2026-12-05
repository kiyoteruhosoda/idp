//! Parsing and checking what the configuration carries: issuer, install URL, secrets and durations.

use super::*;

/// Normalizes a public base URL: drops the trailing slash and **lowercases the scheme**.
///
/// URI schemes are case-insensitive (RFC 3986 §3.1). If notation like `HTTPS://idp.example.com` were not
/// recognized as https, the Cookie `Secure` decision and the production secret fail-fast (both look at the scheme)
/// would slip through. Host and path are kept as is (the issuer must exactly match the ID Token's `iss`,
/// so it is not altered here).
pub(super) fn normalize_issuer(raw: String) -> String {
    let trimmed = raw.trim_end_matches('/');
    match trimmed.split_once("://") {
        Some((scheme, rest)) => format!("{}://{rest}", scheme.to_ascii_lowercase()),
        None => trimmed.to_string(),
    }
}

/// Reads `APP_APPROVER_INSTALL_URL`: empty means no link; anything else must be an absolute `https://` URL.
///
/// The parsed form is what goes on the page. `url::Url` percent-encodes `"`, `<` and `>`, so it can sit
/// inside a double-quoted attribute as is.
pub(super) fn parse_install_url(raw: &str) -> anyhow::Result<Option<url::Url>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let parsed = url::Url::parse(raw)
        .map_err(|e| anyhow::anyhow!("APP_APPROVER_INSTALL_URL is not a URL: {e}"))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        anyhow::bail!("APP_APPROVER_INSTALL_URL must be an https:// URL");
    }
    Ok(Some(parsed))
}

/// Fails startup if development default secrets are used in a production-like deployment.
///
/// The development defaults (`DEV_KEY_ENCRYPTION_KEY`, `DEV_INTERNAL_SERVICE_TOKEN`, `DEV_CSRF_SECRET`) are
/// known values embedded in the source; using them in production effectively disables signing key encryption, `/internal/*` protection and
/// CSRF defense. To avoid them being overlooked as warnings, a missing setting is a configuration error in any deployment
/// other than local loopback (SEC11. Deployments terminating TLS in front and setting `ISSUER` to http are also treated as production).
pub(super) fn ensure_production_secrets(
    issuer: &str,
    key_encryption_key_is_dev: bool,
    internal_service_token_is_dev: bool,
    csrf_secret_is_dev: bool,
) -> anyhow::Result<()> {
    // The decision rule is unified in the domain (to use the same predicate as the pre-save startup check. ADR-0017).
    if !requires_production_secrets(issuer) {
        return Ok(());
    }
    if key_encryption_key_is_dev {
        anyhow::bail!(
            "ISSUER ({issuer}) is not a local loopback origin but KEY_ENCRYPTION_KEY is not set; \
             refusing to start with the built-in development key. \
             Set KEY_ENCRYPTION_KEY (base64, 32 bytes) in production."
        );
    }
    if internal_service_token_is_dev {
        anyhow::bail!(
            "ISSUER ({issuer}) is not a local loopback origin but INTERNAL_SERVICE_TOKEN is not set; \
             refusing to start with the built-in development token. \
             Set INTERNAL_SERVICE_TOKEN (shared with web) in production."
        );
    }
    if csrf_secret_is_dev {
        anyhow::bail!(
            "ISSUER ({issuer}) is not a local loopback origin but CSRF_SECRET is not set; \
             refusing to start with the built-in development key. \
             Set CSRF_SECRET (base64, 32 bytes, shared with web) in production."
        );
    }
    Ok(())
}

/// Reads `KEY_ENCRYPTION_KEY` (base64, 32 bytes). Uses the development default if unset.
pub(super) fn load_key_encryption_key() -> anyhow::Result<([u8; 32], bool)> {
    match env_lookup("KEY_ENCRYPTION_KEY") {
        Some(v) => Ok((decode_secret_32("KEY_ENCRYPTION_KEY", &v)?, false)),
        None => Ok((*DEV_KEY_ENCRYPTION_KEY, true)),
    }
}

/// Reads `NEW_KEY_ENCRYPTION_KEY` (base64, 32 bytes), the destination key of re-wrapping (`assay-rewrap-secrets`).
///
/// A value given only when re-wrapping; not read at api startup. `None` if unset (does not fall back to the development default).
pub fn load_new_key_encryption_key() -> anyhow::Result<Option<[u8; 32]>> {
    env_lookup("NEW_KEY_ENCRYPTION_KEY")
        .map(|v| decode_secret_32("NEW_KEY_ENCRYPTION_KEY", &v))
        .transpose()
}

/// Reads `CSRF_SECRET` (base64, 32 bytes). Uses the development default if unset.
pub(super) fn load_csrf_secret() -> anyhow::Result<([u8; 32], bool)> {
    match env_lookup("CSRF_SECRET") {
        Some(v) => Ok((decode_secret_32("CSRF_SECRET", &v)?, false)),
        None => Ok((*DEV_CSRF_SECRET, true)),
    }
}

/// Checks the minimum requirements of `INTERNAL_SERVICE_TOKEN` (SEC11). The rule lives in the contract shared with web.
pub(super) fn validate_internal_service_token(value: String) -> anyhow::Result<String> {
    assay_contracts::deployment::validate_internal_service_token(&value)
        .map_err(|e| anyhow::anyhow!(e))
}

/// Decodes a base64 32-byte secret (`KEY_ENCRYPTION_KEY`, `CSRF_SECRET`).
///
/// Starting with the `.env.*.example` placeholder `CHANGE-ME` left in place actually happens a lot
/// (a plain base64 error only says `Invalid symbol 45, offset 6`, which does not lead to the cause), so
/// the placeholder is detected before base64 decoding, with guidance on the fix (`openssl rand -base64 32`).
pub(super) fn decode_secret_32(name: &str, value: &str) -> anyhow::Result<[u8; 32]> {
    let value = value.trim();
    if value.contains("CHANGE-ME") {
        anyhow::bail!(
            "{name} is still the .env template placeholder \"CHANGE-ME\"; \
             replace it with a real value (generate with `openssl rand -base64 32`)"
        );
    }
    let bytes = STANDARD.decode(value).map_err(|e| {
        anyhow::anyhow!("{name} must be base64 (generate with `openssl rand -base64 32`): {e}")
    })?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| anyhow::anyhow!("{name} must decode to 32 bytes, got {}", b.len()))
}

pub(super) fn secs(v: u64) -> Duration {
    Duration::from_secs(v)
}

/// Reads an environment variable. **An empty string is treated as "unset"**.
///
/// Docker Compose's `${VAR:-}` injects the key as an empty string even when unspecified, so unless empty is treated as
/// unset, number/bool parsing fails and startup is impossible (e.g. `COOKIE_SECURE=""`).
pub(super) fn env_lookup(key: &str) -> Option<String> {
    match env::var(key) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => None,
    }
}
