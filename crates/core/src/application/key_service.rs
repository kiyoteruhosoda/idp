//! Signing key use cases: bootstrap (ensuring an ACTIVE key), fetching signing material, building JWKS, admin operations.
#![allow(dead_code)]

use crate::domain::clock::Clock;
use crate::domain::error::DomainError;
use crate::domain::message::MessageKey;
use crate::domain::repositories::SigningKeyRepository;
use crate::domain::signing_key::{current_signer_at, SigningKey};
use crate::domain::values::{SigningAlgorithm, SigningKeyStatus};
use crate::domain::{crypto, jwt};
use std::sync::Arc;
use time::Duration;

/// Key lifetime (days until not_after for a newly generated key).
const KEY_VALIDITY_DAYS: i64 = 365;

/// Material of the ACTIVE key used for signing (decrypted private key PEM, kid, algorithm).
pub struct ActiveSigningKey {
    pub kid: String,
    pub algorithm: String,
    pub private_pem: String,
}

/// Signing key management error.
#[derive(Debug, thiserror::Error)]
pub enum KeyManagementError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("validation error: {0}")]
    Validation(MessageKey),
    #[error("internal error: {0}")]
    Internal(String),
}

pub struct KeyService {
    repo: Arc<dyn SigningKeyRepository>,
    clock: Arc<dyn Clock>,
    key_encryption_key: [u8; 32],
}

impl KeyService {
    pub fn new(
        repo: Arc<dyn SigningKeyRepository>,
        clock: Arc<dyn Clock>,
        key_encryption_key: [u8; 32],
    ) -> Self {
        Self {
            repo,
            clock,
            key_encryption_key,
        }
    }

    /// If there is no **key that can sign now**, generates a key pair and persists it with the private key encrypted (idempotent).
    ///
    /// The check is `current_signer_at` —— not "is there an ACTIVE row". A successor key that is only published
    /// (`not_before` in the future) or a key left ACTIVE after expiring cannot sign, so a state with
    /// only those needs bootstrapping.
    ///
    /// Insertion goes through `insert_if_no_active` (the repository's exclusive section), so keys are not generated
    /// twice even when several instances start at once (rolling deploys, parallel tests) (SEC5).
    /// The side that loses the exclusive section discards its generated key material and treats it as success.
    pub async fn ensure_active_key(&self) -> anyhow::Result<()> {
        let keys = self
            .repo
            .list_all()
            .await
            .map_err(|e| anyhow::anyhow!("list signing keys: {e}"))?;
        if current_signer_at(&keys, self.clock.now()).is_some() {
            return Ok(());
        }
        // **Carry over the algorithm of the key used just before** (same rule as replenishment in `rotate_if_needed`).
        // Hard-coding it would silently send an environment running ES256 back to RS256 just by going through this path.
        let algorithm = keys
            .first()
            .and_then(|key| SigningAlgorithm::parse(&key.algorithm).ok())
            .unwrap_or(SigningAlgorithm::Rs256);
        // Bootstrap **has no grace period**. There is no key that can sign, so waiting would mean
        // no tokens can be issued in the meantime.
        let key = self.new_key_material(algorithm, Duration::ZERO).await?;
        let inserted = self
            .repo
            .insert_if_no_active(&key)
            .await
            .map_err(|e| anyhow::anyhow!("bootstrap signing key: {e}"))?;
        if inserted {
            tracing::info!(kid = %key.kid, "bootstrapped the active signing key");
        } else {
            tracing::info!("active signing key already bootstrapped by another instance");
        }
        Ok(())
    }

    /// The ACTIVE key used for signing (returns it with the private key decrypted).
    pub async fn active_signing_key(&self) -> anyhow::Result<ActiveSigningKey> {
        let key = self
            .find_active_key()
            .await?
            .ok_or_else(|| anyhow::anyhow!("no active signing key"))?;
        let private_bytes = crypto::decrypt(&key.private_key_encrypted, &self.key_encryption_key)?;
        let private_pem = String::from_utf8(private_bytes)
            .map_err(|e| anyhow::anyhow!("decrypted private key is not valid UTF-8: {e}"))?;
        Ok(ActiveSigningKey {
            kid: key.kid,
            algorithm: key.algorithm,
            private_pem,
        })
    }

    /// `kid` of the key currently used for signing. **Does not decrypt the private key**, so use this when a
    /// public endpoint (SAML metadata) needs only the `kid`.
    pub async fn signing_kid(&self) -> anyhow::Result<Option<String>> {
        Ok(self.find_active_key().await?.map(|key| key.kid))
    }

    /// Builds the JWKS (ACTIVE + RETIRED keys whose not_after is in the future).
    pub async fn jwks(&self) -> anyhow::Result<jwt::Jwks> {
        let keys = self
            .repo
            .list_published()
            .await
            .map_err(|e| anyhow::anyhow!("list published keys: {e}"))?;
        let mut jwk_list = Vec::with_capacity(keys.len());
        for key in keys {
            jwk_list.push(jwt::public_jwk(&key.kid, &key.algorithm, &key.public_key)?);
        }
        Ok(jwt::Jwks { keys: jwk_list })
    }

    // ── Automatic rotation (K2) ─────────────────────────────────────────────────────

    /// Advances key rotation (idempotent; called periodically from a background task).
    ///
    /// **Rotation proceeds in 3 stages.** Doing it all in one call would make publishing and starting to sign
    /// happen at the same time, and verification at RPs caching the JWKS would fail.
    ///
    /// 1. When fewer than `lead_days` days remain until the current key's `not_after`, **publish a successor key**
    ///    (`not_before` is `publish_lead_hours` later). It appears in the JWKS immediately, but signing still uses the old key.
    /// 2. When `not_before` arrives, signing moves to the successor automatically (the `current_signer_at` rule).
    ///    No call is needed for this.
    /// 3. A call after the handover **retires the ACTIVE keys that were overtaken**.
    ///
    /// Putting retirement in stage 3 is the point. Retiring the old key at publish time would leave no key
    /// that can sign until `not_before` arrives.
    ///
    /// If there is no ACTIVE key at all, one is replenished (e.g. an admin retired the last key).
    pub async fn rotate_if_needed(
        &self,
        lead_days: u32,
        publish_lead_hours: u32,
    ) -> anyhow::Result<()> {
        let now = self.clock.now();
        // Fetch the list once and decide on the current key, successor and overtaken keys together.
        let keys = self
            .repo
            .list_all()
            .await
            .map_err(|e| anyhow::anyhow!("list signing keys: {e}"))?;

        let Some(active) = current_signer_at(&keys, now).cloned() else {
            // **Carry over the algorithm of the key used just before.** Hard-coding it would silently send an
            // environment running ES256 back to RS256 just by going through this path (the UI can also choose ES256).
            let algorithm = keys
                .first()
                .and_then(|key| SigningAlgorithm::parse(&key.algorithm).ok())
                .unwrap_or(SigningAlgorithm::Rs256);
            tracing::warn!(
                algorithm = %algorithm.as_str(),
                "no usable signing key found during rotation check; bootstrapping"
            );
            self.generate_key_internal(algorithm, Duration::ZERO)
                .await?;
            return Ok(());
        };

        // Stage 3: retire ACTIVE keys overtaken by the current key. A successor whose `not_before` is in the future
        // is excluded (its turn just hasn't come yet; it wasn't overtaken).
        for key in keys
            .iter()
            .filter(|key| key.status == SigningKeyStatus::Active)
            .filter(|key| key.kid != active.kid && key.not_before <= now)
        {
            self.repo
                .update_status(&key.kid, SigningKeyStatus::Retired)
                .await
                .map_err(|e| anyhow::anyhow!("retire superseded key {}: {e}", key.kid))?;
            tracing::info!(
                kid = %key.kid,
                superseded_by = %active.kid,
                "retired signing key superseded by the current signer"
            );
        }

        // Stage 1: if a successor is already published, all that remains is to wait for `not_before`.
        if let Some(pending) = keys.iter().find(|key| key.is_pending_at(now)) {
            tracing::debug!(
                kid = %pending.kid,
                signs_from = %pending.not_before,
                "a successor signing key is already published; waiting for its not_before"
            );
            return Ok(());
        }

        let remaining = active.not_after - now;
        if remaining > Duration::days(lead_days as i64) {
            return Ok(());
        }

        // **The signing handover must happen before the current key expires.** Even if `publish_lead_hours`
        // is longer than `lead_days`, cap it so it does not pass the current key's `not_after`
        // (passing it would leave no key that can sign from the moment of expiry until `not_before`).
        let signs_from = std::cmp::min(
            now + Duration::hours(publish_lead_hours as i64),
            active.not_after,
        );

        tracing::info!(
            kid = %active.kid,
            not_after = %active.not_after,
            remaining_hours = remaining.whole_hours(),
            signs_from = %signs_from,
            "signing key approaching expiry; publishing a successor"
        );

        let algorithm = SigningAlgorithm::parse(&active.algorithm)
            .map_err(|e| anyhow::anyhow!("unknown algorithm on active key: {e}"))?;
        self.generate_key_internal(algorithm, signs_from - now)
            .await?;

        Ok(())
    }

    // ── Admin operations ──────────────────────────────────────────────────────────────

    /// Returns all signing keys in descending creation order (for the admin UI).
    pub async fn list_keys(&self) -> Result<Vec<SigningKey>, KeyManagementError> {
        self.repo
            .list_all()
            .await
            .map_err(|e| KeyManagementError::Internal(e.to_string()))
    }

    /// Generates a new key with the given algorithm and registers it as ACTIVE.
    ///
    /// With `publish_lead`, the key appears in the JWKS immediately but is not used for signing (`not_before`
    /// is that much in the future). **This is the normal way to rotate** —— it gives RPs time to pick up the new `kid`.
    /// `Duration::ZERO` means "sign with it right now", used only when there is no room for a grace period,
    /// such as a key compromise.
    pub async fn generate_key(
        &self,
        algorithm: SigningAlgorithm,
        publish_lead: Duration,
    ) -> Result<SigningKey, KeyManagementError> {
        let publish_lead = self
            .capped_publish_lead(publish_lead)
            .await
            .map_err(|e| KeyManagementError::Internal(e.to_string()))?;
        self.generate_key_internal(algorithm, publish_lead)
            .await
            .map_err(|e| KeyManagementError::Internal(e.to_string()))
    }

    /// Changes the ACTIVE key with the given kid to RETIRED.
    ///
    /// **The last key that can sign is not retired.** Retiring it would stop token issuance from that moment,
    /// and replenishment by `rotate_if_needed` doesn't run until the next check (hourly by default). No path is left
    /// that stops token issuance with one click. Even if a published successor exists, it doesn't count as
    /// "able to sign" until its `not_before` has arrived.
    pub async fn retire_key(&self, kid: &str) -> Result<(), KeyManagementError> {
        let keys = self
            .repo
            .list_all()
            .await
            .map_err(|e| KeyManagementError::Internal(e.to_string()))?;
        let key = keys
            .iter()
            .find(|key| key.kid == kid)
            .ok_or_else(|| KeyManagementError::NotFound(kid.to_string()))?;

        if key.status == SigningKeyStatus::Retired {
            return Err(KeyManagementError::Validation(MessageKey::new(
                "api-signing-key-retire-failed",
            )));
        }

        let now = self.clock.now();
        let another_key_can_sign = keys
            .iter()
            .any(|other| other.kid != kid && other.is_usable_for_signing_at(now));
        if !another_key_can_sign {
            return Err(KeyManagementError::Validation(MessageKey::new(
                "api-signing-key-retire-last-active",
            )));
        }

        self.repo
            .update_status(kid, SigningKeyStatus::Retired)
            .await
            .map_err(|e| match e {
                DomainError::NotFound => KeyManagementError::NotFound(kid.to_string()),
                other => KeyManagementError::Internal(other.to_string()),
            })
    }

    /// Deletes the key with the given kid. Deleting an ACTIVE key is forbidden (retire it first).
    pub async fn delete_key(&self, kid: &str) -> Result<(), KeyManagementError> {
        let key = self
            .repo
            .find_by_kid(kid)
            .await
            .map_err(|e| KeyManagementError::Internal(e.to_string()))?
            .ok_or_else(|| KeyManagementError::NotFound(kid.to_string()))?;

        if key.status == SigningKeyStatus::Active {
            return Err(KeyManagementError::Validation(MessageKey::new(
                "api-signing-key-delete-failed",
            )));
        }

        self.repo
            .delete(kid)
            .await
            .map_err(|e| KeyManagementError::Internal(e.to_string()))
    }

    // ── Private helpers ────────────────────────────────────────────────────────────────

    async fn find_active_key(&self) -> anyhow::Result<Option<SigningKey>> {
        self.repo
            .find_active()
            .await
            .map_err(|e| anyhow::anyhow!("find active key: {e}"))
    }

    /// Rounds the grace period from publishing to starting to sign into **a range where signing keys never run out**.
    ///
    /// Applies to manual generation the same cap that `rotate_if_needed` applies to automatic generation.
    /// - Do not pass the current key's `not_after`. Passing it leaves no key that can sign from the current key's
    ///   expiry until `not_before`.
    /// - If no key can sign now, no grace period. There is no one to wait for (an old key still signing),
    ///   and tokens just couldn't be issued during the grace period.
    async fn capped_publish_lead(&self, publish_lead: Duration) -> anyhow::Result<Duration> {
        if publish_lead <= Duration::ZERO {
            return Ok(Duration::ZERO);
        }
        let keys = self
            .repo
            .list_all()
            .await
            .map_err(|e| anyhow::anyhow!("list signing keys: {e}"))?;
        let now = self.clock.now();
        let Some(active) = current_signer_at(&keys, now) else {
            return Ok(Duration::ZERO);
        };
        Ok(std::cmp::min(publish_lead, active.not_after - now))
    }

    async fn generate_key_internal(
        &self,
        algorithm: SigningAlgorithm,
        publish_lead: Duration,
    ) -> anyhow::Result<SigningKey> {
        let key = self.new_key_material(algorithm, publish_lead).await?;
        self.repo
            .insert(&key)
            .await
            .map_err(|e| anyhow::anyhow!("insert signing key: {e}"))?;
        tracing::info!(
            kid = %key.kid,
            algorithm = %algorithm.as_str(),
            signs_from = %key.not_before,
            "generated new signing key"
        );
        Ok(key)
    }

    /// Assembles the material of a new ACTIVE key (key pair generation, private key encryption, kid assignment) without persisting.
    ///
    /// Key pair generation is offloaded to the blocking pool (`generate_keypair` below). Encrypting the private key (AES-GCM)
    /// is quick, so it runs inline.
    async fn new_key_material(
        &self,
        algorithm: SigningAlgorithm,
        publish_lead: Duration,
    ) -> anyhow::Result<SigningKey> {
        let (private_pem, public_pem) = generate_keypair(algorithm).await?;
        let now = self.clock.now();
        // When signing starts. **The lifetime is counted from here** —— counting from `now` would shorten the
        // usable period by the grace period.
        let not_before = now + publish_lead.max(Duration::ZERO);
        let alg_tag = algorithm.as_str().to_lowercase().replace("256", "");
        let kid = format!(
            "{}-{}-{}",
            assay_contracts::utc::UtcInstant::to_compact_date(&now),
            alg_tag,
            crypto::random_token(6)
        );
        let private_key_encrypted =
            crypto::encrypt(private_pem.as_bytes(), &self.key_encryption_key)?;

        Ok(SigningKey {
            kid,
            algorithm: algorithm.as_str().to_string(),
            public_key: public_pem,
            private_key_encrypted,
            status: SigningKeyStatus::Active,
            not_before,
            not_after: not_before + Duration::days(KEY_VALIDITY_DAYS),
            created_at: now,
            updated_at: now,
        })
    }
}

/// Generates a signing key pair **on the blocking pool** and returns `(private key PEM, public key PEM)`.
///
/// RSA key generation searches for primes, so it is CPU-bound with a long-tailed run time (hundreds of ms to seconds). Calling it
/// directly in an async task occupies a tokio worker thread, and **every other future** on that thread
/// (HTTP request handling, DB I/O, a bootstrap task holding the exclusive section) makes no progress until generation finishes.
/// When concurrency exceeds the number of workers, the task holding the advisory lock is not polled, and waiters
/// pile up holding pool connections (-> connections dropped by server-side timeouts).
/// Offloading to a dedicated thread with `spawn_blocking` lets the runtime advance other futures during generation.
async fn generate_keypair(algorithm: SigningAlgorithm) -> anyhow::Result<(String, String)> {
    tokio::task::spawn_blocking(move || match algorithm {
        SigningAlgorithm::Rs256 => jwt::generate_rsa_keypair(),
        SigningAlgorithm::Es256 => jwt::generate_ec_keypair(),
    })
    .await
    .map_err(|e| anyhow::anyhow!("signing key generation task failed: {e}"))?
}

#[cfg(test)]
mod tests;
