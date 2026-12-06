//! Removing every second factor of a user (an admin's "reset MFA").
//!
//! The second factors live in three places: the TOTP secret, the passkeys (WebAuthn credentials) and the
//! authenticator registry (AP9), which also holds the recovery codes and the email and SMS one-time codes
//! (the SMS row is the registered phone number). Removing
//! only some of them would leave a factor usable (an old batch of recovery codes, for example), so they are
//! removed together here.

use crate::domain::error::Result;
use crate::domain::repositories::{
    TotpSecretRepository, UserAuthenticatorRepository, WebAuthnCredentialRepository,
};
use crate::domain::user_authenticator::AuthenticatorType;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// What was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovedSecondFactors {
    /// Whether a TOTP secret existed and was deleted.
    pub totp_removed: bool,
    /// Number of deleted passkeys.
    pub passkeys_removed: u64,
}

pub struct SecondFactorRemoval {
    totp_secrets: Arc<dyn TotpSecretRepository>,
    webauthn_credentials: Arc<dyn WebAuthnCredentialRepository>,
    authenticators: Arc<dyn UserAuthenticatorRepository>,
}

impl SecondFactorRemoval {
    pub fn new(
        totp_secrets: Arc<dyn TotpSecretRepository>,
        webauthn_credentials: Arc<dyn WebAuthnCredentialRepository>,
        authenticators: Arc<dyn UserAuthenticatorRepository>,
    ) -> Self {
        Self {
            totp_secrets,
            webauthn_credentials,
            authenticators,
        }
    }

    /// Removes the user's TOTP secret and passkeys, and revokes their rows in the registry. Stops at the
    /// first failure; running it again is harmless.
    pub async fn remove_all(
        &self,
        user_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<RemovedSecondFactors> {
        // To return "how many were removed", check whether TOTP exists before deleting (delete is idempotent
        // and returns no count).
        let totp_removed = self.totp_secrets.find_by_user_id(user_id).await?.is_some();
        if totp_removed {
            self.totp_secrets.delete(user_id).await?;
        }
        let passkeys_removed = self
            .webauthn_credentials
            .delete_all_for_user(user_id)
            .await?;

        // Also revoke the authenticator registry (AP9) in the same operation. If missed, authenticators
        // supposed to be removed remain in the list, and old batches of recovery codes stay alive (= one
        // could get in with the old paper).
        for authenticator_type in [
            AuthenticatorType::Totp,
            AuthenticatorType::WebAuthn,
            AuthenticatorType::RecoveryCode,
            AuthenticatorType::EmailOtp,
            AuthenticatorType::SmsOtp,
        ] {
            self.authenticators
                .revoke_all_of_type(user_id, authenticator_type, now)
                .await?;
        }
        Ok(RemovedSecondFactors {
            totp_removed,
            passkeys_removed,
        })
    }
}
