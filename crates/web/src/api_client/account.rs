//! The account screens: profile, authenticators, step-up and security.

use super::*;

impl ApiClient {
    /// Self-service password change (`POST /internal/account/change-password`; MT15).
    pub async fn account_change_password(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountChangePasswordRequest,
    ) -> Result<assay_contracts::auth::InternalAccountChangePasswordResponse, InternalCallError>
    {
        self.post_internal("/internal/account/change-password", correlation_id, req)
            .await
    }

    /// Persists a logged-in user's display language to the DB (MT20).
    pub async fn account_update_language(
        &self,
        req: &assay_contracts::auth::InternalAccountUpdateLanguageRequest,
    ) -> Result<assay_contracts::auth::InternalAccountUpdateLanguageResponse, InternalCallError>
    {
        // correlation_id isn't needed (not audited), so an empty string is passed.
        self.post_internal("/internal/account/update-language", "", req)
            .await
    }

    /// Updates a logged-in user's color scheme setting (`users.theme`).
    pub async fn account_update_theme(
        &self,
        req: &assay_contracts::auth::InternalAccountUpdateThemeRequest,
    ) -> Result<assay_contracts::auth::InternalAccountUpdateThemeResponse, InternalCallError> {
        // correlation_id isn't needed (not audited), so an empty string is passed.
        self.post_internal("/internal/account/update-theme", "", req)
            .await
    }

    /// Gets the self-service profile (display name etc.) (for prefilling the settings screen).
    pub async fn account_profile(
        &self,
        req: &assay_contracts::auth::InternalAccountProfileRequest,
    ) -> Result<assay_contracts::auth::InternalAccountProfileResponse, InternalCallError> {
        self.post_internal("/internal/account/profile", "", req)
            .await
    }

    /// Updates a logged-in user's display name (`users.name`).
    pub async fn account_update_name(
        &self,
        req: &assay_contracts::auth::InternalAccountUpdateNameRequest,
    ) -> Result<assay_contracts::auth::InternalAccountUpdateNameResponse, InternalCallError> {
        self.post_internal("/internal/account/update-name", "", req)
            .await
    }

    /// Lists active external IdPs (for login screen buttons; AP10).
    pub async fn external_providers(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalExternalProvidersRequest,
    ) -> Result<assay_contracts::auth::InternalExternalProvidersResponse, InternalCallError> {
        self.post_internal("/internal/external/providers", correlation_id, req)
            .await
    }

    /// Starts an external IdP login and gets the authorization endpoint URL (AP10).
    pub async fn external_start(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalExternalStartRequest,
    ) -> Result<assay_contracts::auth::InternalExternalStartResponse, InternalCallError> {
        self.post_internal("/internal/external/start", correlation_id, req)
            .await
    }

    /// Has the callback from the external IdP verified (AP10).
    pub async fn external_callback(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalExternalCallbackRequest,
    ) -> Result<assay_contracts::auth::InternalExternalCallbackResponse, InternalCallError> {
        self.post_internal("/internal/external/callback", correlation_id, req)
            .await
    }

    /// Passes an external SAML IdP's assertion to the api for verification (AP12).
    pub async fn external_saml_acs(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalExternalSamlAcsRequest,
    ) -> Result<assay_contracts::auth::InternalExternalCallbackResponse, InternalCallError> {
        self.post_internal("/internal/external/saml/acs", correlation_id, req)
            .await
    }

    /// Gets the list of registered authenticators and the number of remaining recovery codes (AP9).
    pub async fn account_authenticators(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAuthenticatorsRequest,
    ) -> Result<assay_contracts::auth::InternalAuthenticatorsResponse, InternalCallError> {
        self.post_internal("/internal/account/authenticators", correlation_id, req)
            .await
    }

    /// Changes an authenticator's state (suspend, resume, revoke; AP9).
    pub async fn account_authenticator_status(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAuthenticatorStatusRequest,
    ) -> Result<assay_contracts::auth::InternalAuthenticatorStatusResponse, InternalCallError> {
        self.post_internal(
            "/internal/account/authenticators/status",
            correlation_id,
            req,
        )
        .await
    }

    /// (Re)issues recovery codes (AP9). The plaintext is available only in this response.
    pub async fn account_recovery_codes(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalRecoveryCodesRequest,
    ) -> Result<assay_contracts::auth::InternalRecoveryCodesResponse, InternalCallError> {
        self.post_internal("/internal/account/recovery-codes", correlation_id, req)
            .await
    }

    /// Sends an email OTP to a user awaiting MFA (AP9).
    pub async fn account_email_otp(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalEmailOtpRequest,
    ) -> Result<assay_contracts::auth::InternalEmailOtpResponse, InternalCallError> {
        self.post_internal("/internal/account/email-otp", correlation_id, req)
            .await
    }

    /// Sends an SMS OTP to a user awaiting MFA (AP13).
    pub async fn account_sms_otp(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalSmsOtpRequest,
    ) -> Result<assay_contracts::auth::InternalSmsOtpResponse, InternalCallError> {
        self.post_internal("/internal/account/sms-otp", correlation_id, req)
            .await
    }

    /// Starts phone number registration (sends the confirmation code; AP13).
    pub async fn account_phone_register(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalPhoneRegistrationRequest,
    ) -> Result<assay_contracts::auth::InternalPhoneRegistrationResponse, InternalCallError> {
        self.post_internal("/internal/account/phone/register", correlation_id, req)
            .await
    }

    /// Confirms phone number registration (AP13).
    pub async fn account_phone_confirm(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalPhoneConfirmationRequest,
    ) -> Result<assay_contracts::auth::InternalPhoneConfirmationResponse, InternalCallError> {
        self.post_internal("/internal/account/phone/confirm", correlation_id, req)
            .await
    }

    /// Determines whether step-up is needed right before a sensitive operation (AP5).
    pub async fn step_up_check(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalStepUpCheckRequest,
    ) -> Result<assay_contracts::auth::InternalStepUpCheckResponse, InternalCallError> {
        self.post_internal("/internal/step-up/check", correlation_id, req)
            .await
    }

    /// Verifies step-up identity verification (AP5).
    pub async fn step_up_verify(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalStepUpVerifyRequest,
    ) -> Result<assay_contracts::auth::InternalStepUpVerifyResponse, InternalCallError> {
        self.post_internal("/internal/step-up/verify", correlation_id, req)
            .await
    }

    /// Starts identity verification with a passkey (AP5, T38). The challenge has a different purpose from login's.
    pub async fn step_up_passkey_begin(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalStepUpPasskeyBeginRequest,
    ) -> Result<assay_contracts::auth::InternalStepUpPasskeyBeginResponse, InternalCallError> {
        self.post_internal("/internal/step-up/passkey/begin", correlation_id, req)
            .await
    }

    /// Verifies identity verification with a passkey (AP5, T38).
    pub async fn step_up_passkey_verify(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalStepUpPasskeyVerifyRequest,
    ) -> Result<assay_contracts::auth::InternalStepUpPasskeyVerifyResponse, InternalCallError> {
        self.post_internal("/internal/step-up/passkey/verify", correlation_id, req)
            .await
    }

    /// Gets the contents of the self-service security screen (session list, linked apps) (G10).
    pub async fn account_security(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountSecurityRequest,
    ) -> Result<assay_contracts::auth::InternalAccountSecurityResponse, InternalCallError> {
        self.post_internal("/internal/account/security", correlation_id, req)
            .await
    }

    /// Revokes a logged-in session (G10).
    pub async fn account_revoke_session(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountRevokeSessionRequest,
    ) -> Result<assay_contracts::auth::InternalAccountRevokeSessionResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/account/security/revoke-session",
            correlation_id,
            req,
        )
        .await
    }

    /// Revokes consent for a linked app (G10).
    pub async fn account_revoke_consent(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountRevokeConsentRequest,
    ) -> Result<assay_contracts::auth::InternalAccountRevokeConsentResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/account/security/revoke-consent",
            correlation_id,
            req,
        )
        .await
    }

    /// Has issued tokens reissued (by the user; ADR-0047).
    pub async fn account_reissue_tokens(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountReissueTokensRequest,
    ) -> Result<assay_contracts::auth::InternalAccountReissueTokensResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/account/security/reissue-tokens",
            correlation_id,
            req,
        )
        .await
    }
}
