//! The internal API behind sign-in: authorization, passwords, account setup, consent and TOTP.

use super::*;

/// The second-step request of a direct sign-in, and the endpoint and response that go with it.
pub trait SecondStepRequest: serde::Serialize + Sync {
    const PATH: &'static str;
    type Response: serde::de::DeserializeOwned;
}

impl SecondStepRequest for InternalPortalMfaRequest {
    const PATH: &'static str = "/internal/authenticate/portal/mfa";
    type Response = InternalPortalMfaResponse;
}

impl SecondStepRequest for InternalAdminMfaRequest {
    const PATH: &'static str = "/internal/authenticate/admin/mfa";
    type Response = InternalAdminMfaResponse;
}

impl ApiClient {
    /// Resumes the authorization flow (`POST /internal/authorize/resume`, ADR-0018 decision 2). Passes the single-use handle received
    /// in the handoff from `/authorize` and our domain's SSO cookie value, delegating the SSO decision and code issuance
    /// to the api.
    pub async fn authorize_resume(
        &self,
        correlation_id: &str,
        req: &InternalAuthorizeResumeRequest,
    ) -> Result<InternalAuthorizeResumeResponse, InternalCallError> {
        self.post_internal("/internal/authorize/resume", correlation_id, req)
            .await
    }

    /// Continues the authorization flow (`POST /internal/authorize/continue`). When the login screen is reopened,
    /// passes the local `auth_session_id` and SSO cookie value to continue from an SSO established in another tab.
    pub async fn authorize_continue(
        &self,
        correlation_id: &str,
        req: &InternalAuthorizeContinueRequest,
    ) -> Result<InternalAuthorizeResumeResponse, InternalCallError> {
        self.post_internal("/internal/authorize/continue", correlation_id, req)
            .await
    }

    /// Login screen context (`POST /internal/authorize/login-context`; G12). Looks up the `login_hint` / `ui_locales`
    /// brought in by the in-progress authorization request from `auth_session_id`.
    pub async fn authorize_login_context(
        &self,
        correlation_id: &str,
        req: &InternalAuthorizeLoginContextRequest,
    ) -> Result<InternalAuthorizeLoginContextResponse, InternalCallError> {
        self.post_internal("/internal/authorize/login-context", correlation_id, req)
            .await
    }

    /// Resumes the SAML SSO flow (`POST /internal/saml/resume`). Passes the single-use handle received in the handoff from `/saml/sso`
    /// (or `saml_request_id` after login) and our domain's SSO cookie value,
    /// delegating the SSO decision and issuance of the signed SAML Response to the api.
    pub async fn saml_resume(
        &self,
        correlation_id: &str,
        req: &InternalSamlResumeRequest,
    ) -> Result<InternalSamlResumeResponse, InternalCallError> {
        self.post_internal("/internal/saml/resume", correlation_id, req)
            .await
    }

    /// RP-initiated logout (`POST /internal/logout/rp`, ADR-0018 decision 2). Delegates SSO revocation, back-channel
    /// notification and building the post-logout redirect URL to the api (web discards the cookies).
    pub async fn rp_logout(
        &self,
        correlation_id: &str,
        req: &InternalRpLogoutRequest,
    ) -> Result<InternalRpLogoutResponse, InternalCallError> {
        self.post_internal("/internal/logout/rp", correlation_id, req)
            .await
    }

    /// OIDC login authentication (`POST /internal/authenticate`).
    pub async fn authenticate(
        &self,
        correlation_id: &str,
        req: &InternalAuthenticateRequest,
    ) -> Result<InternalAuthenticateResponse, InternalCallError> {
        self.post_internal("/internal/authenticate", correlation_id, req)
            .await
    }

    /// Forced password change (`POST /internal/change-password`, ADR-0009 §5).
    pub async fn change_password(
        &self,
        correlation_id: &str,
        req: &InternalChangePasswordRequest,
    ) -> Result<InternalChangePasswordResponse, InternalCallError> {
        self.post_internal("/internal/change-password", correlation_id, req)
            .await
    }

    /// Admin console authentication (`POST /internal/authenticate/admin`).
    pub async fn authenticate_admin(
        &self,
        correlation_id: &str,
        req: &InternalAdminAuthenticateRequest,
    ) -> Result<InternalAdminAuthenticateResponse, InternalCallError> {
        self.post_internal("/internal/authenticate/admin", correlation_id, req)
            .await
    }

    /// End-user portal authentication (`POST /internal/authenticate/portal`).
    pub async fn authenticate_portal(
        &self,
        correlation_id: &str,
        req: &InternalPortalAuthenticateRequest,
    ) -> Result<InternalPortalAuthenticateResponse, InternalCallError> {
        self.post_internal("/internal/authenticate/portal", correlation_id, req)
            .await
    }

    /// The second step of a direct sign-in (the portal's or the admin console's; the request type picks the
    /// endpoint, see [`SecondStepRequest`]).
    pub async fn authenticate_second_step<R: SecondStepRequest>(
        &self,
        correlation_id: &str,
        req: &R,
    ) -> Result<R::Response, InternalCallError> {
        self.post_internal(R::PATH, correlation_id, req).await
    }

    /// Portal forced password change (`POST /internal/authenticate/portal/change-password`, ADR-0009 §5).
    pub async fn authenticate_portal_change_password(
        &self,
        correlation_id: &str,
        req: &InternalPortalChangePasswordRequest,
    ) -> Result<InternalPortalChangePasswordResponse, InternalCallError> {
        self.post_internal(
            "/internal/authenticate/portal/change-password",
            correlation_id,
            req,
        )
        .await
    }

    /// Admin console forced password change (`POST /internal/authenticate/admin/change-password`).
    pub async fn admin_change_password(
        &self,
        correlation_id: &str,
        req: &InternalAdminChangePasswordRequest,
    ) -> Result<InternalAdminChangePasswordResponse, InternalCallError> {
        self.post_internal(
            "/internal/authenticate/admin/change-password",
            correlation_id,
            req,
        )
        .await
    }

    /// Password reset request (`POST /internal/password-reset/request`; MT18).
    pub async fn password_reset_request(
        &self,
        correlation_id: &str,
        req: &InternalPasswordResetRequestRequest,
    ) -> Result<InternalPasswordResetRequestResponse, InternalCallError> {
        self.post_internal("/internal/password-reset/request", correlation_id, req)
            .await
    }

    /// Password reset execution (`POST /internal/password-reset/complete`; MT18).
    pub async fn password_reset_complete(
        &self,
        correlation_id: &str,
        req: &InternalPasswordResetCompleteRequest,
    ) -> Result<InternalPasswordResetCompleteResponse, InternalCallError> {
        self.post_internal("/internal/password-reset/complete", correlation_id, req)
            .await
    }

    /// Reads the contents of an account setup link (`POST /internal/account-setup/describe`; ADR-0062).
    /// ⚠ **Only reads; does not consume.**
    pub async fn account_setup_describe(
        &self,
        correlation_id: &str,
        req: &InternalAccountSetupDescribeRequest,
    ) -> Result<InternalAccountSetupDescribeResponse, InternalCallError> {
        self.post_internal("/internal/account-setup/describe", correlation_id, req)
            .await
    }

    /// Begins passkey registration from a setup link (`POST /internal/account-setup/passkey/begin`).
    pub async fn account_setup_passkey_begin(
        &self,
        correlation_id: &str,
        req: &InternalAccountSetupPasskeyBeginRequest,
    ) -> Result<InternalAccountSetupPasskeyBeginResponse, InternalCallError> {
        self.post_internal("/internal/account-setup/passkey/begin", correlation_id, req)
            .await
    }

    /// Completes passkey registration from a setup link (`POST /internal/account-setup/passkey/complete`).
    pub async fn account_setup_passkey_complete(
        &self,
        correlation_id: &str,
        req: &InternalAccountSetupPasskeyCompleteRequest,
    ) -> Result<InternalAccountSetupPasskeyCompleteResponse, InternalCallError> {
        self.post_internal(
            "/internal/account-setup/passkey/complete",
            correlation_id,
            req,
        )
        .await
    }

    /// Consumes an email verification link (`POST /{tenant_id}/auth/verify-email`; SEC6b). A public endpoint,
    /// so no service token or SSO is needed (the plaintext token itself is the capability).
    pub async fn verify_email(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        token: &str,
    ) -> anyhow::Result<VerifyEmailResult> {
        let response = self
            .http
            .post(format!("{}/{}/auth/verify-email", self.base_url, tenant_id))
            .header(REQUEST_ID_HEADER, correlation_id)
            .json(&serde_json::json!({ "token": token }))
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("request to api /auth/verify-email failed: {e}"))?;
        match response.status() {
            s if s.is_success() => Ok(VerifyEmailResult::Verified),
            reqwest::StatusCode::BAD_REQUEST => Ok(VerifyEmailResult::InvalidOrExpired),
            other => anyhow::bail!("api /auth/verify-email returned status {other}"),
        }
    }

    /// Logout (`POST /internal/logout`). The api revokes the SSO session (web expires the cookies).
    pub async fn logout(
        &self,
        correlation_id: &str,
        req: &InternalLogoutRequest,
    ) -> anyhow::Result<()> {
        let response = self
            .http
            .post(format!("{}/internal/logout", self.base_url))
            .header(SERVICE_TOKEN_HEADER, &self.service_token)
            .header(REQUEST_ID_HEADER, correlation_id)
            .json(req)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("request to api /internal/logout failed: {e}"))?;
        if !response.status().is_success() {
            anyhow::bail!("api /internal/logout returned status {}", response.status());
        }
        Ok(())
    }

    /// Fetches consent screen info (`GET /internal/consent-info`). `tenant_id` is the flow's tenant (required;
    /// the api rejects missing or invalid values with 400).
    pub async fn consent_info(
        &self,
        correlation_id: &str,
        tenant_id: &str,
        auth_session_id: &str,
    ) -> Result<InternalConsentInfoResponse, InternalCallError> {
        let response = self
            .http
            .get(format!("{}/internal/consent-info", self.base_url))
            .header(SERVICE_TOKEN_HEADER, &self.service_token)
            .header(REQUEST_ID_HEADER, correlation_id)
            .query(&[
                ("tenant_id", tenant_id),
                ("auth_session_id", auth_session_id),
            ])
            .send()
            .await
            .map_err(|e| {
                InternalCallError::failed(format!(
                    "request to api /internal/consent-info failed: {e}"
                ))
            })?;
        // The only GET under `/internal/*`. Like the POST side (`post_internal`), tenant resolution failures are
        // distinguished (otherwise only this screen would stay at 502 for nonexistent tenants).
        let status = response.status();
        if !status.is_success() {
            if status == reqwest::StatusCode::BAD_REQUEST
                && is_unknown_tenant_error(&response.text().await.unwrap_or_default())
            {
                return Err(InternalCallError::UnknownTenant);
            }
            return Err(InternalCallError::failed(format!(
                "api /internal/consent-info returned unexpected status {status}"
            )));
        }
        response
            .json::<InternalConsentInfoResponse>()
            .await
            .map_err(|e| {
                InternalCallError::failed(format!("failed to decode consent-info response: {e}"))
            })
    }

    /// Consent approval (`POST /internal/consent/approve`).
    pub async fn consent_approve(
        &self,
        correlation_id: &str,
        req: &InternalConsentApproveRequest,
    ) -> Result<InternalConsentApproveResponse, InternalCallError> {
        self.post_internal("/internal/consent/approve", correlation_id, req)
            .await
    }

    /// Consent denial (`POST /internal/consent/deny`).
    pub async fn consent_deny(
        &self,
        correlation_id: &str,
        req: &InternalConsentDenyRequest,
    ) -> Result<InternalConsentDenyResponse, InternalCallError> {
        self.post_internal("/internal/consent/deny", correlation_id, req)
            .await
    }

    /// Begins TOTP setup (`POST /internal/mfa/totp/setup`). Returns the QR URI and the raw secret.
    pub async fn totp_setup(
        &self,
        correlation_id: &str,
        req: &InternalTotpSetupRequest,
    ) -> Result<InternalTotpSetupResponse, InternalCallError> {
        self.post_internal("/internal/mfa/totp/setup", correlation_id, req)
            .await
    }

    /// TOTP confirmation (`POST /internal/mfa/totp/confirm`). Activates with a 6-digit code.
    pub async fn totp_confirm(
        &self,
        correlation_id: &str,
        req: &InternalTotpConfirmRequest,
    ) -> Result<InternalTotpConfirmResponse, InternalCallError> {
        self.post_internal("/internal/mfa/totp/confirm", correlation_id, req)
            .await
    }

    /// TOTP deletion (`POST /internal/mfa/totp/delete`). Disables MFA.
    pub async fn totp_delete(
        &self,
        correlation_id: &str,
        req: &InternalTotpDeleteRequest,
    ) -> Result<InternalTotpDeleteResponse, InternalCallError> {
        self.post_internal("/internal/mfa/totp/delete", correlation_id, req)
            .await
    }

    /// TOTP verification in the login flow (`POST /internal/mfa/totp/verify`).
    pub async fn verify_totp(
        &self,
        correlation_id: &str,
        req: &InternalVerifyTotpRequest,
    ) -> Result<InternalVerifyTotpResponse, InternalCallError> {
        self.post_internal("/internal/mfa/totp/verify", correlation_id, req)
            .await
    }
}
