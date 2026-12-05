//! App approval, approver keys, devices, session keys and SSH keys.

use super::*;

impl ApiClient {
    /// Starts a "Continue with the app" request (task #892).
    pub async fn app_approval_start(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAppApprovalStartRequest,
    ) -> Result<assay_contracts::auth::InternalAppApprovalStartResponse, InternalCallError> {
        self.post_internal("/internal/app-approval/start", correlation_id, req)
            .await
    }

    /// Completes "Continue with the app" in the browser opened by the authenticator app (task #892).
    pub async fn app_approval_complete(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAppApprovalCompleteRequest,
    ) -> Result<assay_contracts::auth::InternalAppApprovalCompleteResponse, InternalCallError> {
        self.post_internal("/internal/app-approval/complete", correlation_id, req)
            .await
    }

    /// Contents of the authenticator app registration confirmation screen (task #892).
    pub async fn account_approver_enrollment(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountApproverEnrollmentRequest,
    ) -> Result<assay_contracts::auth::InternalAccountApproverEnrollmentResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/account/app-approver/enrollment",
            correlation_id,
            req,
        )
        .await
    }

    /// Confirms the authenticator app registration (task #892).
    pub async fn account_approver_confirm(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountApproverEnrollmentRequest,
    ) -> Result<assay_contracts::auth::InternalAccountApproverConfirmResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/account/app-approver/confirm",
            correlation_id,
            req,
        )
        .await
    }

    /// List of "authenticator apps" (task #892).
    pub async fn account_approver_keys(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountApproverKeysRequest,
    ) -> Result<assay_contracts::auth::InternalAccountApproverKeysResponse, InternalCallError> {
        self.post_internal("/internal/account/app-approver/keys", correlation_id, req)
            .await
    }

    /// Revokes an authenticator app's key (task #892).
    pub async fn account_revoke_approver_key(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountRevokeApproverKeyRequest,
    ) -> Result<assay_contracts::auth::InternalAccountRevokeApproverKeyResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/account/app-approver/keys/revoke",
            correlation_id,
            req,
        )
        .await
    }

    /// Binds the device to a freshly logged-in SSO session (task #872).
    pub async fn device_observe(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalDeviceObserveRequest,
    ) -> Result<assay_contracts::auth::InternalDeviceObserveResponse, InternalCallError> {
        self.post_internal("/internal/devices/observe", correlation_id, req)
            .await
    }

    /// Contents of the device registration card (task #916).
    pub async fn device_enrollment_describe(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalDeviceEnrollmentDescribeRequest,
    ) -> Result<assay_contracts::auth::InternalDeviceEnrollmentDescribeResponse, InternalCallError>
    {
        self.post_internal("/internal/device-enrollment/describe", correlation_id, req)
            .await
    }

    /// Starts the passkey verification for device registration (task #916).
    pub async fn device_enrollment_begin(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalDeviceEnrollmentBeginRequest,
    ) -> Result<assay_contracts::auth::InternalDeviceEnrollmentBeginResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/device-enrollment/passkey/begin",
            correlation_id,
            req,
        )
        .await
    }

    /// Verifies with a passkey, registers the device and logs in (task #916).
    pub async fn device_enrollment_complete(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalDeviceEnrollmentCompleteRequest,
    ) -> Result<assay_contracts::auth::InternalDeviceEnrollmentCompleteResponse, InternalCallError>
    {
        self.post_internal(
            "/internal/device-enrollment/passkey/complete",
            correlation_id,
            req,
        )
        .await
    }

    /// Binds the SSO session to a device key (DBSC registration; task #887).
    pub async fn session_key_register(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalSessionKeyRegisterRequest,
    ) -> Result<assay_contracts::auth::InternalSessionKeyResponse, InternalCallError> {
        self.post_internal("/internal/sso/key-binding/register", correlation_id, req)
            .await
    }

    /// Refreshes the binding (DBSC; task #887).
    pub async fn session_key_refresh(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalSessionKeyRefreshRequest,
    ) -> Result<assay_contracts::auth::InternalSessionKeyResponse, InternalCallError> {
        self.post_internal("/internal/sso/key-binding/refresh", correlation_id, req)
            .await
    }

    /// Whether the SSO session is bound to a device key (task #887).
    pub async fn session_key_binding(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalSessionKeyBindingRequest,
    ) -> Result<assay_contracts::auth::InternalSessionKeyBindingResponse, InternalCallError> {
        self.post_internal("/internal/sso/key-binding", correlation_id, req)
            .await
    }

    /// The "Devices" section (task #872).
    pub async fn account_devices(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountDevicesRequest,
    ) -> Result<assay_contracts::auth::InternalAccountDevicesResponse, InternalCallError> {
        self.post_internal("/internal/account/devices", correlation_id, req)
            .await
    }

    /// The "Status" section (task #896).
    pub async fn account_security_status(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountSecurityStatusRequest,
    ) -> Result<assay_contracts::auth::InternalAccountSecurityStatusResponse, InternalCallError>
    {
        self.post_internal("/internal/account/security/status", correlation_id, req)
            .await
    }

    /// The user's own login history (task #879).
    pub async fn account_sign_in_history(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountSignInHistoryRequest,
    ) -> Result<assay_contracts::auth::InternalAccountSignInHistoryResponse, InternalCallError>
    {
        self.post_internal("/internal/account/sign-in-history", correlation_id, req)
            .await
    }

    /// Registers the current browser as a device (task #872).
    pub async fn account_register_device(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountRegisterDeviceRequest,
    ) -> Result<assay_contracts::auth::InternalAccountRegisterDeviceResponse, InternalCallError>
    {
        self.post_internal("/internal/account/devices/register", correlation_id, req)
            .await
    }

    /// Revokes a device registration (task #872).
    pub async fn account_revoke_device(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountRevokeDeviceRequest,
    ) -> Result<assay_contracts::auth::InternalAccountRevokeDeviceResponse, InternalCallError> {
        self.post_internal("/internal/account/devices/revoke", correlation_id, req)
            .await
    }

    /// The "SSH keys" section (task #885).
    pub async fn account_ssh_keys(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountSshKeysRequest,
    ) -> Result<assay_contracts::auth::InternalAccountSshKeysResponse, InternalCallError> {
        self.post_internal("/internal/account/ssh-keys", correlation_id, req)
            .await
    }

    /// Registers an SSH public key (task #885).
    pub async fn account_register_ssh_key(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountRegisterSshKeyRequest,
    ) -> Result<assay_contracts::auth::InternalAccountRegisterSshKeyResponse, InternalCallError>
    {
        self.post_internal("/internal/account/ssh-keys/register", correlation_id, req)
            .await
    }

    /// Revokes an SSH public key (task #885).
    pub async fn account_revoke_ssh_key(
        &self,
        correlation_id: &str,
        req: &assay_contracts::auth::InternalAccountRevokeSshKeyRequest,
    ) -> Result<assay_contracts::auth::InternalAccountRevokeSshKeyResponse, InternalCallError> {
        self.post_internal("/internal/account/ssh-keys/revoke", correlation_id, req)
            .await
    }

    /// Enumerates the logged-in user's tenants (`ACTIVE`) (for the tenant switcher UI).
    pub async fn account_tenants(
        &self,
        req: &assay_contracts::auth::InternalAccountTenantsRequest,
    ) -> Result<assay_contracts::auth::InternalAccountTenantsResponse, InternalCallError> {
        self.post_internal("/internal/account/tenants", "", req)
            .await
    }
}
