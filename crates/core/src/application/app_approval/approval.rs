//! What the app does with a request: view, approve, deny.

use super::*;

impl AppApprovalService {
    // ── Approval (app) ───────────────────────────────────────────────────

    /// Request content (shown by the app before approval).
    pub async fn view_request(
        &self,
        tenant: TenantContext,
        request_id: &str,
    ) -> Result<ApprovalRequestView, AppApproverError> {
        self.policy()?;
        let now = self.deps.clock.now();
        let request = self
            .deps
            .requests
            .find(tenant.tenant_id().as_uuid(), request_id)
            .await?
            .ok_or(AppApproverError::NotFound)?;
        if request.is_expired_at(now) {
            return Err(AppApproverError::Expired);
        }
        let client_name = match request.client_id.as_deref() {
            Some(client_id) => Some(
                self.deps
                    .clients
                    .find_by_client_id(tenant.tenant_id(), client_id)
                    .await?
                    .map(|c| c.app_name)
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| client_id.to_string()),
            ),
            None => None,
        };
        Ok(ApprovalRequestView {
            request_id: request.id,
            challenge: request.challenge,
            state: request.state,
            created_at: request.created_at,
            expires_at: request.expires_at,
            ip_address: request.ip_address,
            country: request.country,
            client_name,
        })
    }

    /// Approves. The returned code is usable once, for 30 seconds.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn approve(
        &self,
        tenant: TenantContext,
        request_id: &str,
        key_id: &str,
        signature: &str,
        ctx: &RequestContext,
    ) -> Result<Approved, AppApproverError> {
        self.policy()?;
        let now = self.deps.clock.now();
        let (request, key, user) = self
            .signed_decision(tenant, request_id, key_id, signature, SignedAction::Approve)
            .await?;
        let code = app_approver::random_value();
        let expires_at = (now + Duration::seconds(APPROVAL_CODE_TTL_SECS)).min(request.expires_at);
        if !self
            .deps
            .requests
            .approve(
                &request.id,
                key.id,
                user.id,
                &crypto::sha256_hex(&code),
                expires_at,
            )
            .await?
        {
            return Err(AppApproverError::Conflict);
        }
        if let Err(e) = self.deps.keys.touch(key.id, now).await {
            tracing::warn!(error = %e, "approver key usage could not be recorded");
        }
        self.deps
            .audit
            .record(
                AuditEventType::AppApprovalApproved,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(user.id),
                request.client_id.as_deref(),
                Some(&format!("approver_key={}", key.id)),
                ctx,
            )
            .await;
        Ok(Approved { code })
    }

    /// Denies.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn deny(
        &self,
        tenant: TenantContext,
        request_id: &str,
        key_id: &str,
        signature: &str,
        ctx: &RequestContext,
    ) -> Result<(), AppApproverError> {
        self.policy()?;
        let (request, key, user) = self
            .signed_decision(tenant, request_id, key_id, signature, SignedAction::Deny)
            .await?;
        if !self
            .deps
            .requests
            .transition(&request.id, ApprovalState::Pending, ApprovalState::Denied)
            .await?
        {
            return Err(AppApproverError::Conflict);
        }
        self.deps
            .audit
            .record(
                AuditEventType::AppApprovalDenied,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(user.id),
                request.client_id.as_deref(),
                Some(&format!("approver_key={}", key.id)),
                ctx,
            )
            .await;
        Ok(())
    }

    /// Common checks for approve/deny: the request is alive and waiting, the key is valid, the signature matches, the owner can use this organization.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn signed_decision(
        &self,
        tenant: TenantContext,
        request_id: &str,
        key_id: &str,
        signature: &str,
        action: SignedAction,
    ) -> Result<(ApprovalRequest, ApproverKey, User), AppApproverError> {
        let now = self.deps.clock.now();
        let request = self
            .deps
            .requests
            .find(tenant.tenant_id().as_uuid(), request_id)
            .await?
            .ok_or(AppApproverError::NotFound)?;
        if request.is_expired_at(now) {
            return Err(AppApproverError::Expired);
        }
        if request.state != ApprovalState::Pending {
            return Err(AppApproverError::Conflict);
        }
        let key = self
            .deps
            .keys
            .find_by_key_id(key_id)
            .await?
            .ok_or(AppApproverError::KeyRevoked)?;
        let message = signed_message(
            action,
            &tenant.tenant_id().as_uuid().to_string(),
            &request.id,
            &request.challenge,
        );
        if !signature_matches(&key.public_key_spki, &message, signature) {
            return Err(AppApproverError::SignatureInvalid);
        }
        let user = self.member(tenant.tenant_id(), key.user_id).await?;
        Ok((request, key, user))
    }
}
