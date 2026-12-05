//! Registering an approver key from the app.

use super::*;

impl AppApprovalService {
    // ── Key registration (app) ──────────────────────────────────────────────

    /// Starts registration intake and returns the challenge to include in the Key Attestation.
    pub async fn start_enrollment(
        &self,
        tenant: TenantContext,
        ctx: &RequestContext,
    ) -> Result<EnrollmentStarted, AppApproverError> {
        self.policy()?;
        let now = self.deps.clock.now();
        self.rate_limit(ctx, now)?;
        let enrollment = ApproverEnrollment::start(tenant.tenant_id().as_uuid(), now);
        self.deps.enrollments.insert(&enrollment).await?;
        Ok(EnrollmentStarted {
            enrollment_id: enrollment.id,
            challenge: enrollment.challenge,
            expires_at: enrollment.expires_at,
        })
    }

    /// Verifies the key's certificate chain (base64 DER, key certificate first) and moves to waiting for the user's confirmation.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn submit_key(
        &self,
        tenant: TenantContext,
        enrollment_id: &str,
        certificate_chain: &[String],
        device_name: &str,
        ctx: &RequestContext,
    ) -> Result<(), AppApproverError> {
        let policy = self.policy()?;
        let now = self.deps.clock.now();
        let mut enrollment = self.live_enrollment(tenant, enrollment_id, now).await?;
        if enrollment.stage != EnrollmentStage::AwaitingKey {
            return Err(AppApproverError::Conflict);
        }
        let device_name =
            app_approver::normalize_device_name(device_name).ok_or(AppApproverError::BadRequest)?;
        let chain = certificate_chain
            .iter()
            .map(|c| STANDARD.decode(c.trim().as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| AppApproverError::BadRequest)?;
        if chain.iter().any(|c| c.len() > MAX_CERT_BYTES) {
            return Err(AppApproverError::BadRequest);
        }
        let challenge = enrollment.challenge_bytes().ok_or_else(|| {
            AppApproverError::Internal("stored challenge is not base64url".into())
        })?;
        let attested = match verify_attestation(&chain, &challenge, policy) {
            Ok(key) => key,
            Err(rejection) => {
                self.deps
                    .audit
                    .record(
                        AuditEventType::ApproverKeyRejected,
                        AuditResult::Failure,
                        Some(tenant.tenant_id()),
                        None,
                        None,
                        Some(&format!("reason={}", rejection.as_str())),
                        ctx,
                    )
                    .await;
                // Discard the intake (do not let it be redone with the same challenge).
                let _ = self.deps.enrollments.delete(&enrollment.id).await;
                return Err(AppApproverError::AttestationRejected(rejection));
            }
        };
        let key_id = app_approver::key_id_of(&attested.public_key_spki);
        if self.deps.keys.find_by_key_id(&key_id).await?.is_some() {
            return Err(AppApproverError::AlreadyRegistered);
        }
        enrollment.stage = EnrollmentStage::AwaitingConfirmation {
            public_key_spki: attested.public_key_spki,
            security_level: attested.security_level,
            device_name,
        };
        if !self
            .deps
            .enrollments
            .advance(&enrollment, "awaiting_key")
            .await?
        {
            return Err(AppApproverError::Conflict);
        }
        Ok(())
    }

    /// Activates the intake with the code issued at the user's confirmation and the key's signature.
    #[expect(clippy::too_many_lines, clippy::too_many_arguments, reason = "legacy")]
    pub async fn activate(
        &self,
        tenant: TenantContext,
        enrollment_id: &str,
        code: &str,
        signature: &str,
        ctx: &RequestContext,
    ) -> Result<ActivatedKey, AppApproverError> {
        self.policy()?;
        let now = self.deps.clock.now();
        let enrollment = self.live_enrollment(tenant, enrollment_id, now).await?;
        let EnrollmentStage::Confirmed {
            public_key_spki,
            security_level,
            device_name,
            user_id,
            code_hash,
            code_expires_at,
        } = &enrollment.stage
        else {
            return Err(AppApproverError::Conflict);
        };
        if *code_expires_at <= now {
            return Err(AppApproverError::Expired);
        }
        if crypto::sha256_hex(code) != *code_hash {
            return Err(AppApproverError::SignatureInvalid);
        }
        let message = signed_message(
            SignedAction::Activate,
            &tenant.tenant_id().as_uuid().to_string(),
            enrollment_id,
            code,
        );
        if !signature_matches(public_key_spki, &message, signature) {
            return Err(AppApproverError::SignatureInvalid);
        }
        // Only the one that managed to delete the intake activates (double submission of the same code passes only once).
        if !self.deps.enrollments.delete(&enrollment.id).await? {
            return Err(AppApproverError::Conflict);
        }
        let user = self.member(tenant.tenant_id(), *user_id).await?;
        let key = ApproverKey {
            id: Uuid::now_v7(),
            user_id: user.id,
            key_id: app_approver::key_id_of(public_key_spki),
            public_key_spki: public_key_spki.clone(),
            security_level: *security_level,
            device_name: device_name.clone(),
            registered_at: now,
            last_used_at: None,
        };
        match self.deps.keys.insert(&key).await {
            Ok(()) => {}
            Err(DomainError::Conflict(_)) => return Err(AppApproverError::AlreadyRegistered),
            Err(e) => return Err(e.into()),
        }
        self.deps
            .audit
            .record(
                AuditEventType::ApproverKeyRegistered,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(user.id),
                None,
                Some(&format!(
                    "approver_key={} level={}",
                    key.id,
                    key.security_level.as_str()
                )),
                ctx,
            )
            .await;
        self.alert(
            &user,
            SecurityAlertKind::ApproverKeyRegistered {
                device_name: key.device_name.clone(),
            },
            now,
            None,
            ctx,
            &key.key_id,
        )
        .await;
        Ok(ActivatedKey {
            key_id: key.key_id,
            username: display_username(&user),
            display_name: user.name.clone().filter(|n| !n.is_empty()),
        })
    }

    /// Whether the app's key is still valid (the app asks on every launch; if revoked, it suggests registering again).
    pub async fn key_is_active(&self, key_id: &str) -> Result<bool, AppApproverError> {
        self.policy()?;
        Ok(self.deps.keys.find_by_key_id(key_id).await?.is_some())
    }

    /// Revokes the key from the app (`signed_at` within 5 minutes). Login states approved with that key also end.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn revoke_by_app(
        &self,
        tenant: TenantContext,
        key_id: &str,
        signed_at: &str,
        signature: &str,
        ctx: &RequestContext,
    ) -> Result<(), AppApproverError> {
        self.policy()?;
        let now = self.deps.clock.now();
        if !signed_at_is_fresh(signed_at, now) {
            return Err(AppApproverError::SignatureInvalid);
        }
        let key = self
            .deps
            .keys
            .find_by_key_id(key_id)
            .await?
            .ok_or(AppApproverError::NotFound)?;
        let message = signed_message(
            SignedAction::Revoke,
            &tenant.tenant_id().as_uuid().to_string(),
            key_id,
            signed_at,
        );
        if !signature_matches(&key.public_key_spki, &message, signature) {
            return Err(AppApproverError::SignatureInvalid);
        }
        let user = self
            .deps
            .users
            .find_by_id(key.user_id)
            .await?
            .ok_or(AppApproverError::NotFound)?;
        self.remove_key(tenant, &user, key.id, None, now, ctx)
            .await?
            .ok_or(AppApproverError::NotFound)?;
        Ok(())
    }
}
