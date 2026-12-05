//! The account screen: confirming an enrollment, listing and revoking keys.

use super::*;

impl AppApprovalService {
    // ── Account screen (web) ──────────────────────────────────────────

    /// Content shown on the registration confirmation screen.
    pub async fn enrollment_for_confirmation(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        enrollment_id: &str,
    ) -> EnrollmentViewOutcome {
        if self.policy.is_none() {
            return EnrollmentViewOutcome::NotFound;
        }
        let now = self.deps.clock.now();
        match self.active_session(sso_session_id, now).await {
            Ok(Some(_)) => {}
            Ok(None) => return EnrollmentViewOutcome::SessionExpired,
            Err(e) => return EnrollmentViewOutcome::Internal(e),
        }
        match self.live_enrollment(tenant, enrollment_id, now).await {
            Ok(ApproverEnrollment {
                stage:
                    EnrollmentStage::AwaitingConfirmation {
                        device_name,
                        security_level,
                        ..
                    },
                created_at,
                ..
            }) => EnrollmentViewOutcome::Ready(EnrollmentView {
                device_name,
                security_level,
                created_at,
            }),
            Ok(_) | Err(AppApproverError::NotFound | AppApproverError::Expired) => {
                EnrollmentViewOutcome::NotFound
            }
            Err(e) => EnrollmentViewOutcome::Internal(format!("{e:?}")),
        }
    }

    /// The user confirmed the registration (only within 5 minutes of confirming with a passkey). Issues the code returned to the app.
    pub async fn confirm_enrollment(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        enrollment_id: &str,
    ) -> ConfirmEnrollmentOutcome {
        if self.policy.is_none() {
            return ConfirmEnrollmentOutcome::NotFound;
        }
        let now = self.deps.clock.now();
        let (session, user) = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return ConfirmEnrollmentOutcome::SessionExpired,
            Err(e) => return ConfirmEnrollmentOutcome::Internal(e),
        };
        match self
            .deps
            .sso_sessions
            .passkey_verified_at(&session.session_hash)
            .await
        {
            Ok(at) if passkey_verified_recently(&session, at, now) => {}
            Ok(_) => return ConfirmEnrollmentOutcome::PasskeyRequired,
            Err(e) => return ConfirmEnrollmentOutcome::Internal(e.to_string()),
        }
        match self
            .deps
            .memberships
            .is_active_member(tenant.tenant_id(), user.id)
            .await
        {
            Ok(true) => {}
            Ok(false) => return ConfirmEnrollmentOutcome::NotFound,
            Err(e) => return ConfirmEnrollmentOutcome::Internal(e.to_string()),
        }
        let mut enrollment = match self.live_enrollment(tenant, enrollment_id, now).await {
            Ok(e) => e,
            Err(AppApproverError::Internal(e)) => return ConfirmEnrollmentOutcome::Internal(e),
            Err(_) => return ConfirmEnrollmentOutcome::NotFound,
        };
        let EnrollmentStage::AwaitingConfirmation {
            public_key_spki,
            security_level,
            device_name,
        } = enrollment.stage.clone()
        else {
            return ConfirmEnrollmentOutcome::NotFound;
        };
        let code = app_approver::random_value();
        enrollment.stage = EnrollmentStage::Confirmed {
            public_key_spki,
            security_level,
            device_name,
            user_id: user.id,
            code_hash: crypto::sha256_hex(&code),
            code_expires_at: (now + Duration::seconds(ENROLLMENT_CODE_TTL_SECS))
                .min(enrollment.expires_at),
        };
        match self
            .deps
            .enrollments
            .advance(&enrollment, "awaiting_confirmation")
            .await
        {
            Ok(true) => ConfirmEnrollmentOutcome::Confirmed { code },
            Ok(false) => ConfirmEnrollmentOutcome::NotFound,
            Err(e) => ConfirmEnrollmentOutcome::Internal(e.to_string()),
        }
    }

    /// The "authenticator app" rows of "my devices".
    pub async fn keys_for_account(&self, sso_session_id: &str) -> ApproverKeysOutcome {
        let now = self.deps.clock.now();
        let user = match self.active_session(sso_session_id, now).await {
            Ok(Some((_, user))) => user,
            Ok(None) => return ApproverKeysOutcome::SessionExpired,
            Err(e) => return ApproverKeysOutcome::Internal(e),
        };
        match self.deps.keys.list_for_user(user.id).await {
            Ok(keys) => ApproverKeysOutcome::Listed(
                keys.into_iter()
                    .map(|k| ApproverKeySummary {
                        id: k.id,
                        device_name: k.device_name,
                        security_level: k.security_level,
                        registered_at: k.registered_at,
                        last_used_at: k.last_used_at,
                    })
                    .collect(),
            ),
            Err(e) => ApproverKeysOutcome::Internal(e.to_string()),
        }
    }

    /// Revokes a key from the account screen. Login states approved with that key also end (the current screen's stays).
    pub async fn revoke_from_account(
        &self,
        tenant: TenantContext,
        sso_session_id: &str,
        key: Uuid,
        ctx: &RequestContext,
    ) -> RevokeApproverKeyOutcome {
        let now = self.deps.clock.now();
        let (session, user) = match self.active_session(sso_session_id, now).await {
            Ok(Some(active)) => active,
            Ok(None) => return RevokeApproverKeyOutcome::SessionExpired,
            Err(e) => return RevokeApproverKeyOutcome::Internal(e),
        };
        match self
            .remove_key(tenant, &user, key, Some(&session.session_hash), now, ctx)
            .await
        {
            Ok(Some(sessions)) => RevokeApproverKeyOutcome::Revoked { sessions },
            Ok(None) => RevokeApproverKeyOutcome::NotFound,
            Err(e) => RevokeApproverKeyOutcome::Internal(format!("{e:?}")),
        }
    }

    /// Deletes the key and ends login states and refresh tokens approved with it. Returns the number deleted.
    ///
    /// `keep_session` is the account screen's login state (do not kick the user out of their own screen).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn remove_key(
        &self,
        tenant: TenantContext,
        user: &User,
        key: Uuid,
        keep_session: Option<&str>,
        now: OffsetDateTime,
        ctx: &RequestContext,
    ) -> Result<Option<usize>, AppApproverError> {
        // Before deleting, fetch login states approved with the key (deleting makes the binding NULL).
        let sessions = self.deps.keys.approved_sessions(key).await?;
        let Some(removed) = self.deps.keys.delete(user.id, key).await? else {
            return Ok(None);
        };
        let mut ended = 0;
        for hash in sessions {
            if Some(hash.as_str()) == keep_session {
                continue;
            }
            self.deps.sso_sessions.delete(&hash).await?;
            self.deps
                .refresh_tokens
                .revoke_all_for_session(user.id, &sso_session::sid_of(&hash), now)
                .await?;
            ended += 1;
        }
        self.deps
            .audit
            .record(
                AuditEventType::ApproverKeyRevoked,
                AuditResult::Success,
                Some(tenant.tenant_id()),
                Some(user.id),
                None,
                Some(&format!("approver_key={} sessions={ended}", removed.id)),
                ctx,
            )
            .await;
        self.alert(
            user,
            SecurityAlertKind::ApproverKeyRevoked {
                device_name: removed.device_name.clone(),
            },
            now,
            None,
            ctx,
            &removed.key_id,
        )
        .await;
        Ok(Some(ended))
    }
}
