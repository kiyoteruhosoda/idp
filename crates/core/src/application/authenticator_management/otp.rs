//! One-time codes by email and SMS, and registering the phone they go to.

use super::*;

impl AuthenticatorManagementService {
    /// Issues and sends an email OTP. The destination is the registered email address.
    pub async fn send_email_otp(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        ctx: &RequestContext,
    ) -> Result<(), AuthenticatorManagementError> {
        let user = self
            .users
            .find_by_id(user_id)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?
            .ok_or(AuthenticatorManagementError::NotFound)?;

        // Authenticators belong to the user and are managed by the home tenant (ADR-0009). Codes are also
        // sent through the home tenant's channel (ADR-0058 §8). Not decided by the login screen's tenant (guest membership).
        let server = self
            .system_settings
            .smtp_server_for(user.tenant_id)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?
            .ok_or(AuthenticatorManagementError::MailUnavailable)?;

        let now = self.clock.now();
        self.ensure_may_send_otp(user_id, AuthenticatorType::EmailOtp, now)
            .await?;
        // Always revoke the previous code. With several valid codes at once, brute force success rate multiplies by their number.
        self.authenticators
            .revoke_all_of_type(user_id, AuthenticatorType::EmailOtp, now)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;

        let code = numeric_code(EMAIL_OTP_DIGITS);
        let row = UserAuthenticator {
            id: self.ids.new_id(),
            user_id,
            authenticator_type: AuthenticatorType::EmailOtp,
            status: AuthenticatorStatus::Active,
            label: String::new(),
            secret_encrypted: Some(crypto::sha256_hex(&code)),
            target: Some(user.email.clone()),
            confirmed_at: Some(now),
            last_used_at: None,
            expires_at: Some(now + Duration::seconds(EMAIL_OTP_TTL_SECS)),
            revoked_at: None,
            created_at: now,
            updated_at: now,
        };
        self.authenticators
            .create(&row)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;

        // The body is for users, not in the operations language (English), so translation should belong to Presentation,
        // but sending mail must complete in the Application layer (the send result is used in the decision).
        // Same as the existing mail texts (invitation, password reset): built in English here.
        let mail = OutgoingEmail {
            to: user.email.clone(),
            subject: "Your verification code".to_string(),
            body_text: format!(
                "Your verification code is {code}.\n\n\
                 It expires in {} minutes. If you did not request it, you can ignore this email.\n",
                EMAIL_OTP_TTL_SECS / 60
            ),
        };
        self.mailer
            .send(&server, &mail)
            .await
            .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))?;

        self.audit
            .record(
                AuditEventType::EmailOtpSent,
                AuditResult::Success,
                Some(tenant_id),
                Some(user_id),
                None,
                // The destination address is PII, so it is not recorded.
                None,
                ctx,
            )
            .await;
        Ok(())
    }

    // ── SMS OTP (AP13) ─────────────────────────────────────────────────────
    //
    // Unlike email OTP, SMS requires **the destination to be registered and confirmed first**. `users` has no phone
    // number column, and even if it did, "contact info" and "second-factor destination" are different things (if changing
    // contact info silently changed the second-factor destination, it would be a takeover path). So the registry's
    // (`user_authenticators`) `sms_otp` row itself holds the registered phone number:
    //
    // | row | status | target | secret_encrypted | expires_at |
    // |---|---|---|---|---|
    // | registration awaiting confirmation | pending | phone number | SHA-256 of confirmation code | set (GC deletes it if abandoned) |
    // | confirmed registration | active | phone number | NULL | **NULL** (never deleted) |
    // | issued OTP | active | phone number | SHA-256 of code | set |
    //
    // Dropping the expiry from the confirmed registration is the point; if kept, GC deletes the row and the registration is silently lost.

    /// Starts registering a phone number (sends a confirmation code by SMS). AP13.
    ///
    /// Existing registrations (including confirmed ones) are revoked. One number per user, because with several,
    /// neither the user nor operations could see "which one it was sent to". To change the number,
    /// register again.
    pub async fn start_phone_registration(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        raw_phone: &str,
        ctx: &RequestContext,
    ) -> Result<(), AuthenticatorManagementError> {
        // Format checking and normalization use the same rules as login identifier phone numbers (with two checks,
        // "numbers that can be registered but not sent to" would appear).
        let phone = LoginIdentifierType::PhoneNumber
            .normalize_checked(raw_phone)
            .map_err(|_| AuthenticatorManagementError::InvalidPhoneNumber)?;

        let gateway = self.usable_sms_gateway().await?;

        let now = self.clock.now();
        // This is a re-registration, so replace it along with any confirmed registration.
        self.authenticators
            .revoke_all_of_type(user_id, AuthenticatorType::SmsOtp, now)
            .await
            .map_err(internal)?;

        let code = numeric_code(SMS_OTP_DIGITS);
        let row = UserAuthenticator {
            id: self.ids.new_id(),
            user_id,
            authenticator_type: AuthenticatorType::SmsOtp,
            status: AuthenticatorStatus::Pending,
            label: String::new(),
            secret_encrypted: Some(crypto::sha256_hex(&code)),
            target: Some(phone.clone()),
            confirmed_at: None,
            last_used_at: None,
            expires_at: Some(now + Duration::seconds(PHONE_CONFIRMATION_TTL_SECS)),
            revoked_at: None,
            created_at: now,
            updated_at: now,
        };
        self.authenticators.create(&row).await.map_err(internal)?;

        self.send_code(&gateway, &phone, &code, PHONE_CONFIRMATION_TTL_SECS)
            .await?;
        self.record_sms_sent(tenant_id, user_id, "phone_confirmation", ctx)
            .await;
        Ok(())
    }

    /// Confirms the phone number registration with the sent confirmation code (AP13). `true` on success.
    pub async fn confirm_phone_registration(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        code: &str,
        ctx: &RequestContext,
    ) -> Result<bool, AuthenticatorManagementError> {
        let normalized = code.trim().replace([' ', '-'], "");
        if normalized.is_empty() {
            return Ok(false);
        }
        let confirmed = self
            .authenticators
            .confirm_pending(
                user_id,
                AuthenticatorType::SmsOtp,
                &crypto::sha256_hex(&normalized),
                self.clock.now(),
            )
            .await
            .map_err(internal)?
            .is_some();

        if confirmed {
            self.audit
                .record(
                    AuditEventType::AuthenticatorStatusChanged,
                    AuditResult::Success,
                    Some(tenant_id),
                    Some(user_id),
                    None,
                    // The phone number is PII, so it is not recorded (only the kind is kept).
                    Some("type=sms_otp status=active"),
                    ctx,
                )
                .await;
        }
        Ok(confirmed)
    }

    /// Whether a registered phone number exists (used by the screen to show "register" vs "registered").
    /// Returns only presence, not the number itself (don't carry PII around more than needed).
    pub async fn has_confirmed_phone(
        &self,
        user_id: Uuid,
    ) -> Result<bool, AuthenticatorManagementError> {
        Ok(self.confirmed_phone(user_id).await?.is_some())
    }

    /// Issues an SMS OTP and sends it to the registered phone number (AP13).
    pub async fn send_sms_otp(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        ctx: &RequestContext,
    ) -> Result<(), AuthenticatorManagementError> {
        let gateway = self.usable_sms_gateway().await?;
        let phone = self
            .confirmed_phone(user_id)
            .await?
            .ok_or(AuthenticatorManagementError::PhoneNotRegistered)?;

        let now = self.clock.now();
        self.ensure_may_send_otp(user_id, AuthenticatorType::SmsOtp, now)
            .await?;
        // Revoke only the previous code. `revoke_all_of_type` would also wipe the registered phone number
        // and sending would no longer work afterwards.
        self.authenticators
            .revoke_issued_codes_of_type(user_id, AuthenticatorType::SmsOtp, now)
            .await
            .map_err(internal)?;

        let code = numeric_code(SMS_OTP_DIGITS);
        let row = UserAuthenticator {
            id: self.ids.new_id(),
            user_id,
            authenticator_type: AuthenticatorType::SmsOtp,
            status: AuthenticatorStatus::Active,
            label: String::new(),
            secret_encrypted: Some(crypto::sha256_hex(&code)),
            target: Some(phone.clone()),
            confirmed_at: Some(now),
            last_used_at: None,
            expires_at: Some(now + Duration::seconds(SMS_OTP_TTL_SECS)),
            revoked_at: None,
            created_at: now,
            updated_at: now,
        };
        self.authenticators.create(&row).await.map_err(internal)?;

        self.send_code(&gateway, &phone, &code, SMS_OTP_TTL_SECS)
            .await?;
        self.record_sms_sent(tenant_id, user_id, "sms_otp", ctx)
            .await;
        Ok(())
    }

    /// Verifies and consumes an SMS OTP (one-time). `true` on success.
    pub async fn consume_sms_otp(
        &self,
        user_id: Uuid,
        code: &str,
    ) -> Result<bool, AuthenticatorManagementError> {
        consume_single_use_code(
            self.authenticators.as_ref(),
            user_id,
            AuthenticatorType::SmsOtp,
            code,
            self.clock.now(),
        )
        .await
        .map_err(internal)
    }

    /// Checks the OTP resend interval and count (task #749). ⚠ Call before revoking the previous code.
    pub(super) async fn ensure_may_send_otp(
        &self,
        user_id: Uuid,
        authenticator_type: AuthenticatorType,
        now: OffsetDateTime,
    ) -> Result<(), AuthenticatorManagementError> {
        let rows = self
            .authenticators
            .list_for_user(user_id)
            .await
            .map_err(internal)?;
        if may_send_otp(&rows, authenticator_type, now) {
            Ok(())
        } else {
            Err(AuthenticatorManagementError::OtpRateLimited)
        }
    }

    /// SMS gateway settings usable for sending. `SmsUnavailable` if not configured.
    pub(super) async fn usable_sms_gateway(
        &self,
    ) -> Result<crate::domain::sms::SmsGatewayConfig, AuthenticatorManagementError> {
        self.system_settings
            .sms_gateway()
            .await
            .map_err(internal)?
            .filter(|g| g.is_usable())
            .ok_or(AuthenticatorManagementError::SmsUnavailable)
    }

    /// Extracts the phone number from the confirmed registration (`active` with no expiry).
    pub(super) async fn confirmed_phone(
        &self,
        user_id: Uuid,
    ) -> Result<Option<String>, AuthenticatorManagementError> {
        let rows = self
            .authenticators
            .list_usable_for_user(user_id, Some(AuthenticatorType::SmsOtp), self.clock.now())
            .await
            .map_err(internal)?;
        // Rows of issued codes have the same kind, so only look at **rows without an expiry** (= the registration).
        Ok(rows
            .into_iter()
            .find(|r| r.expires_at.is_none())
            .and_then(|r| r.target))
    }

    /// Builds and sends the code body. The body is for users, but like email OTP it is in English
    /// (sending must complete in the Application layer, and there is no translation hook here).
    pub(super) async fn send_code(
        &self,
        gateway: &crate::domain::sms::SmsGatewayConfig,
        phone: &str,
        code: &str,
        ttl_secs: i64,
    ) -> Result<(), AuthenticatorManagementError> {
        let sms = OutgoingSms {
            to: phone.to_string(),
            body_text: format!(
                "Your verification code is {code}. It expires in {} minutes.",
                ttl_secs / 60
            ),
        };
        self.sms.send(gateway, &sms).await.map_err(internal)
    }

    /// Audit of the send. **Neither the phone number nor the code is recorded** (only the purpose is kept).
    pub(super) async fn record_sms_sent(
        &self,
        tenant_id: crate::domain::tenant::TenantId,
        user_id: Uuid,
        purpose: &str,
        ctx: &RequestContext,
    ) {
        self.audit
            .record(
                AuditEventType::SmsOtpSent,
                AuditResult::Success,
                Some(tenant_id),
                Some(user_id),
                None,
                Some(&format!("purpose={purpose}")),
                ctx,
            )
            .await;
    }

    /// Verifies and consumes an email OTP (one-time). `true` on success.
    pub async fn consume_email_otp(
        &self,
        user_id: Uuid,
        code: &str,
    ) -> Result<bool, AuthenticatorManagementError> {
        consume_single_use_code(
            self.authenticators.as_ref(),
            user_id,
            AuthenticatorType::EmailOtp,
            code,
            self.clock.now(),
        )
        .await
        .map_err(|e| AuthenticatorManagementError::Internal(e.to_string()))
    }

    // ── Registry sync (TOTP, WebAuthn) ──────────────────────────────────────
    //
    // The secrets still live in the old tables (expand phase), so every registration/deletion mirrors the same
    // event into the registry. If this is missed, the registry becomes "a list including authenticators that can't
    // actually be used", trustworthy neither as a list nor as what the authentication policy refers to.
}
