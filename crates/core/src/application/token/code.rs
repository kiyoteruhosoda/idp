//! The authorization_code grant.

use super::*;

impl TokenService {
    /// Processing of the `authorization_code` grant.
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub(super) async fn exchange_code(
        &self,
        tenant: TenantContext,
        cmd: TokenCommand,
        proof: Option<VerifiedDpopProof>,
        ctx: &RequestContext,
    ) -> Result<IssuedTokens, TokenError> {
        let tenant_id = tenant.tenant_id();
        // 1-2. Determine client_id (Basic header takes precedence), then the client's existence, status and
        //      authentication (resolves only clients belonging to the flow's tenant).
        let (client_id, _) = self
            .client_verifier
            .verify(tenant, &cmd.credentials, ctx)
            .await?;

        // 2b. The audience (`resource`, ADR-0084). Decided **before** the code is consumed, so a refused
        //     `resource` does not use up the code.
        let audience = self
            .user_token_audience(tenant_id, &client_id, None, cmd.resource.as_deref(), ctx)
            .await?;

        // 3. Format validation of code_verifier (RFC 7636 §4.1).
        let Some(code_verifier) = cmd.code_verifier.as_deref().filter(|v| !v.is_empty()) else {
            return Err(TokenError::new(
                OAuthErrorCode::InvalidRequest,
                "code_verifier is required",
            ));
        };
        if !pkce::is_valid_code_verifier(code_verifier) {
            return Err(TokenError::new(
                OAuthErrorCode::InvalidRequest,
                "code_verifier must be 43-128 characters of [A-Za-z0-9-._~]",
            ));
        }

        // 4. Atomic one-time consumption of the code.
        let Some(code) = cmd
            .code
            .as_deref()
            .and_then(AuthorizationCodeValue::from_presented)
        else {
            return Err(TokenError::new(
                OAuthErrorCode::InvalidRequest,
                "code is required",
            ));
        };
        let now = self.clock.now();
        // The code hash is used for both consumption and the family key (`grant_hash`. SEC8), so it is computed only once.
        let code_hash = code.hash();
        let consumed = match self.codes.consume(tenant_id, &code_hash, now).await {
            Ok(c) => c,
            Err(e) => return Err(internal(&e)),
        };
        let Some(auth_code) = consumed else {
            // Distinguish why it could not be consumed (SEC8). "Expired" or "never existed" differ in meaning from
            // **a real reuse** (presenting a code already exchanged once again):
            // the former indicates RP implementation mistakes or delays, the latter a leaked code. Collapsing them into one string
            // would make attacks impossible to pick up from the audit.
            let used_code = match self.codes.find_used(tenant_id, &code_hash).await {
                Ok(v) => v,
                Err(e) => return Err(internal(&e)),
            };
            let (reason, used_code) = match used_code {
                Some(used) => {
                    // A real reuse. Revoke the token family issued by the first exchange.
                    // Since we cannot tell whether the attacker or the legitimate RP exchanged first, stopping both and
                    // forcing re-authentication is what RFC 6819 §5.2.1.1 requires.
                    let revoked = match self
                        .refresh_tokens
                        .revoke_family(tenant_id, code_hash.as_str(), now)
                        .await
                    {
                        Ok(n) => n,
                        Err(e) => return Err(internal(&e)),
                    };
                    (
                        format!("authorization code replayed; revoked {revoked} refresh token(s)"),
                        Some(used),
                    )
                }
                None => ("authorization code not found or expired".to_string(), None),
            };
            self.audit
                .record(
                    AuditEventType::AuthorizationCodeReuseDetected,
                    AuditResult::Failure,
                    Some(tenant_id),
                    used_code.map(|c| c.authentication().user_id()),
                    Some(&client_id),
                    Some(&reason),
                    ctx,
                )
                .await;
            return Err(TokenError::new(
                OAuthErrorCode::InvalidGrant,
                "authorization code is invalid, expired, or already used",
            ));
        };
        self.audit
            .record(
                AuditEventType::AuthorizationCodeUsed,
                AuditResult::Success,
                Some(tenant_id),
                Some(auth_code.authentication().user_id()),
                Some(&client_id),
                None,
                ctx,
            )
            .await;

        // 5-6. Check the presenting party, redirect_uri, and PKCE S256 (the aggregate checks them in order).
        if let Err(rejection) =
            auth_code.redeem(&client_id, cmd.redirect_uri.as_deref(), code_verifier)
        {
            let description = match rejection {
                CodeRedemptionRejection::IssuedToAnotherClient => {
                    "authorization code was issued to another client"
                }
                CodeRedemptionRejection::RedirectUriMismatch => {
                    "redirect_uri does not match the authorization request"
                }
                CodeRedemptionRejection::PkceMismatch => "PKCE verification failed",
            };
            return Err(TokenError::new(OAuthErrorCode::InvalidGrant, description));
        }
        let grant = auth_code.grant();
        let authentication = auth_code.authentication();

        // 7. Check the user's status.
        let user = self.load_active_user(authentication.user_id(), ctx).await?;

        // 8. Issue tokens (the scope carries over AuthorizationCodes.scope).
        let has_offline = grant.includes(Scope::OfflineAccess);
        let has = |s: Scope| grant.includes(s);
        let scope_str = grant.scope_string();
        let iat = now.unix_timestamp();
        // `iss` is composed per tenant (ADR-0009 §6). Bound to the issuing tenant (= the flow's tenant).
        let issuer = self.signer.issuer(tenant_id);

        let (code_acr, code_amr) =
            authentication_claims(authentication.methods().map(<[_]>::to_vec).as_ref());
        let id_claims = IdTokenClaims {
            iss: issuer.clone(),
            sub: user.sub.to_string(),
            aud: client_id.clone(),
            exp: iat + self.signer.lifetimes().id.as_secs() as i64,
            iat,
            auth_time: authentication.auth_time().unix_timestamp(),
            nonce: grant.nonce().to_string(),
            jti: Uuid::new_v4().to_string(),
            sid: authentication.sso_sid().map(str::to_string),
            acr: code_acr,
            amr: code_amr,
            email: has(Scope::Email).then(|| user.email.clone()),
            email_verified: has(Scope::Email).then_some(user.email_verified),
            preferred_username: has(Scope::Profile)
                .then(|| user.preferred_username.clone())
                .flatten(),
            name: has(Scope::Profile).then(|| user.name.clone()).flatten(),
        };
        let access_claims = AccessTokenClaims {
            iss: issuer.clone(),
            sub: user.sub.to_string(),
            aud: audience,
            client_id: client_id.clone(),
            scope: scope_str.clone(),
            exp: iat + self.signer.lifetimes().access.as_secs() as i64,
            iat,
            jti: Uuid::new_v4().to_string(),
            sub_type: None,
            // User sign-in tokens are not for the admin API (ADR-0037).
            perms: None,
            // If a proof is attached, bind to that key (ADR-0075 decision 1).
            cnf: proof
                .as_ref()
                .map(|p| KeyConfirmation { jkt: p.jkt.clone() }),
        };
        let id_token = self.sign_id_token(&id_claims).await?;
        let access_token = self.sign_access_token(&access_claims).await?;

        // 9. Issue a Refresh Token (only with the offline_access scope).
        let refresh_token_plain = if has_offline {
            let plain = crypto::random_token(32);
            let rt = RefreshToken {
                token_hash: crypto::sha256_hex(&plain),
                parent_hash: None,
                // The root of the token family derived from this grant (authorization code) (SEC8).
                // It is carried over to descendants by rotation, and can be revoked all at once with the same key from
                // reuse detection of either code or refresh.
                grant_hash: Some(code_hash.as_str().to_string()),
                tenant_id,
                user_id: authentication.user_id(),
                client_id: client_id.clone(),
                scope: grant.scope().to_vec(),
                // The ID Token's `sid` (G5). Carried over by rotation too, pointing to the same session as the logout_token.
                sid: authentication.sso_sid().map(str::to_string),
                // The ID Token's `acr` / `amr` (ADR-0043). Refresh does not redo authentication, so
                // the claimed strength does not change either. Carried over by rotation, like `sid`.
                authentication_methods: authentication.methods().map(<[_]>::to_vec),
                // The ID Token's `auth_time`. Refresh keeps claiming "the time of the last sign-in" (task #584).
                auth_time: Some(authentication.auth_time()),
                // Bind to the same key as the access token (ADR-0075 decision 1).
                dpop_jkt: proof.as_ref().map(|p| p.jkt.clone()),
                expires_at: now
                    + crate::domain::clock::duration_from_std(self.signer.lifetimes().refresh),
                revoked_at: None,
                created_at: now,
            };
            if let Err(e) = self.refresh_tokens.create(&rt).await {
                return Err(internal(&e));
            }
            self.audit
                .record(
                    AuditEventType::RefreshTokenIssued,
                    AuditResult::Success,
                    Some(tenant_id),
                    Some(authentication.user_id()),
                    Some(&client_id),
                    None,
                    ctx,
                )
                .await;
            Some(plain)
        } else {
            None
        };

        // Sign-in history: entered this app with this sign-in (task #879).
        if let Some(sid) = authentication.sso_sid() {
            log_history_error(
                self.sign_in_history
                    .record_app_issue(
                        authentication.user_id(),
                        tenant_id,
                        sid,
                        &client_id,
                        now,
                        has_offline,
                    )
                    .await,
                "app issue",
            );
        }

        self.audit
            .record(
                AuditEventType::TokenIssued,
                AuditResult::Success,
                Some(tenant_id),
                Some(authentication.user_id()),
                Some(&client_id),
                None,
                ctx,
            )
            .await;

        Ok(IssuedTokens {
            access_token,
            id_token: Some(id_token),
            expires_in: self.signer.lifetimes().access.as_secs(),
            scope: scope_str,
            refresh_token: refresh_token_plain,
            bound_to_key: proof.is_some(),
        })
    }
}
