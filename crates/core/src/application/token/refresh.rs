//! The refresh_token grant.

use super::*;

impl TokenService {
    /// Processing of the `refresh_token` grant (rotation + reuse detection).
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub(super) async fn exchange_refresh_token(
        &self,
        tenant: TenantContext,
        cmd: TokenCommand,
        proof: Option<VerifiedDpopProof>,
        ctx: &RequestContext,
    ) -> Result<IssuedTokens, TokenError> {
        let tenant_id = tenant.tenant_id();
        // 1. Determine and authenticate client_id.
        let (client_id, _) = self
            .client_verifier
            .verify(tenant, &cmd.credentials, ctx)
            .await?;

        // 1b. The audience (`resource`, ADR-0084). Looked at before the refresh token is read, so a refused
        //     `resource` leaves the presented refresh token untouched (and an admin API URI is refused as before).
        let audience = self
            .user_token_audience(tenant_id, &client_id, None, cmd.resource.as_deref(), ctx)
            .await?;

        // 2. Extract the refresh_token parameter.
        let Some(rt_plain) = cmd.refresh_token.as_deref().filter(|v| !v.is_empty()) else {
            return Err(TokenError::new(
                OAuthErrorCode::InvalidRequest,
                "refresh_token is required",
            ));
        };
        let rt_hash = crypto::sha256_hex(rt_plain);
        let now = self.clock.now();

        // 3. Token lookup (including the issuing tenant match. Tokens issued by other tenants are not resolved).
        let stored = match self.refresh_tokens.find_by_hash(tenant_id, &rt_hash).await {
            Ok(Some(t)) => t,
            Ok(None) => {
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidGrant,
                    "refresh_token not found",
                ));
            }
            Err(e) => return Err(internal(&e)),
        };

        // 4. Check client_id match.
        if stored.client_id != client_id {
            return Err(TokenError::new(
                OAuthErrorCode::InvalidGrant,
                "refresh_token was issued to another client",
            ));
        }

        // 4b. DPoP binding (ADR-0075 decision 7). ⚠ **Check before reuse detection**: even if someone without the key
        //     presents a stolen token, do not let them revoke the whole family and stop the owner's app.
        //     If an unbound token comes with a proof, bind to that key from the new token on
        //     (so apps updated to a DPoP-enabled version can migrate without signing in again).
        let bound_jkt = match (stored.dpop_jkt.as_deref(), proof.as_ref()) {
            (Some(_), None) => {
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidDpopProof,
                    "this refresh_token is bound to a key; a DPoP proof is required",
                ));
            }
            (Some(bound), Some(p)) if bound != p.jkt => {
                self.audit
                    .record(
                        AuditEventType::RefreshTokenKeyMismatch,
                        AuditResult::Failure,
                        Some(tenant_id),
                        Some(stored.user_id),
                        Some(&client_id),
                        Some("refresh token presented with a DPoP proof of another key; nothing revoked"),
                        ctx,
                    )
                    .await;
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidGrant,
                    "refresh_token is bound to another key",
                ));
            }
            (Some(bound), Some(_)) => Some(bound.to_string()),
            (None, Some(p)) => Some(p.jkt.clone()),
            (None, None) => None,
        };

        // 5. Reuse detection: if a new token was already issued from the same token, revoke the whole chain.
        let already_rotated = match self.refresh_tokens.exists_by_parent_hash(&rt_hash).await {
            Ok(v) => v,
            Err(e) => return Err(internal(&e)),
        };
        if already_rotated {
            // This token was already rotated -> possible reuse attack.
            // Revoking only the presented token would let **descendants** rotated from it survive
            // (if the attacker exchanged first, the attacker's side remains). Revoke the whole family derived from the same grant,
            // and make the legitimate RP re-authenticate too (SEC8. RFC 6819 §5.2.2.3 / OAuth 2.1).
            // If revocation fails, return 500 and fail (previously this was swallowed as best-effort, but
            // the state "reuse detected but nothing revoked" must not be returned as success).
            let revoked = match self
                .refresh_tokens
                .revoke_family(tenant_id, &stored.family_hash(), now)
                .await
            {
                Ok(n) => n,
                Err(e) => return Err(internal(&e)),
            };
            self.audit
                .record(
                    AuditEventType::RefreshTokenReuseDetected,
                    AuditResult::Failure,
                    Some(tenant_id),
                    Some(stored.user_id),
                    Some(&client_id),
                    Some(&format!(
                        "refresh token already rotated; revoked {revoked} token(s) in the grant family"
                    )),
                    ctx,
                )
                .await;
            self.note_refresh_reuse(&stored, &client_id, now).await;
            return Err(TokenError::new(
                OAuthErrorCode::InvalidGrant,
                "refresh_token has already been used",
            ));
        }

        // 6. Validity check (revoked, expired).
        if !stored.is_valid_at(now) {
            return Err(TokenError::new(
                OAuthErrorCode::InvalidGrant,
                "refresh_token is revoked or expired",
            ));
        }

        // 7. Check the user's status.
        let user = self.load_active_user(stored.user_id, ctx).await?;

        // 7b. May this app still be used (ADR-0054. task #582)? After being unassigned or after the app was
        //     stopped, new tokens kept being issued until expiry with the refresh tokens held.
        //     When refusing, stop the tokens issued under that permission along with the family (the next attempt gets the same answer).
        //     During staged rollout (`record_only`) `check` lets it through, giving the same answer as code issuance.
        if let ApplicationGate::Denied { .. } = self
            .application_access
            .check(tenant_id, &client_id, stored.user_id, ctx)
            .await
        {
            if let Err(e) = self
                .refresh_tokens
                .revoke_family(tenant_id, &stored.family_hash(), now)
                .await
            {
                return Err(internal(&e));
            }
            return Err(TokenError::new(
                OAuthErrorCode::InvalidGrant,
                "the user may no longer use this application",
            ));
        }

        // 8. Revoke the old token (rotation). ⚠ **Only the side that revoked it continues** (task #586).
        //    If 2 requests come concurrently with the same token, both pass the reuse detection above (whether a child exists). If the revocation count
        //    is 0, the other one used it first: stop the whole family as reuse (even if a stolen token races the legitimate
        //    RP, do not let it create a parallel live chain).
        match self.refresh_tokens.revoke(&rt_hash, now).await {
            Ok(1..) => {}
            Ok(0) => {
                let revoked = match self
                    .refresh_tokens
                    .revoke_family(tenant_id, &stored.family_hash(), now)
                    .await
                {
                    Ok(n) => n,
                    Err(e) => return Err(internal(&e)),
                };
                self.audit
                    .record(
                        AuditEventType::RefreshTokenReuseDetected,
                        AuditResult::Failure,
                        Some(tenant_id),
                        Some(stored.user_id),
                        Some(&client_id),
                        Some(&format!(
                            "refresh token was rotated concurrently; revoked {revoked} token(s) in the grant family"
                        )),
                        ctx,
                    )
                    .await;
                self.note_refresh_reuse(&stored, &client_id, now).await;
                return Err(TokenError::new(
                    OAuthErrorCode::InvalidGrant,
                    "refresh_token has already been used",
                ));
            }
            Err(e) => return Err(internal(&e)),
        }

        // 9. Issue new tokens.
        let has = |s: Scope| stored.scope.iter().any(|v| v == s.as_str());
        let scope_str = stored.scope.join(" ");
        let iat = now.unix_timestamp();
        let issuer = self.signer.issuer(tenant_id);

        let (refreshed_acr, refreshed_amr) =
            authentication_claims(stored.authentication_methods.as_ref());
        let id_claims = IdTokenClaims {
            iss: issuer.clone(),
            sub: user.sub.to_string(),
            aud: client_id.clone(),
            exp: iat + self.signer.lifetimes().id.as_secs() as i64,
            iat,
            // Authentication was not redone, so the time of the original sign-in is kept (task #584). Using "now" would let
            // RPs' "re-authenticate within N minutes" imposed via `auth_time` be bypassed just by repeating refreshes.
            auth_time: stored.auth_time_or_issued().unix_timestamp(),
            nonce: String::new(), // nonce is not needed in the refresh grant
            jti: Uuid::new_v4().to_string(),
            // Keeps pointing to the session established by the original authorization (the value carried over by rotation. G5).
            sid: stored.sid.clone(),
            // Authentication was not redone, so the strength claimed by the original authorization is carried over as is.
            acr: refreshed_acr,
            amr: refreshed_amr,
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
            // For a bound refresh token, the same key; for an unbound one with a proof attached,
            // that key (decision 7. Checked above).
            cnf: bound_jkt.clone().map(|jkt| KeyConfirmation { jkt }),
        };
        let id_token = self.sign_id_token(&id_claims).await?;
        let access_token = self.sign_access_token(&access_claims).await?;

        // 10. Issue a new Refresh Token (rotation).
        let new_rt_plain = crypto::random_token(32);
        let new_rt = RefreshToken {
            token_hash: crypto::sha256_hex(&new_rt_plain),
            parent_hash: Some(rt_hash.clone()),
            // Carry over the family identifier (SEC8). For pre-migration rows (`grant_hash` is NULL),
            // the hash of the presented token becomes the root of the new family.
            grant_hash: Some(stored.family_hash()),
            tenant_id,
            user_id: stored.user_id,
            client_id: client_id.clone(),
            scope: stored.scope.clone(),
            sid: stored.sid.clone(),
            authentication_methods: stored.authentication_methods.clone(),
            auth_time: Some(stored.auth_time_or_issued()),
            dpop_jkt: bound_jkt.clone(),
            expires_at: stored.expires_at, // TTL is carried over (not slid)
            revoked_at: None,
            created_at: now,
        };
        if let Err(e) = self.refresh_tokens.create(&new_rt).await {
            return Err(internal(&e));
        }

        // Sign-in history: record the party that sent the refresh (for an app's server, that server) (task #879).
        if let Some(sid) = stored.sid.as_deref() {
            log_history_error(
                self.sign_in_history
                    .record_refresh_use(
                        sid,
                        &client_id,
                        now,
                        ctx.ip_address.as_deref(),
                        ctx.user_agent.as_deref(),
                    )
                    .await,
                "refresh use",
            );
        }
        self.audit
            .record(
                AuditEventType::RefreshTokenUsed,
                AuditResult::Success,
                Some(tenant_id),
                Some(stored.user_id),
                Some(&client_id),
                None,
                ctx,
            )
            .await;
        self.audit
            .record(
                AuditEventType::RefreshTokenIssued,
                AuditResult::Success,
                Some(tenant_id),
                Some(stored.user_id),
                Some(&client_id),
                None,
                ctx,
            )
            .await;
        self.audit
            .record(
                AuditEventType::TokenIssued,
                AuditResult::Success,
                Some(tenant_id),
                Some(stored.user_id),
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
            refresh_token: Some(new_rt_plain),
            bound_to_key: bound_jkt.is_some(),
        })
    }
}
