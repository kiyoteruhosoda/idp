//! The client_credentials grant.

use super::*;

impl TokenService {
    /// Processing of the `client_credentials` grant (G4. RFC 6749 §4.4).
    ///
    /// It is a flow without a user, so only an Access Token is issued, with neither ID Token nor Refresh Token.
    /// `sub` is the client itself, and `sub_type` makes it distinguishable from user-principal tokens
    /// (`/userinfo` rejects this token, and `/introspect` looks at the client's status).
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub(super) async fn issue_client_credentials(
        &self,
        tenant: TenantContext,
        cmd: TokenCommand,
        ctx: &RequestContext,
    ) -> Result<IssuedTokens, TokenError> {
        let tenant_id = tenant.tenant_id();
        // 1. Client existence, status and authentication. `authenticate_client` lets public clients through, so
        //    here the grant permission check (`allows_client_credentials`) also enforces confidential.
        let client_id = resolve_client_id(&cmd)?;
        let client = self.load_active_client(tenant, &client_id, ctx).await?;
        self.authenticate_client(tenant, &client, &cmd, ctx).await?;

        // 2. Check grant permission. Only confidential clients that registered `client_credentials`.
        if !client.allows_client_credentials() {
            self.audit
                .record(
                    AuditEventType::ClientAuthenticationFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    None,
                    Some(&client_id),
                    Some("client_credentials_not_allowed"),
                    ctx,
                )
                .await;
            return Err(TokenError::new(
                OAuthErrorCode::UnauthorizedClient,
                "client is not allowed to use the client_credentials grant",
            ));
        }

        // 3. Determine and validate the scope. When omitted, the default set is derived from the client's registered scopes.
        let scopes = resolve_client_credentials_scopes(&client, cmd.scope.as_deref())?;
        let scope_str = scopes.join(" ");

        // 4. The app for which this service account is the identity (ADR-0059 decision 1).
        //    ⚠ **Stopping an app also stops the service account that is its identity** (ADR-0060). So that a stopped app's
        //    server does not keep hitting other apps' APIs or assay under its own name.
        //    ⚠ However, **an admin token for reading its own directory (self) is still issued.** The directory is the endpoint that answers a stopped app
        //    "everyone `blocked`"; blocking it would keep RPs from learning about the stop through periodic reconciliation.
        let own_application = self
            .applications
            .find_by_binding_target(
                tenant_id,
                BindingTarget::ServiceAccount {
                    client_row_id: client.id,
                },
            )
            .await
            .map_err(|e| internal(&e))?;
        let own_application_disabled = own_application
            .as_ref()
            .is_some_and(|application| !application.is_active());

        // 5. Determine the destination (`resource`) (RFC 8707. ADR-0037 / ADR-0042). Only when assay's own admin API
        //    is requested is an admin token issued with the client's permission codes in `perms`.
        //    Otherwise the registered audiences (`resources`) are looked up, and if allowed it goes into `aud`.
        //    If neither, `invalid_target`: **tokens are not issued to destinations this authorization server does not know**.
        let now = self.clock.now();
        let iat = now.unix_timestamp();
        let issuer = self.signer.issuer(tenant_id);
        let management_aud = management_audience(&issuer);
        // Admin tokens are shorter-lived than normal access tokens (ADR-0037 decision 2). `perms` is read
        // from the token, so this lifetime is the upper bound of "from revoking a permission until it actually takes effect".
        let requested_resource = cmd.resource.as_deref().map(str::trim);
        if own_application_disabled && requested_resource != Some(management_aud.as_str()) {
            self.audit
                .record(
                    AuditEventType::ClientAuthenticationFailed,
                    AuditResult::Failure,
                    Some(tenant_id),
                    None,
                    Some(&client_id),
                    Some("own_application_disabled"),
                    ctx,
                )
                .await;
            return Err(TokenError::new(
                OAuthErrorCode::UnauthorizedClient,
                "the application this service account belongs to is disabled",
            ));
        }
        let (audience, perms, ttl) = match requested_resource {
            None | Some("") => (
                userinfo_audience(&issuer),
                None,
                self.signer.lifetimes().access,
            ),
            Some(requested) if requested == management_aud => {
                // For the identity of a stopped app, nothing is included even with permission codes. Only the directory (self) passes.
                let codes = if own_application_disabled {
                    Vec::new()
                } else {
                    self.client_permissions
                        .list_codes_for_client(client.id)
                        .await
                        .map_err(|e| internal(&e))?
                };
                // Admin tokens may be issued only to (1) clients holding at least one permission code, or
                // (2) clients **bound as some app's identity (service account)**
                // (ADR-0059). For (2) `perms` stays empty, and only endpoints decided by the identity pass
                // (`/admin/applications/self/users`): tenant-wide permissions do not increase.
                //
                // Not issued to clients that are neither. It would be a token for which everything is 403,
                // creating the hardest-to-trace failure, "obtained but nothing passes".
                if codes.is_empty() && own_application.is_none() {
                    self.audit
                        .record(
                            AuditEventType::ClientAuthenticationFailed,
                            AuditResult::Failure,
                            Some(tenant_id),
                            None,
                            Some(&client_id),
                            Some("no_management_permissions"),
                            ctx,
                        )
                        .await;
                    return Err(TokenError::new(
                        OAuthErrorCode::InvalidTarget,
                        "client holds no management permissions for the requested resource",
                    ));
                }
                (
                    management_aud,
                    Some(codes.join(" ")),
                    self.signer.lifetimes().management,
                )
            }
            // Registered audiences (ADR-0042). What goes into `aud` here is **the name of the called side**,
            // not where assay connects. `perms` is not included: what may be done there
            // is decided by the resource server using `client_id` (ADR-0033).
            Some(requested) => {
                let found = self
                    .resources
                    .find_by_uri(tenant_id, requested)
                    .await
                    .map_err(|e| internal(&e))?;
                // "Not registered", "disabled" and "not permitted" are **not distinguished in the response**.
                // Distinguishing would let brute force discover "which audiences are registered". Diagnosis is done via the audit.
                //
                // It may be issued only when the audience is active, is **some app's `resource` identity**, that app is
                // active, and the requesting service account is **assigned to that app**
                // (ADR-0059 decision 6). "Which service accounts may use this API" is listed among
                // the app's "using principals".
                let issuable = match found {
                    None => Err("unknown_resource"),
                    Some(resource) if !resource.is_active() => Err("resource_disabled"),
                    Some(resource) => match self
                        .applications
                        .find_by_binding_target(
                            tenant_id,
                            BindingTarget::Resource {
                                resource_id: resource.id,
                            },
                        )
                        .await
                        .map_err(|e| internal(&e))?
                    {
                        None => Err("resource_not_bound_to_an_application"),
                        // The allow/deny rule is `admits_service_account`, the same as the account screen (ADR-0065).
                        // For a stopped app, assignments are not looked up.
                        Some(application) if !application.is_active() => {
                            Err(application.admits_service_account(false).reason())
                        }
                        Some(application) => {
                            let assigned = self
                                .applications
                                .is_service_account_assigned(application.id, client.id)
                                .await
                                .map_err(|e| internal(&e))?;
                            match application.admits_service_account(assigned) {
                                ApplicationAccess::Allowed => Ok(resource),
                                // The audit reason keeps the existing wording (`service_account_not_assigned`).
                                ApplicationAccess::NotAssigned => {
                                    Err("service_account_not_assigned")
                                }
                                denied => Err(denied.reason()),
                            }
                        }
                    },
                };
                let resource = match issuable {
                    Ok(resource) => resource,
                    Err(reason) => {
                        self.audit
                            .record(
                                AuditEventType::ClientAuthenticationFailed,
                                AuditResult::Failure,
                                Some(tenant_id),
                                None,
                                Some(&client_id),
                                Some(reason),
                                ctx,
                            )
                            .await;
                        return Err(TokenError::new(
                            OAuthErrorCode::InvalidTarget,
                            "the requested resource is not served by this authorization server",
                        ));
                    }
                };
                // Put **the registered string** in `aud` (not the requested spelling). The table's collation
                // is case-insensitive, so a request for `API://x` finds the `api://x` row. Returning the request as is
                // would miss on resource servers that compare by exact match with the registered value (ADR-0042 "do not normalize").
                (resource.resource_uri, None, self.signer.lifetimes().access)
            }
        };

        // 6. Issue the Access Token (no ID Token or Refresh Token).
        let access_claims = AccessTokenClaims {
            iss: issuer.clone(),
            // No user, so the principal is the client itself (operational convention of RFC 6749 §4.4).
            sub: client.client_id.clone(),
            aud: audience,
            client_id: client.client_id.clone(),
            scope: scope_str.clone(),
            exp: iat + ttl.as_secs() as i64,
            iat,
            jti: Uuid::new_v4().to_string(),
            sub_type: Some(SUBJECT_TYPE_CLIENT.to_string()),
            perms,
            // Machine (server) tokens are not bound via DPoP (ADR-0075 decision 1).
            cnf: None,
        };
        let access_token = self.sign_access_token(&access_claims).await?;

        self.audit
            .record(
                AuditEventType::TokenIssued,
                AuditResult::Success,
                Some(tenant_id),
                // No user, so no user_id is kept (the client itself is the principal).
                None,
                Some(&client.client_id),
                Some("grant=client_credentials"),
                ctx,
            )
            .await;

        Ok(IssuedTokens {
            access_token,
            id_token: None,
            expires_in: ttl.as_secs(),
            scope: scope_str,
            refresh_token: None,
            bound_to_key: false,
        })
    }
}
