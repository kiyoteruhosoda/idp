//! Binding clients, resources and SAML service providers to an application.

use super::*;

impl ApplicationManagementService {
    /// Adds an identity (ADR-0059).
    ///
    /// ⚠ **Match the kind against the counterparty's nature.** Binding a `client_credentials` client for login
    /// would let login decisions pass straight through without looking at the app. Conversely, binding a login client
    /// as a service account would let a user's access token read the self roster.
    ///
    /// `move_from` is permission that "if this counterparty is another app's identity, it may be moved from that app"
    /// (ADR-0067). ⚠ **The source app is named explicitly**: accepting only "may move" would, if the owner changed between
    /// confirmation and submission, silently take it from an app that was never confirmed. If the named
    /// app is not the current owner, it refuses with the current owner's name (409).
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn bind(
        &self,
        tenant: TenantContext,
        id: Uuid,
        request: NewBinding,
        move_from: Option<Uuid>,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<ApplicationBinding, ApplicationManagementError> {
        let application = self.load(tenant, id).await?;
        let (target, identifier) = match request {
            NewBinding::Oidc { client_id } => {
                let client = self.load_client(tenant, &client_id).await?;
                if !client.allows_grant_type(GrantType::AuthorizationCode) {
                    return Err(ApplicationManagementError::Invalid(MessageKey::new(
                        "api-application-binding-oidc-needs-login-client",
                    )));
                }
                (
                    BindingTarget::Oidc {
                        client_row_id: client.id,
                    },
                    client.client_id,
                )
            }
            NewBinding::ServiceAccount { client_id } => {
                let client = self.load_client(tenant, &client_id).await?;
                if !client.is_service_account() {
                    return Err(ApplicationManagementError::Invalid(MessageKey::new(
                        "api-application-binding-needs-service-account",
                    )));
                }
                (
                    BindingTarget::ServiceAccount {
                        client_row_id: client.id,
                    },
                    client.client_id,
                )
            }
            NewBinding::Saml {
                service_provider_id,
            } => {
                let provider = match self
                    .service_providers
                    .find_by_id(tenant.tenant_id(), service_provider_id)
                    .await
                {
                    Ok(Some(provider)) => provider,
                    Ok(None) => return Err(ApplicationManagementError::NotFound),
                    Err(e) => return Err(ApplicationManagementError::Internal(e.to_string())),
                };
                (
                    BindingTarget::Saml {
                        service_provider_id: provider.id,
                    },
                    provider.entity_id,
                )
            }
            NewBinding::Resource { resource_uri } => {
                let resource = match self
                    .resources
                    .find_by_uri(tenant.tenant_id(), resource_uri.trim())
                    .await
                {
                    Ok(Some(resource)) => resource,
                    Ok(None) => return Err(ApplicationManagementError::NotFound),
                    Err(e) => return Err(ApplicationManagementError::Internal(e.to_string())),
                };
                (
                    BindingTarget::Resource {
                        resource_id: resource.id,
                    },
                    resource.resource_uri,
                )
            }
        };
        self.add_binding(
            tenant,
            &application,
            target,
            &identifier,
            move_from,
            actor,
            ctx,
        )
        .await
    }

    /// Identity candidates (ADR-0067). Those already identities of this app are excluded (already bound).
    ///
    /// Ordered by kind (login OIDC, SAML, service account, audience), then ascending display name.
    /// Logically deleted clients are not shown ([`Self::bind`] also treats them as "absent").
    #[expect(clippy::too_many_lines, reason = "legacy")]
    pub async fn binding_candidates(
        &self,
        tenant: TenantContext,
        id: Uuid,
    ) -> Result<Vec<BindingCandidate>, ApplicationManagementError> {
        let application = self.load(tenant, id).await?;
        let tenant_id = tenant.tenant_id();
        let applications = self
            .applications
            .list(tenant_id)
            .await
            .map_err(map_repo_error)?;
        // Counterparty -> current owner. Read the tenant's bindings once instead of per app.
        let bindings = self
            .applications
            .list_tenant_bindings(tenant_id)
            .await
            .map_err(map_repo_error)?;
        let owner_of = |target: BindingTarget| -> Option<Application> {
            let binding = bindings.iter().find(|b| b.target == target)?;
            applications
                .iter()
                .find(|a| a.id == binding.application_id)
                .cloned()
        };

        let mut login = Vec::new();
        let mut service_accounts = Vec::new();
        for client in self.clients.list(tenant_id).await.map_err(map_repo_error)? {
            if client.is_deleted() {
                continue;
            }
            // Kind matching uses the same predicate as `bind`. ⚠ If one is rewritten, change the other too.
            let target = if client.is_service_account() {
                BindingTarget::ServiceAccount {
                    client_row_id: client.id,
                }
            } else if client.allows_grant_type(GrantType::AuthorizationCode) {
                BindingTarget::Oidc {
                    client_row_id: client.id,
                }
            } else {
                continue;
            };
            let candidate = BindingCandidate {
                target,
                reference: client.client_id.clone(),
                identifier: client.client_id,
                display_name: client.app_name,
                owner: owner_of(target),
            };
            match target {
                BindingTarget::ServiceAccount { .. } => service_accounts.push(candidate),
                _ => login.push(candidate),
            }
        }
        let saml = self
            .service_providers
            .list_for_tenant(tenant_id)
            .await
            .map_err(map_repo_error)?
            .into_iter()
            .map(|provider| {
                let target = BindingTarget::Saml {
                    service_provider_id: provider.id,
                };
                BindingCandidate {
                    target,
                    reference: provider.id.to_string(),
                    identifier: provider.entity_id,
                    display_name: provider.display_name,
                    owner: owner_of(target),
                }
            })
            .collect::<Vec<_>>();
        let resources = self
            .resources
            .list(tenant_id)
            .await
            .map_err(map_repo_error)?
            .into_iter()
            .map(|resource| {
                let target = BindingTarget::Resource {
                    resource_id: resource.id,
                };
                BindingCandidate {
                    target,
                    reference: resource.resource_uri.clone(),
                    identifier: resource.resource_uri,
                    display_name: resource.display_name,
                    owner: owner_of(target),
                }
            })
            .collect::<Vec<_>>();

        let mut candidates = Vec::new();
        for mut group in [login, saml, service_accounts, resources] {
            group.retain(|c| c.owner.as_ref().map(|o| o.id) != Some(application.id));
            group.sort_by(|a, b| {
                a.display_name
                    .cmp(&b.display_name)
                    .then_with(|| a.identifier.cmp(&b.identifier))
            });
            candidates.extend(group);
        }
        Ok(candidates)
    }

    /// Removes a binding.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub async fn unbind(
        &self,
        tenant: TenantContext,
        id: Uuid,
        binding_id: Uuid,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<(), ApplicationManagementError> {
        let application = self.load(tenant, id).await?;
        let removed = self
            .applications
            .remove_binding(id, binding_id)
            .await
            .map_err(map_repo_error)?;
        if !removed {
            return Err(ApplicationManagementError::NotFound);
        }
        self.record(
            AuditEventType::ApplicationBindingRemoved,
            tenant,
            &application,
            actor,
            Some(&format!("binding={binding_id}")),
            ctx,
        )
        .await;
        Ok(())
    }
}
