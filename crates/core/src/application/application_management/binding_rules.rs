//! The rules of a binding: adding one, moving one between applications and summarizing them.

use super::*;

impl ApplicationManagementService {
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn add_binding(
        &self,
        tenant: TenantContext,
        application: &Application,
        target: BindingTarget,
        identifier: &str,
        move_from: Option<Uuid>,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<ApplicationBinding, ApplicationManagementError> {
        // ⚠ If it is already **another** app's identity, refuse with that app's name. With just "it is connected",
        // people would have to go searching for which app to remove it from. If it is the same app, do nothing (idempotent).
        if let Some(owner) = self
            .applications
            .find_by_binding_target(tenant.tenant_id(), target)
            .await
            .map_err(map_repo_error)?
        {
            if owner.id == application.id {
                if let Some(existing) = self
                    .applications
                    .list_bindings(application.id)
                    .await
                    .map_err(map_repo_error)?
                    .into_iter()
                    .find(|b| b.target == target)
                {
                    return Ok(existing);
                }
            }
            // Move only when the app named as the source is the current owner (ADR-0067).
            if move_from == Some(owner.id) {
                return self
                    .move_binding(tenant, &owner, application, target, identifier, actor, ctx)
                    .await;
            }
            return Err(already_bound(&owner));
        }
        let binding = ApplicationBinding {
            id: self.ids.new_id(),
            application_id: application.id,
            target,
            created_at: self.clock.now(),
        };
        if let Err(e) = self.applications.add_binding(&binding).await {
            // Between our read and write, another request bound the same counterparty.
            if matches!(e, DomainError::Conflict(_)) {
                if let Ok(Some(owner)) = self
                    .applications
                    .find_by_binding_target(tenant.tenant_id(), target)
                    .await
                {
                    return Err(already_bound(&owner));
                }
            }
            return Err(map_repo_error(e));
        }
        self.record(
            AuditEventType::ApplicationBindingAdded,
            tenant,
            application,
            actor,
            Some(&format!(
                "kind={} target={identifier}",
                binding.target.kind()
            )),
            ctx,
        )
        .await;
        Ok(binding)
    }

    /// Moves another app's (`from`) identity to this app (`to`) (ADR-0067).
    ///
    /// ⚠ **Do not split remove + add into two steps.** Failing in between would leave the counterparty in no app, and
    /// for a login counterparty, outside the decision (passing straight through; a consequence of ADR-0054). Reattach in one repository statement.
    /// The audit is also one row (`application_binding.moved`), keeping both the source and the destination.
    #[expect(clippy::too_many_arguments, reason = "legacy")]
    pub(super) async fn move_binding(
        &self,
        tenant: TenantContext,
        from: &Application,
        to: &Application,
        target: BindingTarget,
        identifier: &str,
        actor: &AdminActor,
        ctx: &RequestContext,
    ) -> Result<ApplicationBinding, ApplicationManagementError> {
        let existing = self
            .applications
            .list_bindings(from.id)
            .await
            .map_err(map_repo_error)?
            .into_iter()
            .find(|b| b.target == target);
        let now = self.clock.now();
        let moved = match existing {
            Some(binding) => self
                .applications
                .move_binding(binding.id, from.id, to.id, now)
                .await
                .map_err(map_repo_error)?
                .then_some(binding),
            None => None,
        };
        let Some(binding) = moved else {
            // Between reading and moving, another request removed or moved it. Answer again with the current owner
            // (if there is no owner anymore, the request naming a source is stale).
            return match self
                .applications
                .find_by_binding_target(tenant.tenant_id(), target)
                .await
                .map_err(map_repo_error)?
            {
                Some(owner) => Err(already_bound(&owner)),
                None => Err(ApplicationManagementError::Conflict(MessageKey::new(
                    "api-application-conflict",
                ))),
            };
        };
        self.record(
            AuditEventType::ApplicationBindingMoved,
            tenant,
            to,
            actor,
            Some(&format!(
                "kind={} target={identifier} from_application={}",
                target.kind(),
                from.id
            )),
            ctx,
        )
        .await;
        Ok(ApplicationBinding {
            application_id: to.id,
            created_at: now,
            ..binding
        })
    }

    /// Expands identities into the on-screen shape. `clients` is a list the caller read only once
    /// (it only looks up names from `clients.id`, so it is not re-read per binding).
    pub(super) async fn summarize_bindings(
        &self,
        tenant: TenantContext,
        application_id: Uuid,
        clients: &[Client],
    ) -> Result<Vec<BindingSummary>, ApplicationManagementError> {
        let bindings = self
            .applications
            .list_bindings(application_id)
            .await
            .map_err(map_repo_error)?;
        let mut summaries = Vec::with_capacity(bindings.len());
        for binding in bindings {
            let (identifier, display_name) = match binding.target {
                BindingTarget::Oidc { client_row_id }
                | BindingTarget::ServiceAccount { client_row_id } => clients
                    .iter()
                    .find(|c| c.id == client_row_id)
                    .map(|c| (Some(c.client_id.clone()), Some(c.app_name.clone())))
                    .unwrap_or((None, None)),
                BindingTarget::Saml {
                    service_provider_id,
                } => match self
                    .service_providers
                    .find_by_id(tenant.tenant_id(), service_provider_id)
                    .await
                    .map_err(map_repo_error)?
                {
                    Some(sp) => (Some(sp.entity_id), Some(sp.display_name)),
                    None => (None, None),
                },
                BindingTarget::Resource { resource_id } => match self
                    .resources
                    .find_by_id(tenant.tenant_id(), resource_id)
                    .await
                    .map_err(map_repo_error)?
                {
                    Some(resource) => (Some(resource.resource_uri), Some(resource.display_name)),
                    None => (None, None),
                },
            };
            summaries.push(BindingSummary {
                binding,
                identifier,
                display_name,
            });
        }
        Ok(summaries)
    }
}
