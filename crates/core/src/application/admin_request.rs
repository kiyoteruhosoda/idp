//! Who is doing an admin operation, in which tenant, for which request.

use crate::application::audit::RequestContext;
use crate::domain::admin_actor::AdminActor;
use crate::domain::tenant_context::TenantContext;

/// The three values every admin operation takes: the tenant it works in, the admin doing it and the
/// request it belongs to (for the audit record).
#[derive(Debug, Clone, Copy)]
pub struct AdminRequest<'a> {
    pub tenant: TenantContext,
    pub actor: &'a AdminActor,
    pub ctx: &'a RequestContext,
}

impl<'a> AdminRequest<'a> {
    pub fn new(tenant: TenantContext, actor: &'a AdminActor, ctx: &'a RequestContext) -> Self {
        Self { tenant, actor, ctx }
    }
}
