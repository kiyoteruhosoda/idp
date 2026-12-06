//! Sending a mail through a tenant's mail route (ADR-0058 §8).
//!
//! Four mails go out this way: email verification, guest invitation, password reset and the email one-time
//! code. Each first asks for the route (a tenant may have its own SMTP server, else the global one, else
//! none) and then sends. What to do when there is no route or the send fails differs per mail (return
//! `false`, show the link on screen, refuse), so that stays with each caller.

use crate::application::system_settings::SystemSettingsService;
use crate::domain::error::Result;
use crate::domain::mailer::{Mailer, OutgoingEmail, SmtpServerConfig};
use crate::domain::tenant::TenantId;
use std::sync::Arc;

/// A usable route for one tenant's mail. It carries the SMTP credentials, so it is only handed back to
/// [`TenantMailer::send`] and never shown or logged.
pub struct MailRoute(SmtpServerConfig);

pub struct TenantMailer {
    system_settings: Arc<SystemSettingsService>,
    mailer: Arc<dyn Mailer>,
}

impl TenantMailer {
    pub fn new(system_settings: Arc<SystemSettingsService>, mailer: Arc<dyn Mailer>) -> Self {
        Self {
            system_settings,
            mailer,
        }
    }

    /// The route for `tenant_id`'s mail. `None` means mail cannot be sent.
    pub async fn route_for(&self, tenant_id: TenantId) -> Result<Option<MailRoute>> {
        Ok(self
            .system_settings
            .smtp_server_for(tenant_id)
            .await?
            .map(MailRoute))
    }

    pub async fn send(&self, route: &MailRoute, mail: &OutgoingEmail) -> Result<()> {
        self.mailer.send(&route.0, mail).await
    }
}
