//! `RevocationService`: how the calling client is checked and what a revocation audits (task #1207 item 8).
//!
//! The client is checked the same way as at `/token` (`TokenClientVerifier`): an unknown and a disabled client
//! get the same answer and are audited, a repository failure is `server_error` without the error text, and an
//! accepted request is audited as `token.revoked` with what was revoked.

use super::*;
use crate::application::client_authentication::ClientAuthenticator;
use crate::application::client_check_fakes::{
    client, FakeClients, NoAssertions, NoKeys, NoRefreshTokens, NoRevocations, BASE_ISSUER,
};
use crate::application::sign_in_fakes::{FixedClock, PlainHasher};
use crate::application::tenant_settings::testing::{audit, CapturingSink};
use crate::domain::values::{ClientStatus, ClientType, TokenEndpointAuthMethod};
use uuid::Uuid;

struct World {
    service: RevocationService,
    sink: Arc<CapturingSink>,
}

fn world(clients: FakeClients) -> World {
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let sink = Arc::new(CapturingSink::default());
    let service = RevocationService::new(
        Arc::new(NoRefreshTokens),
        Arc::new(NoRevocations),
        Arc::new(AccessTokenVerifier::new(
            Arc::new(NoKeys),
            Arc::new(NoRevocations),
            clock.clone(),
            BASE_ISSUER.to_string(),
            std::time::Duration::from_secs(60),
        )),
        Arc::new(TokenClientVerifier::new(
            Arc::new(clients),
            Arc::new(ClientAuthenticator::new(
                Arc::new(PlainHasher),
                Arc::new(NoAssertions),
                clock.clone(),
                BASE_ISSUER.to_string(),
            )),
            audit(sink.clone()),
        )),
        audit(sink.clone()),
        clock,
    );
    World { service, sink }
}

impl World {
    async fn revoke(
        &self,
        credentials: &PresentedClientCredentials,
    ) -> Result<(), RevocationError> {
        let tenant = TenantContext::new(Uuid::now_v7().into());
        let ctx = RequestContext {
            correlation_id: "test-correlation".to_string(),
            ip_address: Some("203.0.113.10".to_string()),
            user_agent: None,
        };
        self.service
            .revoke(
                tenant,
                PresentedToken {
                    value: "some-token",
                    type_hint: None,
                },
                credentials,
                &ctx,
            )
            .await
    }

    /// `event reason client_id` of each audit record.
    fn trail(&self) -> Vec<String> {
        self.sink
            .events
            .lock()
            .unwrap()
            .iter()
            .map(|e| {
                format!(
                    "{} {} {}",
                    e.event_type.as_str(),
                    e.reason.as_deref().unwrap_or("-"),
                    e.client_id.as_deref().unwrap_or("-")
                )
            })
            .collect()
    }
}

fn basic(client_id: &str) -> PresentedClientCredentials {
    PresentedClientCredentials {
        basic: Some((client_id.to_string(), "secret".to_string())),
        ..PresentedClientCredentials::default()
    }
}

/// An unknown and a disabled client get the same answer as at `/token` and are audited as
/// `client.authentication_failed` with the reason (task #1207 item 8).
#[tokio::test]
async fn unknown_and_disabled_clients_get_the_same_answer_and_are_audited() {
    let clients = FakeClients::default();
    clients
        .rows
        .lock()
        .unwrap()
        .push(client("disabled-app", ClientStatus::Disabled));
    let w = world(clients);

    let unknown = w.revoke(&basic("no-such-app")).await.unwrap_err();
    assert_eq!(unknown.code, OAuthErrorCode::InvalidClient);
    assert_eq!(unknown.description, "client authentication failed");

    let disabled = w.revoke(&basic("disabled-app")).await.unwrap_err();
    assert_eq!(disabled.code, OAuthErrorCode::InvalidClient);
    assert_eq!(disabled.description, "client authentication failed");

    assert_eq!(
        w.trail(),
        [
            "client.authentication_failed unknown_client no-such-app",
            "client.authentication_failed client_not_active disabled-app"
        ]
    );
}

/// A repository failure while loading the client is `server_error` without the error text (task #1207 item 8).
#[tokio::test]
async fn a_client_lookup_failure_is_server_error_without_the_error_text() {
    let w = world(FakeClients {
        fail: true,
        ..FakeClients::default()
    });
    let error = w.revoke(&basic("any-app")).await.unwrap_err();
    assert_eq!(error.code, OAuthErrorCode::ServerError);
    assert_eq!(error.description, "internal server error");
    assert!(w.trail().is_empty(), "{:?}", w.trail());
}

/// An accepted request is audited as `token.revoked` with what was revoked (`none` when the token matched
/// nothing), not as a used refresh token (task #1207 item 8).
#[tokio::test]
async fn an_accepted_revocation_is_audited_with_what_was_revoked() {
    let clients = FakeClients::default();
    let mut public = client("public-app", ClientStatus::Active);
    public.client_type = ClientType::Public;
    public.client_secret_hash = None;
    public.token_endpoint_auth_method = TokenEndpointAuthMethod::None;
    clients.rows.lock().unwrap().push(public);
    let w = world(clients);

    let credentials = PresentedClientCredentials {
        body_client_id: Some("public-app".to_string()),
        ..PresentedClientCredentials::default()
    };
    w.revoke(&credentials).await.expect("revocation accepted");
    assert_eq!(w.trail(), ["token.revoked type=none public-app"]);
}
