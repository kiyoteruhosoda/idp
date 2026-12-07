//! `IntrospectionService`: how the calling client is checked before any token is looked at (task #1207 item 8).
//!
//! The client is checked the same way as at `/token` (`TokenClientVerifier`): an unknown and a disabled client
//! get the same answer and are audited, and a repository failure is `server_error` without the error text.

use super::*;
use crate::application::client_authentication::ClientAuthenticator;
use crate::application::client_check_fakes::{
    client, FakeClients, NoAssertions, NoKeys, NoRefreshTokens, NoRevocations, BASE_ISSUER,
};
use crate::application::sign_in_fakes::{FakeUsers, FixedClock, PlainHasher};
use crate::application::tenant_settings::testing::{audit, CapturingSink};
use crate::domain::values::ClientStatus;
use uuid::Uuid;

fn service(clients: FakeClients) -> IntrospectionService {
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    let clients = Arc::new(clients);
    IntrospectionService::new(
        clients.clone(),
        Arc::new(NoRefreshTokens),
        Arc::new(AccessTokenVerifier::new(
            Arc::new(NoKeys),
            Arc::new(NoRevocations),
            clock.clone(),
            BASE_ISSUER.to_string(),
            std::time::Duration::from_secs(60),
        )),
        Arc::new(FakeUsers::default()),
        Arc::new(TokenClientVerifier::new(
            clients,
            Arc::new(ClientAuthenticator::new(
                Arc::new(PlainHasher),
                Arc::new(NoAssertions),
                clock.clone(),
                BASE_ISSUER.to_string(),
            )),
            audit(Arc::new(CapturingSink::default())),
        )),
        clock,
        BASE_ISSUER.to_string(),
    )
}

fn basic(client_id: &str) -> PresentedClientCredentials {
    PresentedClientCredentials {
        basic: Some((client_id.to_string(), "secret".to_string())),
        ..PresentedClientCredentials::default()
    }
}

fn ctx() -> RequestContext {
    RequestContext {
        correlation_id: "test-correlation".to_string(),
        ip_address: Some("203.0.113.10".to_string()),
        user_agent: None,
    }
}

async fn refused(service: &IntrospectionService, client_id: &str) -> IntrospectionError {
    let tenant = TenantContext::new(Uuid::now_v7().into());
    match service
        .introspect(
            tenant,
            PresentedToken {
                value: "some-token",
                type_hint: None,
            },
            &basic(client_id),
            &ctx(),
        )
        .await
    {
        Ok(response) => panic!("expected a refusal, got active={}", response.active),
        Err(e) => e,
    }
}

/// An unknown client and a disabled client get the same answer as at `/token`, so a caller cannot tell
/// whether a `client_id` exists (task #1207 item 8).
#[tokio::test]
async fn unknown_and_disabled_clients_get_the_same_answer() {
    let clients = FakeClients::default();
    clients
        .rows
        .lock()
        .unwrap()
        .push(client("disabled-app", ClientStatus::Disabled));
    let service = service(clients);

    let unknown = refused(&service, "no-such-app").await;
    assert_eq!(unknown.code, OAuthErrorCode::InvalidClient);
    assert_eq!(unknown.description, "client authentication failed");

    let disabled = refused(&service, "disabled-app").await;
    assert_eq!(disabled.code, OAuthErrorCode::InvalidClient);
    assert_eq!(disabled.description, "client authentication failed");
}

/// A repository failure while loading the client is `server_error` without the error text, as at `/token`
/// (task #1207 item 8).
#[tokio::test]
async fn a_client_lookup_failure_is_server_error_without_the_error_text() {
    let service = service(FakeClients {
        fail: true,
        ..FakeClients::default()
    });
    let error = refused(&service, "any-app").await;
    assert_eq!(error.code, OAuthErrorCode::ServerError);
    assert_eq!(error.description, "internal server error");
}
