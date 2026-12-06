//! `IntrospectionService`: how the calling client is checked before any token is looked at (task #1207 item 8).
//!
//! These pin today's behaviour, which differs from `TokenClientVerifier` (the `/token` side): an unknown and a
//! disabled client get different descriptions, nothing is audited (the service has no audit dependency at all),
//! and a repository failure while loading the client becomes `invalid_client` (401) carrying the raw error text.

use super::*;
use crate::application::client_check_fakes::{
    client, FakeClients, NoAssertions, NoKeys, NoRefreshTokens, NoRevocations, BASE_ISSUER,
};
use crate::application::sign_in_fakes::{FakeUsers, FixedClock, PlainHasher};
use crate::domain::values::ClientStatus;
use uuid::Uuid;

fn service(clients: FakeClients) -> IntrospectionService {
    let clock: Arc<dyn Clock> = Arc::new(FixedClock);
    IntrospectionService::new(
        Arc::new(clients),
        Arc::new(NoRefreshTokens),
        Arc::new(AccessTokenVerifier::new(
            Arc::new(NoKeys),
            Arc::new(NoRevocations),
            clock.clone(),
            BASE_ISSUER.to_string(),
            std::time::Duration::from_secs(60),
        )),
        Arc::new(FakeUsers::default()),
        Arc::new(ClientAuthenticator::new(
            Arc::new(PlainHasher),
            Arc::new(NoAssertions),
            clock.clone(),
            BASE_ISSUER.to_string(),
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

async fn refused(service: &IntrospectionService, client_id: &str) -> IntrospectionError {
    let tenant = TenantContext::new(Uuid::now_v7().into());
    match service
        .introspect(tenant, "some-token", None, &basic(client_id))
        .await
    {
        Ok(response) => panic!("expected a refusal, got active={}", response.active),
        Err(e) => e,
    }
}

/// An unknown client and a disabled client are both `invalid_client`, but with different descriptions, so a
/// caller can tell whether a `client_id` exists (task #1207 item 8; `/token` answers both the same way).
#[tokio::test]
async fn unknown_and_disabled_clients_get_different_descriptions() {
    let clients = FakeClients::default();
    clients
        .rows
        .lock()
        .unwrap()
        .push(client("disabled-app", ClientStatus::Disabled));
    let service = service(clients);

    let unknown = refused(&service, "no-such-app").await;
    assert_eq!(unknown.code, OAuthErrorCode::InvalidClient);
    assert_eq!(unknown.description, "unknown client");

    let disabled = refused(&service, "disabled-app").await;
    assert_eq!(disabled.code, OAuthErrorCode::InvalidClient);
    assert_eq!(disabled.description, "client is disabled");
}

/// A repository failure while loading the client becomes `invalid_client` (401 at the handler) with the raw
/// error text as the description (task #1207 item 8; `/token` answers `server_error` without the text).
#[tokio::test]
async fn a_client_lookup_failure_is_invalid_client_with_the_raw_error_text() {
    let service = service(FakeClients {
        fail: true,
        ..FakeClients::default()
    });
    let error = refused(&service, "any-app").await;
    assert_eq!(error.code, OAuthErrorCode::InvalidClient);
    assert!(
        error
            .description
            .contains("pool timed out while waiting for an open connection"),
        "description: {}",
        error.description
    );
}
