//! Token endpoint (`POST /token`, design spec §4.4).

use crate::application::token::{TokenCommand, TokenError};
use crate::domain::error::OAuthErrorCode;
use crate::presentation::client_auth::{
    presented_credentials, unauthorized, BodyClientCredentials,
};
use crate::presentation::correlation::CorrelationId;
use crate::presentation::dto::{OAuthErrorResponse, TokenRequest, TokenResponse};
use crate::presentation::handlers::request_context;
use crate::presentation::state::AppState;
use crate::presentation::tenant::ResolvedTenant;
use axum::extract::{Extension, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};

/// Issues tokens. Confidential clients authenticate with their registered method (`client_secret_basic` / `client_secret_post`),
/// public clients without authentication.
#[utoipa::path(
    post,
    path = "/{tenant_id}/token",
    tag = "oidc",
    request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "ID Token / Access Token を発行", body = TokenResponse),
        (status = 400, description = "リクエスト・grant の不正", body = OAuthErrorResponse),
        (status = 401, description = "クライアント認証失敗", body = OAuthErrorResponse),
    )
)]
pub async fn token(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<ResolvedTenant>,
    headers: HeaderMap,
    Form(body): Form<TokenRequest>,
) -> Response {
    let ctx = request_context(
        &headers,
        &correlation,
        state.config.trust_forwarded_headers(),
    );

    let credentials = match presented_credentials(
        &headers,
        BodyClientCredentials {
            client_id: body.client_id,
            client_secret: body.client_secret,
            client_assertion: body.client_assertion,
            client_assertion_type: body.client_assertion_type,
        },
    ) {
        Ok(v) => v,
        Err(_) => return unauthorized("token", "malformed Basic authorization header"),
    };

    let command = TokenCommand {
        grant_type: body.grant_type,
        code: body.code,
        redirect_uri: body.redirect_uri,
        code_verifier: body.code_verifier,
        credentials,
        refresh_token: body.refresh_token,
        scope: body.scope,
        resource: body.resource,
        // RFC 9449. Without a proof, issue as Bearer as before (ADR-0075 decision 1).
        dpop_proof: headers
            .get("dpop")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    };

    match state
        .tokens
        .token
        .exchange(tenant.context(), command, &ctx)
        .await
    {
        Ok(tokens) => (
            // Token responses must not be cached (design spec §4.4).
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::PRAGMA, "no-cache"),
            ],
            Json(TokenResponse {
                access_token: tokens.access_token,
                // Tokens bound to a key are `DPoP` (RFC 9449 §5).
                token_type: if tokens.bound_to_key {
                    "DPoP"
                } else {
                    "Bearer"
                }
                .to_string(),
                expires_in: tokens.expires_in,
                id_token: tokens.id_token,
                scope: tokens.scope,
                refresh_token: tokens.refresh_token,
            }),
        )
            .into_response(),
        Err(e) => error_response(e),
    }
}

fn error_response(e: TokenError) -> Response {
    // The refusal reason (an OAuth error code and its fixed developer description; no tokens or user
    // data) is logged, so a failure an RP cannot explain can be traced from our side (task #1306).
    tracing::info!(
        error = e.code.as_str(),
        description = %e.description,
        "token request refused"
    );
    let body = Json(OAuthErrorResponse {
        error: e.code.as_str().to_string(),
        error_description: Some(e.description),
    });
    match e.code {
        // RFC 6749 §5.2: invalid_client is 401 + WWW-Authenticate.
        OAuthErrorCode::InvalidClient => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"token\"")],
            body,
        )
            .into_response(),
        OAuthErrorCode::ServerError => (StatusCode::INTERNAL_SERVER_ERROR, body).into_response(),
        _ => (StatusCode::BAD_REQUEST, body).into_response(),
    }
}
