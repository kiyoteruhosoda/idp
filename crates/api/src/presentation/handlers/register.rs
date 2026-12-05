//! User registration endpoint (`POST /auth/register`, design spec §4.1).

use crate::application::email_verification::VerifyEmailOutcome;
use crate::application::register::{RegisterCommand, RegisterError};
use crate::presentation::correlation::CorrelationId;
use crate::presentation::dto::{RegisterRequest, RegisterResponse, VerifyEmailRequest};
use crate::presentation::error::ApiError;
use crate::presentation::handlers::request_context;
use crate::presentation::i18n::{ApiLocale, ApiMessages};
use crate::presentation::state::AppState;
use crate::presentation::tenant::ResolvedTenant;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;

#[utoipa::path(
    post,
    path = "/{tenant_id}/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    responses(
        (status = 201, description = "登録成功", body = RegisterResponse),
        (status = 400, description = "バリデーションエラー"),
        (status = 403, description = "当該テナントで自己登録が無効（SEC6。既定）"),
        (status = 409, description = "email / preferred_username の重複"),
        (status = 429, description = "レート制限超過（SEC6）"),
    )
)]
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn register(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<ResolvedTenant>,
    locale: ApiLocale,
    headers: HeaderMap,
    Json(body): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    let command = RegisterCommand {
        email: body.email,
        preferred_username: body.preferred_username,
        password: body.password,
        name: body.name,
    };

    let ctx = request_context(
        &headers,
        &correlation,
        state.config.trust_forwarded_headers(),
    );
    let registered = state
        .register
        .register(tenant.context(), command, ctx.ip_address.as_deref())
        .await
        .map_err(|e| map_error(e, locale))?;

    // Send the verification email (best-effort; registration still succeeds without SMTP or on send failure, SEC6b).
    // Self-registered accounts are created with `email_verified = false` and cannot sign in until the link is followed.
    let email_verification_required = state
        .email_verification
        .send_verification(
            tenant.context().tenant_id(),
            registered.user_id,
            &registered.email,
            &ctx,
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            sub: registered.sub.to_string(),
            status: registered.status.as_str().to_string(),
            email_verification_required,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/{tenant_id}/auth/verify-email",
    tag = "auth",
    request_body = VerifyEmailRequest,
    responses(
        (status = 204, description = "検証成功（email_verified を立てた）"),
        (status = 400, description = "トークンが無効・期限切れ・使用済み・別テナント"),
    )
)]
#[expect(clippy::too_many_arguments, reason = "legacy")]
pub async fn verify_email(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Extension(tenant): Extension<ResolvedTenant>,
    locale: ApiLocale,
    headers: HeaderMap,
    Json(body): Json<VerifyEmailRequest>,
) -> Result<StatusCode, ApiError> {
    let ctx = request_context(
        &headers,
        &correlation,
        state.config.trust_forwarded_headers(),
    );
    match state
        .email_verification
        .verify(tenant.context(), &body.token, &ctx)
        .await
    {
        VerifyEmailOutcome::Ok => Ok(StatusCode::NO_CONTENT),
        VerifyEmailOutcome::InvalidOrExpired => Err(ApiError::BadRequest(
            ApiMessages::new(locale).get("api-email-verification-invalid-or-expired"),
        )),
        VerifyEmailOutcome::Internal(m) => Err(ApiError::Internal(m)),
    }
}

fn map_error(e: RegisterError, locale: ApiLocale) -> ApiError {
    let msgs = ApiMessages::new(locale);
    match e {
        RegisterError::Validation(m) => ApiError::BadRequest(msgs.get_message(&m)),
        RegisterError::Forbidden(m) => ApiError::Forbidden(msgs.get_message(&m)),
        RegisterError::RateLimited => {
            ApiError::TooManyRequests(msgs.get("api-register-rate-limited"))
        }
        RegisterError::Conflict(m) => ApiError::Conflict(msgs.get_message(&m)),
        RegisterError::Internal(m) => ApiError::Internal(m),
    }
}
