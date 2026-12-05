//! Step-up authentication.

use super::*;

/// Step-up decision (`POST /internal/step-up/check`, AP5).
///
/// Called by web right before a sensitive operation; on `ChallengeRequired` it leads to the identity check screen.
pub async fn step_up_check(
    State(state): State<AppState>,
    Json(req): Json<InternalStepUpCheckRequest>,
) -> Result<Json<InternalStepUpCheckResponse>, Response> {
    // Tenant is required (fail-closed like the other `/internal/*`; used for the audit's tenant record).
    let _tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Some(operation) = SensitiveOperation::parse(&req.operation) else {
        return Ok(Json(InternalStepUpCheckResponse::UnknownOperation));
    };
    Ok(Json(
        match state
            .sign_in
            .step_up
            .check(&req.sso_session_id, operation)
            .await
        {
            StepUpCheckOutcome::Satisfied => InternalStepUpCheckResponse::Satisfied,
            StepUpCheckOutcome::ChallengeRequired {
                second_factor_required,
                passkey_available,
                passkey_only,
            } => InternalStepUpCheckResponse::ChallengeRequired {
                second_factor_required,
                passkey_available,
                passkey_only,
            },
            StepUpCheckOutcome::SessionExpired => InternalStepUpCheckResponse::SessionExpired,
            StepUpCheckOutcome::Internal(e) => {
                tracing::error!(error = %e, "step-up check failed with internal error");
                InternalStepUpCheckResponse::Internal
            }
        },
    ))
}

/// Step-up verification (`POST /internal/step-up/verify`, AP5). CSRF already verified by web.
pub async fn step_up_verify(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalStepUpVerifyRequest>,
) -> Result<Json<InternalStepUpVerifyResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Some(operation) = SensitiveOperation::parse(&req.operation) else {
        return Ok(Json(InternalStepUpVerifyResponse::UnknownOperation));
    };
    let outcome = state
        .sign_in
        .step_up
        .verify(
            tenant,
            StepUpVerifyCommand {
                sso_session_id: req.sso_session_id,
                operation,
                password: req.password,
                totp_code: req.totp_code,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        StepUpVerifyOutcome::Ok => InternalStepUpVerifyResponse::Ok,
        StepUpVerifyOutcome::InvalidCredentials => InternalStepUpVerifyResponse::InvalidCredentials,
        StepUpVerifyOutcome::SecondFactorRequired => {
            InternalStepUpVerifyResponse::SecondFactorRequired
        }
        StepUpVerifyOutcome::RateLimited => InternalStepUpVerifyResponse::RateLimited,
        StepUpVerifyOutcome::SessionExpired => InternalStepUpVerifyResponse::SessionExpired,
        StepUpVerifyOutcome::Internal(e) => {
            tracing::error!(error = %e, "step-up verify failed with internal error");
            InternalStepUpVerifyResponse::Internal
        }
    }))
}

/// Starts passkey identity verification (`POST /internal/step-up/passkey/begin`, AP5, T38).
///
/// It is separate from starting a login **in order to issue challenges with a different purpose**. A challenge issued here
/// cannot be used to log in, and a login challenge does not pass identity verification.
pub async fn step_up_passkey_begin(
    State(state): State<AppState>,
    Json(req): Json<InternalStepUpPasskeyBeginRequest>,
) -> Result<Json<InternalStepUpPasskeyBeginResponse>, Response> {
    let _tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    // Don't hand challenges to someone not signed in (verification is an operation that "elevates an existing session";
    // without anything to elevate, don't start).
    if state
        .people_admin
        .admin_access
        .authenticated_user(Some(&req.sso_session_id))
        .await
        .is_none()
    {
        return Ok(Json(InternalStepUpPasskeyBeginResponse::SessionExpired));
    }
    Ok(Json(match state.sign_in.step_up.begin_passkey().await {
        Ok((challenge_id, options)) => InternalStepUpPasskeyBeginResponse::Ok {
            challenge_id: challenge_id.to_string(),
            options,
        },
        Err(e) => {
            tracing::error!(error = %e, "step-up passkey begin failed");
            InternalStepUpPasskeyBeginResponse::Internal
        }
    }))
}

/// Passkey identity verification (`POST /internal/step-up/passkey/verify`, AP5, T38). CSRF already verified by web.
pub async fn step_up_passkey_verify(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalStepUpPasskeyVerifyRequest>,
) -> Result<Json<InternalStepUpPasskeyVerifyResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let Some(operation) = SensitiveOperation::parse(&req.operation) else {
        return Ok(Json(InternalStepUpPasskeyVerifyResponse::UnknownOperation));
    };
    let Ok(challenge_id) = req.challenge_id.parse::<uuid::Uuid>() else {
        // An unparseable id means "no such challenge", not an internal error.
        return Ok(Json(InternalStepUpPasskeyVerifyResponse::InvalidCredential));
    };
    let outcome = state
        .sign_in
        .step_up
        .verify_with_passkey(
            tenant,
            StepUpPasskeyVerifyCommand {
                sso_session_id: req.sso_session_id,
                operation,
                challenge_id,
                credential: req.credential,
            },
            &ctx,
        )
        .await;
    Ok(Json(match outcome {
        StepUpVerifyOutcome::Ok => InternalStepUpPasskeyVerifyResponse::Ok,
        StepUpVerifyOutcome::InvalidCredentials => {
            InternalStepUpPasskeyVerifyResponse::InvalidCredential
        }
        StepUpVerifyOutcome::RateLimited => InternalStepUpPasskeyVerifyResponse::RateLimited,
        StepUpVerifyOutcome::SessionExpired => InternalStepUpPasskeyVerifyResponse::SessionExpired,
        // Outcomes that only occur on the password path (a passkey satisfies multi-factor in one go).
        StepUpVerifyOutcome::SecondFactorRequired => {
            tracing::error!("unexpected second-factor request from a passkey step-up");
            InternalStepUpPasskeyVerifyResponse::Internal
        }
        StepUpVerifyOutcome::Internal(e) => {
            tracing::error!(error = %e, "step-up passkey verify failed with internal error");
            InternalStepUpPasskeyVerifyResponse::Internal
        }
    }))
}
