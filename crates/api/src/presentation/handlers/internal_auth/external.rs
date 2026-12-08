//! Signing in through an external identity provider.

use super::*;

/// Lists enabled external IdPs (`POST /internal/external/providers`, AP10).
/// Called by web to draw the buttons on the login screen.
pub async fn external_providers(
    State(state): State<AppState>,
    Json(req): Json<InternalExternalProvidersRequest>,
) -> Result<Json<InternalExternalProvidersResponse>, Response> {
    let tenants = &state.platform.tenant_resolution;
    let tenant = require_internal_tenant(tenants, req.tenant_id.as_deref()).await?;
    Ok(Json(
        match state
            .apps_admin
            .external_providers
            .list_enabled_for_tenant(tenant.tenant_id())
            .await
        {
            Ok(providers) => InternalExternalProvidersResponse::Ok {
                providers: providers
                    .into_iter()
                    .map(|p| ExternalIdpButton {
                        provider_code: p.provider_code,
                        display_name: p.display_name,
                    })
                    .collect(),
            },
            Err(e) => {
                tracing::error!(error = %e, "external idp list failed");
                InternalExternalProvidersResponse::Internal
            }
        },
    ))
}

/// Starts an external IdP login (`POST /internal/external/start`, AP10).
pub async fn external_start(
    State(state): State<AppState>,
    Json(req): Json<InternalExternalStartRequest>,
) -> Result<Json<InternalExternalStartResponse>, Response> {
    let tenants = &state.platform.tenant_resolution;
    let tenant = require_internal_tenant(tenants, req.tenant_id.as_deref()).await?;
    let external_login = &state.sign_in.external_login;
    Ok(Json(
        match external_login
            .start(tenant, &req.provider_code, req.auth_session_id)
            .await
        {
            StartOutcome::Redirect {
                location,
                browser_binding,
            } => InternalExternalStartResponse::Redirect {
                location,
                browser_binding: Some(browser_binding),
            },
            StartOutcome::ProviderUnavailable => InternalExternalStartResponse::ProviderUnavailable,
            StartOutcome::Internal(e) => {
                tracing::error!(error = %e, "external idp login start failed");
                InternalExternalStartResponse::Internal
            }
        },
    ))
}

/// Callback from an external IdP (`POST /internal/external/callback`, AP10).
pub async fn external_callback(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalExternalCallbackRequest>,
) -> Result<Json<InternalExternalCallbackResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenants = &state.platform.tenant_resolution;
    let tenant = require_internal_tenant(tenants, req.tenant_id.as_deref()).await?;
    let external_login = &state.sign_in.external_login;
    Ok(Json(
        match external_login
            .callback(
                tenant,
                CallbackCommand {
                    state: req.state,
                    code: req.code,
                    browser_binding: req.browser_binding,
                },
                &ctx,
            )
            .await
        {
            CallbackOutcome::Success {
                location,
                sso_session_id,
                user_language,
                sso_absolute_ttl_secs,
            } => {
                // If it continues an authorization flow, pass both the destination and the form fields (G12).
                // Outside an authorization flow (linking started from account settings), web decides where to return.
                let (redirect_to, form_post) = match location {
                    SuccessLocation::Redirect {
                        location,
                        form_post,
                    } => (Some(location), form_post),
                    SuccessLocation::Account => (None, None),
                };
                InternalExternalCallbackResponse::Success {
                    sso_session_id,
                    sso_absolute_ttl_secs,
                    redirect_to,
                    form_post,
                    user_language,
                }
            }
            CallbackOutcome::ConsentRequired {
                auth_session_id,
                sso_session_id,
                user_language,
                sso_absolute_ttl_secs,
            } => InternalExternalCallbackResponse::ConsentRequired {
                auth_session_id,
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language,
            },
            CallbackOutcome::StateExpired => InternalExternalCallbackResponse::StateExpired,
            CallbackOutcome::NotLinked => InternalExternalCallbackResponse::NotLinked,
            CallbackOutcome::UserUnavailable => InternalExternalCallbackResponse::UserUnavailable,
            CallbackOutcome::PolicyDenied => InternalExternalCallbackResponse::PolicyDenied,
            CallbackOutcome::DeviceEnrollmentRequired { ticket } => {
                InternalExternalCallbackResponse::DeviceEnrollmentRequired { ticket }
            }
            CallbackOutcome::ApplicationNotPermitted {
                application_name,
                reason,
                sso_session_id,
                user_language,
                sso_absolute_ttl_secs,
            } => InternalExternalCallbackResponse::ApplicationNotPermitted {
                application_name,
                reason,
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language,
            },
            CallbackOutcome::ExternalFailure => InternalExternalCallbackResponse::ExternalFailure,
            CallbackOutcome::Internal(e) => {
                tracing::error!(error = %e, "external idp callback failed");
                InternalExternalCallbackResponse::Internal
            }
        },
    ))
}

/// Receives an assertion from an external SAML IdP (ACS, AP12).
///
/// The response shape is **the same** as the OIDC callback (`InternalExternalCallbackResponse`). The protocols
/// differ only in "how to confirm who was authenticated"; the result from there on is the same.
pub async fn external_saml_acs(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<assay_contracts::auth::InternalExternalSamlAcsRequest>,
) -> Result<Json<InternalExternalCallbackResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenants = &state.platform.tenant_resolution;
    let tenant = require_internal_tenant(tenants, req.tenant_id.as_deref()).await?;
    let external_login = &state.sign_in.external_login;
    Ok(Json(
        match external_login
            .saml_acs(
                tenant,
                SamlAcsCommand {
                    saml_response: req.saml_response,
                    relay_state: req.relay_state,
                    browser_binding: req.browser_binding,
                },
                &ctx,
            )
            .await
        {
            CallbackOutcome::Success {
                location,
                sso_session_id,
                user_language,
                sso_absolute_ttl_secs,
            } => {
                let (redirect_to, form_post) = match location {
                    SuccessLocation::Redirect {
                        location,
                        form_post,
                    } => (Some(location), form_post),
                    SuccessLocation::Account => (None, None),
                };
                InternalExternalCallbackResponse::Success {
                    sso_session_id,
                    sso_absolute_ttl_secs,
                    redirect_to,
                    form_post,
                    user_language,
                }
            }
            CallbackOutcome::ConsentRequired {
                auth_session_id,
                sso_session_id,
                user_language,
                sso_absolute_ttl_secs,
            } => InternalExternalCallbackResponse::ConsentRequired {
                auth_session_id,
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language,
            },
            CallbackOutcome::StateExpired => InternalExternalCallbackResponse::StateExpired,
            CallbackOutcome::NotLinked => InternalExternalCallbackResponse::NotLinked,
            CallbackOutcome::UserUnavailable => InternalExternalCallbackResponse::UserUnavailable,
            CallbackOutcome::PolicyDenied => InternalExternalCallbackResponse::PolicyDenied,
            CallbackOutcome::DeviceEnrollmentRequired { ticket } => {
                InternalExternalCallbackResponse::DeviceEnrollmentRequired { ticket }
            }
            CallbackOutcome::ApplicationNotPermitted {
                application_name,
                reason,
                sso_session_id,
                user_language,
                sso_absolute_ttl_secs,
            } => InternalExternalCallbackResponse::ApplicationNotPermitted {
                application_name,
                reason,
                sso_session_id,
                sso_absolute_ttl_secs,
                user_language,
            },
            CallbackOutcome::ExternalFailure => InternalExternalCallbackResponse::ExternalFailure,
            CallbackOutcome::Internal(e) => {
                tracing::error!(error = %e, "external saml acs failed");
                InternalExternalCallbackResponse::Internal
            }
        },
    ))
}
