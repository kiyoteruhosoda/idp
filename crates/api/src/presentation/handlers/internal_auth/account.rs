//! The account screens: language, theme, profile, tenants, security, sessions and consents.

use super::*;

/// Self-service display language change (`POST /internal/account/update-language`, MT20).
/// A signed-in user updates their own language setting via the SSO session.
pub async fn account_update_language(
    State(state): State<AppState>,
    Json(req): Json<InternalAccountUpdateLanguageRequest>,
) -> Json<InternalAccountUpdateLanguageResponse> {
    let outcome = state
        .account
        .account_language
        .update(UpdateLanguageCommand {
            sso_session_id: req.sso_session_id,
            language: req.language,
        })
        .await;
    Json(match outcome {
        UpdateLanguageOutcome::Ok => InternalAccountUpdateLanguageResponse::Ok,
        UpdateLanguageOutcome::SessionExpired => {
            InternalAccountUpdateLanguageResponse::SessionExpired
        }
        UpdateLanguageOutcome::InvalidLanguage => {
            InternalAccountUpdateLanguageResponse::InvalidLanguage
        }
        UpdateLanguageOutcome::Internal(e) => {
            tracing::error!(error = %e, "account update-language failed with internal error");
            InternalAccountUpdateLanguageResponse::Internal
        }
    })
}

/// Self-service color scheme change (`POST /internal/account/update-theme`).
/// A signed-in user updates their own color scheme setting via the SSO session.
pub async fn account_update_theme(
    State(state): State<AppState>,
    Json(req): Json<InternalAccountUpdateThemeRequest>,
) -> Json<InternalAccountUpdateThemeResponse> {
    let outcome = state
        .account
        .account_theme
        .update(UpdateThemeCommand {
            sso_session_id: req.sso_session_id,
            theme: req.theme,
        })
        .await;
    Json(match outcome {
        UpdateThemeOutcome::Ok => InternalAccountUpdateThemeResponse::Ok,
        UpdateThemeOutcome::SessionExpired => InternalAccountUpdateThemeResponse::SessionExpired,
        UpdateThemeOutcome::InvalidTheme => InternalAccountUpdateThemeResponse::InvalidTheme,
        UpdateThemeOutcome::Internal(e) => {
            tracing::error!(error = %e, "account update-theme failed with internal error");
            InternalAccountUpdateThemeResponse::Internal
        }
    })
}

/// Self-service profile fetch (`POST /internal/account/profile`). The settings screen fetches the user's own profile
/// via the SSO session to redisplay the display name etc. (no side effects).
pub async fn account_profile(
    State(state): State<AppState>,
    Json(req): Json<InternalAccountProfileRequest>,
) -> Json<InternalAccountProfileResponse> {
    let outcome = state.account.account_profile.get(&req.sso_session_id).await;
    Json(match outcome {
        ProfileOutcome::Ok {
            name,
            preferred_username,
            email,
            language,
            theme,
        } => InternalAccountProfileResponse::Ok {
            name,
            preferred_username,
            email,
            language,
            theme,
        },
        ProfileOutcome::SessionExpired => InternalAccountProfileResponse::SessionExpired,
        ProfileOutcome::Internal(e) => {
            tracing::error!(error = %e, "account profile fetch failed with internal error");
            InternalAccountProfileResponse::Internal
        }
    })
}

/// Self-service display name update (`POST /internal/account/update-name`). A signed-in user
/// updates their own display name (`users.name`) via the SSO session. Empty or whitespace-only clears it.
pub async fn account_update_name(
    State(state): State<AppState>,
    Json(req): Json<InternalAccountUpdateNameRequest>,
) -> Json<InternalAccountUpdateNameResponse> {
    let outcome = state
        .account
        .account_profile
        .update_name(UpdateNameCommand {
            sso_session_id: req.sso_session_id,
            name: req.name,
        })
        .await;
    Json(match outcome {
        UpdateNameOutcome::Ok => InternalAccountUpdateNameResponse::Ok,
        UpdateNameOutcome::SessionExpired => InternalAccountUpdateNameResponse::SessionExpired,
        UpdateNameOutcome::Invalid => InternalAccountUpdateNameResponse::Invalid,
        UpdateNameOutcome::Internal(e) => {
            tracing::error!(error = %e, "account update-name failed with internal error");
            InternalAccountUpdateNameResponse::Internal
        }
    })
}

/// Lists the tenants the signed-in user belongs to (`POST /internal/account/tenants`). Called by the tenant switcher UI
/// to get the candidate tenants (those with an `ACTIVE` membership).
pub async fn account_tenants(
    State(state): State<AppState>,
    Json(req): Json<InternalAccountTenantsRequest>,
) -> Json<InternalAccountTenantsResponse> {
    let outcome = state
        .account
        .account_tenants
        .list(&req.sso_session_id)
        .await;
    Json(match outcome {
        ListTenantsOutcome::Ok(tenants) => InternalAccountTenantsResponse::Ok {
            tenants: tenants
                .into_iter()
                .map(|t| AccountTenantSummary {
                    tenant_id: t.tenant_id,
                    name: t.name,
                    membership_type: t.membership_type,
                })
                .collect(),
        },
        ListTenantsOutcome::SessionExpired => InternalAccountTenantsResponse::SessionExpired,
        ListTenantsOutcome::Internal(e) => {
            tracing::error!(error = %e, "account tenants list failed with internal error");
            InternalAccountTenantsResponse::Internal
        }
    })
}

/// Self-service security screen (`POST /internal/account/security`, G10).
///
/// Returns the list of signed-in sessions and connected apps. CSRF already verified by web.
pub async fn account_security(
    State(state): State<AppState>,
    Json(req): Json<InternalAccountSecurityRequest>,
) -> Result<Json<InternalAccountSecurityResponse>, Response> {
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .account
        .account_security
        .overview(tenant, &req.sso_session_id)
        .await;
    Ok(Json(match outcome {
        SecurityOverviewOutcome::Ok(overview) => InternalAccountSecurityResponse::Ok {
            sessions: overview
                .sessions
                .into_iter()
                .map(|s| AccountSessionSummary {
                    id: s.id,
                    current: s.current,
                    auth_time: s.auth_time.to_rfc3339(),
                    multi_factor: s.multi_factor,
                    user_agent: s.user_agent,
                    ip_address: s.ip_address,
                    created_at: s.created_at.to_rfc3339(),
                    idle_expires_at: s.idle_expires_at.to_rfc3339(),
                    absolute_expires_at: s.absolute_expires_at.to_rfc3339(),
                })
                .collect(),
            connected_apps: overview
                .connected_apps
                .into_iter()
                .map(|a| AccountConnectedAppSummary {
                    client_id: a.client_id,
                    app_name: a.app_name,
                    scopes: a.scopes,
                    granted_at: a.granted_at.to_rfc3339(),
                    updated_at: a.updated_at.to_rfc3339(),
                })
                .collect(),
        },
        SecurityOverviewOutcome::SessionExpired => InternalAccountSecurityResponse::SessionExpired,
        SecurityOverviewOutcome::Internal(e) => {
            tracing::error!(error = %e, "account security overview failed with internal error");
            InternalAccountSecurityResponse::Internal
        }
    }))
}

/// Revokes a signed-in session (`POST /internal/account/security/revoke-session`, G10).
pub async fn account_revoke_session(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAccountRevokeSessionRequest>,
) -> Result<Json<InternalAccountRevokeSessionResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .account
        .account_security
        .revoke_session(tenant, &req.sso_session_id, &req.session_id, &ctx)
        .await;
    Ok(Json(match outcome {
        RevokeSessionOutcome::Ok => InternalAccountRevokeSessionResponse::Ok,
        RevokeSessionOutcome::NotFound => InternalAccountRevokeSessionResponse::NotFound,
        RevokeSessionOutcome::CurrentSession => {
            InternalAccountRevokeSessionResponse::CurrentSession
        }
        RevokeSessionOutcome::SessionExpired => {
            InternalAccountRevokeSessionResponse::SessionExpired
        }
        RevokeSessionOutcome::Internal(e) => {
            tracing::error!(error = %e, "account session revocation failed with internal error");
            InternalAccountRevokeSessionResponse::Internal
        }
    }))
}

/// Disconnects a connected app (`POST /internal/account/security/revoke-consent`, G10).
pub async fn account_revoke_consent(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAccountRevokeConsentRequest>,
) -> Result<Json<InternalAccountRevokeConsentResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .account
        .account_security
        .revoke_consent(tenant, &req.sso_session_id, &req.client_id, &ctx)
        .await;
    Ok(Json(match outcome {
        RevokeConsentOutcome::Ok => InternalAccountRevokeConsentResponse::Ok,
        RevokeConsentOutcome::SessionExpired => {
            InternalAccountRevokeConsentResponse::SessionExpired
        }
        RevokeConsentOutcome::Internal(e) => {
            tracing::error!(error = %e, "account consent revocation failed with internal error");
            InternalAccountRevokeConsentResponse::Internal
        }
    }))
}

/// Reissues issued tokens (`POST /internal/account/security/reissue-tokens`, ADR-0047).
///
/// Revokes all of the user's refresh tokens. Neither sessions nor consents are touched, so apps
/// re-obtain them through SSO on the next refresh.
pub async fn account_reissue_tokens(
    State(state): State<AppState>,
    Extension(correlation): Extension<CorrelationId>,
    Json(req): Json<InternalAccountReissueTokensRequest>,
) -> Result<Json<InternalAccountReissueTokensResponse>, Response> {
    let ctx = RequestContext {
        correlation_id: correlation.0,
        ip_address: req.ip_address,
        user_agent: req.user_agent,
    };
    let tenant =
        require_internal_tenant(&state.platform.tenant_resolution, req.tenant_id.as_deref())
            .await?;
    let outcome = state
        .account
        .account_security
        .reissue_tokens(tenant, &req.sso_session_id, &ctx)
        .await;
    Ok(Json(match outcome {
        ReissueTokensOutcome::Ok { revoked } => {
            InternalAccountReissueTokensResponse::Ok { revoked }
        }
        ReissueTokensOutcome::SessionExpired => {
            InternalAccountReissueTokensResponse::SessionExpired
        }
        ReissueTokensOutcome::Internal(e) => {
            tracing::error!(error = %e, "account token reissue failed with internal error");
            InternalAccountReissueTokensResponse::Internal
        }
    }))
}
