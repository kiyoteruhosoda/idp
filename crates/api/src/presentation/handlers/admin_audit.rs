//! Audit log query endpoint (`GET /admin/audit-logs`, status screen A3, design spec §7).
//!
//! Requires `idp.audit:read` (`RequirePerms<AuditRead>`; implied by `idp.tenant.admin`). Supports **error filtering** via `result=failure` etc.,
//! and tracing from request to audit event via `correlation_id`.

use crate::application::audit_query::AuditQueryParams;
use crate::domain::audit::AuditLogEntry;
use crate::domain::message::MessageKey;
use crate::presentation::admin::{AuditRead, RequirePerms};
use crate::presentation::dto::{AuditLogEntryResponse, AuditLogQueryParams};
use crate::presentation::error::ApiError;
use crate::presentation::i18n::{ApiLocale, ApiMessages};
use crate::presentation::state::AppState;
use crate::presentation::tenant::ResolvedTenant;
use assay_contracts::utc::UtcInstant;
use axum::extract::{Extension, Query, State};
use axum::Json;
use time::OffsetDateTime;

/// Filters audit logs by conditions and returns them newest first.
#[utoipa::path(
    get,
    path = "/{tenant_id}/admin/audit-logs",
    tag = "admin",
    params(AuditLogQueryParams),
    responses(
        (status = 200, description = "監査ログ一覧（新しい順）", body = [AuditLogEntryResponse]),
        (status = 400, description = "from / to の日時形式が不正"),
        (status = 401, description = "未認証"),
        (status = 403, description = "権限不足（idp.audit:read 必須）"),
    ),
    security(("bearer_token" = []))
)]
pub async fn list_audit_logs(
    RequirePerms(_admin, _): RequirePerms<AuditRead>,
    State(state): State<AppState>,
    Extension(tenant): Extension<ResolvedTenant>,
    locale: ApiLocale,
    Query(params): Query<AuditLogQueryParams>,
) -> Result<Json<Vec<AuditLogEntryResponse>>, ApiError> {
    let query = AuditQueryParams {
        event_type: params.event_type,
        result: params.result,
        client_id: params.client_id,
        correlation_id: params.correlation_id,
        from: parse_datetime(params.from.as_deref(), "from", locale)?,
        to: parse_datetime(params.to.as_deref(), "to", locale)?,
        limit: params.limit,
        offset: params.offset,
    };

    let entries = state
        .platform
        .audit_query
        .search(tenant.context(), query)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(entries.iter().map(entry_response).collect()))
}

/// Parses an RFC3339 timestamp. `None` if absent, 400 if malformed.
/// Which field (`from` / `to`) is invalid is conveyed via the translated message's placeholder (MT19).
fn parse_datetime(
    value: Option<&str>,
    field: &str,
    locale: ApiLocale,
) -> Result<Option<OffsetDateTime>, ApiError> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    assay_contracts::utc::parse_rfc3339(value)
        .map(Some)
        .map_err(|_| {
            ApiError::BadRequest(
                ApiMessages::new(locale)
                    .get_message(&MessageKey::with_value("api-audit-invalid-datetime", field)),
            )
        })
}

fn entry_response(e: &AuditLogEntry) -> AuditLogEntryResponse {
    AuditLogEntryResponse {
        id: e.id,
        event_type: e.event_type.clone(),
        occurred_at: e.occurred_at.to_rfc3339(),
        user_id: e.user_id.map(|u| u.to_string()),
        client_id: e.client_id.clone(),
        ip_address: e.ip_address.clone(),
        user_agent: e.user_agent.clone(),
        result: e.result.clone(),
        reason: e.reason.clone(),
        correlation_id: e.correlation_id.clone(),
    }
}
