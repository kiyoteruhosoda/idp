//! "Only from registered devices" of one app (task #1247, ADR-0083).

use super::support::{map_error, parse_id, to_application_response};
use crate::presentation::admin::{ApplicationsWrite, RequirePerms};
use crate::presentation::dto::{ApplicationResponse, UpdateApplicationRegisteredDeviceRequest};
use crate::presentation::error::ApiError;
use crate::presentation::request_scope::RequestScope;
use assay_core::application::admin_request::AdminRequest;
use axum::extract::Path;
use axum::Json;

/// Turns an app's "only from registered devices" rule on or off
/// (`PUT /{tenant_id}/admin/applications/{application_id}/registered-device-required`, ADR-0083).
///
/// A separate operation from the full update so that a stale screen's update cannot switch it off by omission.
#[utoipa::path(
    put,
    path = "/{tenant_id}/admin/applications/{application_id}/registered-device-required",
    tag = "admin",
    params(("application_id" = String, Path, description = "アプリの内部 ID")),
    request_body = UpdateApplicationRegisteredDeviceRequest,
    responses(
        (status = 200, description = "更新後のアプリ", body = ApplicationResponse),
        (status = 401, description = "未認証"),
        (status = 403, description = "権限不足（idp.applications:write 必須）"),
        (status = 404, description = "不存在"),
    ),
    security(("bearer_token" = []))
)]
pub async fn update_registered_device_required(
    RequirePerms(admin, _): RequirePerms<ApplicationsWrite>,
    RequestScope {
        state,
        tenant,
        locale,
        ctx,
        ..
    }: RequestScope,
    Path((_tenant_id, application_id)): Path<(String, String)>,
    Json(body): Json<UpdateApplicationRegisteredDeviceRequest>,
) -> Result<Json<ApplicationResponse>, ApiError> {
    let id = parse_id(&application_id, locale)?;
    state
        .apps_admin
        .applications_admin
        .set_registered_device_required(
            AdminRequest::new(tenant.context(), &admin.actor, &ctx),
            id,
            body.required,
        )
        .await
        .map_err(|e| map_error(e, locale))?;
    let detail = state
        .apps_admin
        .applications_admin
        .detail(tenant.context(), id)
        .await
        .map_err(|e| map_error(e, locale))?;
    Ok(Json(to_application_response(&detail)))
}
