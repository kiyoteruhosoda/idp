//! Parsing request values, building responses and mapping errors for the applications API.

use super::*;

pub(super) fn parse_id(raw: &str, locale: ApiLocale) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw)
        .map_err(|_| ApiError::NotFound(ApiMessages::new(locale).get("api-application-not-found")))
}

pub(super) fn parse_user_id(raw: &str, locale: ApiLocale) -> Result<Uuid, ApiError> {
    Uuid::parse_str(raw)
        .map_err(|_| ApiError::NotFound(ApiMessages::new(locale).get("api-user-not-found")))
}

pub(super) fn parse_status(raw: &str, locale: ApiLocale) -> Result<ApplicationStatus, ApiError> {
    ApplicationStatus::parse(raw.trim()).map_err(|_| {
        ApiError::BadRequest(ApiMessages::new(locale).get("api-application-status-invalid"))
    })
}

pub(super) fn parse_assignment_mode(
    raw: &str,
    locale: ApiLocale,
) -> Result<AssignmentMode, ApiError> {
    AssignmentMode::parse(raw.trim()).map_err(|_| {
        ApiError::BadRequest(
            ApiMessages::new(locale).get("api-application-assignment-mode-invalid"),
        )
    })
}

pub(super) fn to_response(summary: &ApplicationSummary) -> ApplicationResponse {
    ApplicationResponse {
        id: summary.application.id.to_string(),
        display_name: summary.application.display_name.clone(),
        status: summary.application.status.as_str().to_string(),
        assignment_mode: summary.application.assignment_mode.as_str().to_string(),
        bindings: summary
            .bindings
            .iter()
            .map(|b| ApplicationBindingResponse {
                id: b.binding.id.to_string(),
                kind: b.binding.target.kind().to_string(),
                identifier: b.identifier.clone(),
                display_name: b.display_name.clone(),
            })
            .collect(),
        assigned_count: summary.assigned_count,
        registered_device_required: summary.application.registered_device_required,
        created_at: summary.application.created_at.to_rfc3339(),
        updated_at: summary.application.updated_at.to_rfc3339(),
    }
}

/// Whether the tenant rejects on app assignments (`record_only` / `enforce`).
///
/// Put in the response so the screen can show "currently only recording". ⚠ **It carries the tenant's value** (ADR-0058 §4).
/// It is read from the same place as the decision (`ApplicationAccessService`), so display and decision never diverge.
pub(super) async fn assignment_enforcement(
    state: &AppState,
    tenant: &ResolvedTenant,
) -> Result<String, ApiError> {
    state
        .platform
        .tenant_settings
        .assignment_enforcement(tenant.context().tenant_id())
        .await
        .map(|enforcement| enforcement.as_str().to_string())
        .map_err(|e| ApiError::Internal(e.to_string()))
}

pub(super) fn to_application_response(detail: &ApplicationDetail) -> ApplicationResponse {
    let summary = ApplicationSummary {
        application: detail.application.clone(),
        bindings: detail
            .bindings
            .iter()
            .map(
                |b| crate::application::application_management::BindingSummary {
                    binding: b.binding.clone(),
                    identifier: b.identifier.clone(),
                    display_name: b.display_name.clone(),
                },
            )
            .collect(),
        assigned_count: detail.assigned.len() as i64,
    };
    to_response(&summary)
}

pub(super) fn to_detail(
    detail: &ApplicationDetail,
    enforcement: String,
) -> ApplicationDetailResponse {
    ApplicationDetailResponse {
        application: to_application_response(detail),
        enforcement,
        assigned: detail
            .assigned
            .iter()
            .map(|a| ApplicationAssignmentResponse {
                user_id: a.user_id.to_string(),
                sub: a.sub.to_string(),
                email: a.email.clone(),
                name: a.name.clone(),
                status: a.status.as_str().to_string(),
                assigned_at: a.assigned_at.to_rfc3339(),
            })
            .collect(),
        assigned_service_accounts: detail
            .assigned_service_accounts
            .iter()
            .map(|a| ApplicationServiceAccountAssignmentResponse {
                client_id: a.client_id.clone(),
                app_name: a.app_name.clone(),
                status: a.client_status.as_str().to_string(),
                assigned_at: a.assigned_at.to_rfc3339(),
            })
            .collect(),
    }
}

pub(super) fn to_current_users(users: CurrentUsers) -> ApplicationCurrentUsersResponse {
    ApplicationCurrentUsersResponse {
        users: users
            .members
            .iter()
            .map(|m| ApplicationCurrentUserResponse {
                user_id: m.user_id.to_string(),
                email: m.email.clone(),
                name: m.name.clone(),
            })
            .collect(),
        total: users.total,
        truncated: users.truncated,
    }
}

/// Reads comma-separated `sub`s.
///
/// ⚠ **Reject if even one can't be read.** Answering with only the readable ones would silently turn a `sub` with a one-character
/// typo into "gone", and the RP would drop that person's link.
pub(super) fn parse_subs(raw: &str, locale: ApiLocale) -> Result<Vec<Uuid>, ApiError> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            Uuid::parse_str(value).map_err(|_| {
                ApiError::BadRequest(
                    ApiMessages::new(locale).get("api-application-users-sub-invalid"),
                )
            })
        })
        .collect()
}

pub(super) fn map_directory_error(e: ApplicationUserDirectoryError, locale: ApiLocale) -> ApiError {
    let msgs = ApiMessages::new(locale);
    match e {
        // ⚠ 403, not an empty roster. Returning empty makes the RP stop everyone (ADR-0059).
        ApplicationUserDirectoryError::NotAServiceAccount => {
            ApiError::Forbidden(msgs.get("api-application-self-requires-service-account"))
        }
        ApplicationUserDirectoryError::NotBound => {
            ApiError::Forbidden(msgs.get("api-application-self-not-bound"))
        }
        ApplicationUserDirectoryError::TooManySubjects => {
            ApiError::BadRequest(msgs.get_message(&MessageKey::with_value(
                "api-application-users-too-many-subs",
                MAX_SUBJECTS.to_string(),
            )))
        }
        ApplicationUserDirectoryError::Internal(m) => ApiError::Internal(m),
    }
}

pub(super) fn map_error(e: ApplicationManagementError, locale: ApiLocale) -> ApiError {
    let msgs = ApiMessages::new(locale);
    match e {
        ApplicationManagementError::Invalid(m) => ApiError::BadRequest(msgs.get_message(&m)),
        ApplicationManagementError::Conflict(m) => ApiError::Conflict(msgs.get_message(&m)),
        ApplicationManagementError::NotFound => {
            ApiError::NotFound(msgs.get("api-application-not-found"))
        }
        ApplicationManagementError::Internal(m) => ApiError::Internal(m),
    }
}

/// Reads the request into a kind and a target. ⚠ **Only the field matching the kind is read** -- values in other fields
/// are silently not used (a request with `kind=oidc` sending only `resource_uri` is not reinterpreted as something else).
pub(super) fn parse_binding_request(
    body: &CreateApplicationBindingRequest,
    locale: ApiLocale,
) -> Result<NewBinding, ApiError> {
    fn present(value: &Option<String>) -> Option<String> {
        value
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }
    let required = || {
        ApiError::BadRequest(
            ApiMessages::new(locale).get("api-application-binding-target-required"),
        )
    };
    match body.kind.trim() {
        "oidc" => Ok(NewBinding::Oidc {
            client_id: present(&body.client_id).ok_or_else(required)?,
        }),
        "service_account" => Ok(NewBinding::ServiceAccount {
            client_id: present(&body.client_id).ok_or_else(required)?,
        }),
        "saml" => {
            let raw = present(&body.service_provider_id).ok_or_else(required)?;
            let service_provider_id = Uuid::parse_str(&raw).map_err(|_| {
                ApiError::NotFound(ApiMessages::new(locale).get("api-application-not-found"))
            })?;
            Ok(NewBinding::Saml {
                service_provider_id,
            })
        }
        "resource" => Ok(NewBinding::Resource {
            resource_uri: present(&body.resource_uri).ok_or_else(required)?,
        }),
        _ => Err(ApiError::BadRequest(
            ApiMessages::new(locale).get("api-application-binding-kind-invalid"),
        )),
    }
}

/// Reads the request into a kind and a target. ⚠ Only the field matching the kind is read (not reinterpreted as another field's value).
pub(super) fn parse_assignment_request(
    body: &CreateApplicationAssignmentRequest,
    locale: ApiLocale,
) -> Result<NewAssignment, ApiError> {
    let present = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let required = || {
        ApiError::BadRequest(
            ApiMessages::new(locale).get("api-application-assignment-target-required"),
        )
    };
    match body.kind.trim() {
        "user" => {
            let raw = present(&body.user_id).ok_or_else(required)?;
            Ok(NewAssignment::User {
                user_id: parse_user_id(&raw, locale)?,
            })
        }
        "service_account" => Ok(NewAssignment::ServiceAccount {
            client_id: present(&body.client_id).ok_or_else(required)?,
        }),
        _ => Err(ApiError::BadRequest(
            ApiMessages::new(locale).get("api-application-assignment-kind-invalid"),
        )),
    }
}
