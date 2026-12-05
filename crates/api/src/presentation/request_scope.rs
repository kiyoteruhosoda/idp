//! What almost every handler needs from a request, taken as one argument.
//!
//! Handlers used to list the same five extractors one by one (`State`, the two `Extension`s set by
//! the tenant and correlation middleware, `ApiLocale`, `HeaderMap`). [`RequestScope`] extracts them
//! together. Destructure it in the parameter list to keep the usual names:
//!
//! ```ignore
//! pub async fn handler(
//!     RequestScope { state, tenant, locale, ctx, .. }: RequestScope,
//! ) { /* ... */ }
//! ```
//!
//! `ctx` is the audit context (client address, user agent, correlation id) that handlers pass to
//! use cases. It is derived here once instead of in every handler.

use crate::application::audit::RequestContext;
use crate::presentation::correlation::CorrelationId;
use crate::presentation::handlers::request_context;
use crate::presentation::i18n::ApiLocale;
use crate::presentation::state::AppState;
use crate::presentation::tenant::ResolvedTenant;
use axum::extract::{Extension, FromRequestParts};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};

/// The shared state and the per-request values of a tenant-scoped request.
pub struct RequestScope {
    pub state: AppState,
    pub correlation: CorrelationId,
    pub tenant: ResolvedTenant,
    pub locale: ApiLocale,
    pub headers: HeaderMap,
    /// Who is asking, for the audit log.
    pub ctx: RequestContext,
}

impl FromRequestParts<AppState> for RequestScope {
    /// The rejection of whichever inner extractor failed, unchanged.
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // Same extractors, same order as the handlers listed them, so a request that was
        // rejected before is rejected the same way now.
        let Extension(correlation) = Extension::<CorrelationId>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let Extension(tenant) = Extension::<ResolvedTenant>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let locale = match ApiLocale::from_request_parts(parts, state).await {
            Ok(locale) => locale,
            Err(never) => match never {},
        };
        let ctx = request_context(
            &parts.headers,
            &correlation,
            state.config.trust_forwarded_headers(),
        );
        Ok(Self {
            state: state.clone(),
            correlation,
            tenant,
            locale,
            headers: parts.headers.clone(),
            ctx,
        })
    }
}
