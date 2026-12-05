//! What almost every handler takes, as one extractor.
//!
//! The state, the correlation id, the tenant and the request headers used to be four parameters of
//! each handler. `HandlerContext` extracts them the same way (`State`, the two `Extension`s set by the
//! middleware, `HeaderMap`) and in the same order, so a request that was rejected before is rejected
//! with the same response.

use crate::correlation::CorrelationId;
use crate::state::WebState;
use crate::tenant::WebTenant;
use axum::extract::{Extension, FromRequestParts};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};

/// The state, the correlation id, the tenant and the headers of the request being handled.
pub struct HandlerContext {
    pub state: WebState,
    pub correlation: CorrelationId,
    pub tenant: WebTenant,
    pub headers: HeaderMap,
}

impl FromRequestParts<WebState> for HandlerContext {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &WebState) -> Result<Self, Response> {
        let Extension(correlation) = Extension::<CorrelationId>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let Extension(tenant) = Extension::<WebTenant>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Self {
            state: state.clone(),
            correlation,
            tenant,
            headers: parts.headers.clone(),
        })
    }
}
