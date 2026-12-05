//! Building the redirects and errors the authorization endpoint answers with.

use super::*;

pub(super) fn non_empty(v: Option<&str>) -> Option<&str> {
    v.filter(|s| !s.is_empty())
}

pub(super) fn fatal(error: OAuthErrorCode, description: &str) -> AuthorizeOutcome {
    AuthorizeOutcome::FatalError {
        error,
        description: description.to_string(),
    }
}

/// URL returning an `/authorize` failure to `redirect_uri` (`state` passed through).
///
/// ⚠ **Only `/authorize` failures are returned in the query without looking at `response_mode`.** This is where api
/// returns a 302 directly to the browser, and api doesn't render screens (auto-submitting forms; only web renders HTML).
/// What is returned are validation and storage failures, with no code. Failures from resume onward are returned by
/// [`resume_error`] according to `response_mode`.
pub(super) fn redirect_with_error(
    request: &AuthorizationRequest,
    error: OAuthErrorCode,
    description: &str,
) -> String {
    error_redirect_with_state(
        request.redirect_uri(),
        error,
        description,
        Some(request.state()),
    )
}

/// Returns failures from resume onward to the RP. Like success, follows the requested `response_mode` (the RP waits at the same
/// endpoint. OAuth 2.0 Form Post Response Mode). web returns it with a 302 or an auto-submitting form.
pub(super) fn resume_error(
    request: &AuthorizationRequest,
    error: OAuthErrorCode,
    description: &str,
) -> ResumeOutcome {
    let dispatch = AuthorizationDispatch::from(request.error_response(error, description));
    ResumeOutcome::ErrorRedirect {
        location: dispatch.location,
        form_post: dispatch.form_post,
    }
}

/// Builds a URL with query parameters added to `redirect_uri`.
///
/// `redirect_uri` has passed the exact match against registered values, but **don't panic here** (SEC12).
/// A single value that slipped past registration-time validation (direct DB edit, a row from older loose validation)
/// would make every authorization request using that RP fail. If it can't be parsed, the query is naively
/// concatenated and returned, so only that RP's configuration is broken.
pub(super) fn append_query(redirect_uri: &str, pairs: &[(&str, &str)]) -> String {
    if let Ok(mut url) = url::Url::parse(redirect_uri) {
        {
            let mut query = url.query_pairs_mut();
            for (key, value) in pairs {
                query.append_pair(key, value);
            }
        }
        return url.to_string();
    }
    tracing::error!("redirect_uri is not a parsable URL; falling back to query concatenation");
    let encoded: Vec<String> = pairs
        .iter()
        .map(|(key, value)| {
            let value =
                percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC);
            format!("{key}={value}")
        })
        .collect();
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    format!("{redirect_uri}{separator}{}", encoded.join("&"))
}
