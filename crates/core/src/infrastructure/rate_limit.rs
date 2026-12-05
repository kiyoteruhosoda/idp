//! In-memory login rate limiting (per IP, sliding window).
//!
//! **The api is assumed to run as a single instance** (README "scaling assumptions", G9), so state is kept
//! in process memory. Running 2+ api processes effectively loosens the limit by the instance count.
//! When scaling out, swap in a shared-store implementation such as Redis (`LoginRateLimiter` is the DIP boundary).

use crate::domain::rate_limit::LoginRateLimiter;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};

pub struct InMemoryLoginRateLimiter {
    max_attempts: usize,
    window: Duration,
    attempts: Mutex<HashMap<String, Vec<OffsetDateTime>>>,
}

impl InMemoryLoginRateLimiter {
    pub fn new(max_attempts: usize, window: Duration) -> Self {
        Self {
            max_attempts,
            window,
            attempts: Mutex::new(HashMap::new()),
        }
    }
}

/// A limiter of its own for one use (the token endpoints keep theirs apart from login), from a
/// `(max attempts, window)` setting. A window too large to convert falls back to 60 seconds.
pub fn per_source_limiter(
    (max_attempts, window): (usize, std::time::Duration),
) -> Arc<dyn LoginRateLimiter> {
    Arc::new(InMemoryLoginRateLimiter::new(
        max_attempts,
        Duration::try_from(window).unwrap_or_else(|_| Duration::seconds(60)),
    ))
}

impl LoginRateLimiter for InMemoryLoginRateLimiter {
    #[expect(clippy::expect_used, reason = "legacy")]
    fn check_and_record(&self, key: &str, now: OffsetDateTime) -> bool {
        let mut map = self.attempts.lock().expect("rate limiter lock poisoned");
        let cutoff = now - self.window;
        // Purge entries outside the window (also keeps the key set from growing).
        map.retain(|_, times| {
            times.retain(|t| *t > cutoff);
            !times.is_empty()
        });

        let times = map.entry(key.to_string()).or_default();
        if times.len() >= self.max_attempts {
            return false;
        }
        times.push(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn allows_up_to_max_then_rejects_within_window() {
        let limiter = InMemoryLoginRateLimiter::new(3, Duration::minutes(5));
        let now = datetime!(2026-07-05 00:00:00 UTC);
        assert!(limiter.check_and_record("203.0.113.1", now));
        assert!(limiter.check_and_record("203.0.113.1", now));
        assert!(limiter.check_and_record("203.0.113.1", now));
        assert!(!limiter.check_and_record("203.0.113.1", now));
        // Different keys are independent.
        assert!(limiter.check_and_record("203.0.113.2", now));
        // Allowed again after the window has elapsed.
        let later = now + Duration::minutes(6);
        assert!(limiter.check_and_record("203.0.113.1", later));
    }
}
