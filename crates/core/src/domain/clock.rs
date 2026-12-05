//! Abstraction over reading the time (a boundary so tests can swap in a fixed implementation).
//!
//! Real time must always be read through this trait (`CLAUDE.md` "Tests"). Implemented in the infrastructure layer.

use time::OffsetDateTime;

pub trait Clock: Send + Sync {
    /// Current time (always UTC).
    fn now(&self) -> OffsetDateTime;
}

/// Converts a setting value (`std::time::Duration`) to the `time` crate's duration.
///
/// The conversion only fails beyond what `time::Duration` can hold (about 292 billion years).
/// Such a value saturates at the maximum instead of failing: a TTL that large already means
/// "never expires".
pub fn duration_from_std(value: std::time::Duration) -> time::Duration {
    time::Duration::try_from(value).unwrap_or(time::Duration::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_values_convert_exactly_and_absurd_ones_saturate() {
        let five_minutes = std::time::Duration::from_secs(300);
        assert_eq!(duration_from_std(five_minutes), time::Duration::minutes(5));
        assert_eq!(
            duration_from_std(std::time::Duration::MAX),
            time::Duration::MAX
        );
    }
}
