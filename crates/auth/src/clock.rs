//! Wall-clock abstraction so sessions, tokens, and OIDC flows are testable
//! without sleeping.

use std::time::{SystemTime, UNIX_EPOCH};

/// Source of Unix epoch timestamps in seconds.
pub trait Clock: Send + Sync {
    fn now(&self) -> i64;
}

/// System wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> i64 {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        i64::try_from(seconds).unwrap_or(i64::MAX)
    }
}
