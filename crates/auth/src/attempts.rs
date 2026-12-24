//! A limit on password attempts per username, so that a password cannot be
//! guessed as fast as the server hashes.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use governor::clock::{Clock, DefaultClock};
use governor::middleware::NoOpMiddleware;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};

/// Attempts a username has at once.
const BURST: NonZeroU32 = NonZeroU32::new(10).unwrap();
/// How long until a username that used them up gets another.
const EVERY: Duration = Duration::from_secs(30);
/// Usernames held before the first look for those to forget.
const REMEMBERED: usize = 1024;

/// Counts attempts for every username asked for, whether an account has it or
/// not, so a refusal tells nothing about which exist. Someone who keeps guessing
/// also keeps the owner of the username from signing in with the password;
/// sessions, tokens and the OIDC provider go on working.
///
/// The time is the machine's monotonic one rather than the app's clock, so a
/// change of the date neither locks anyone out nor lets anyone in.
pub struct Attempts<C: Clock = DefaultClock> {
    limiter: RateLimiter<
        String,
        DefaultKeyedStateStore<String>,
        C,
        NoOpMiddleware<<C as Clock>::Instant>,
    >,
    clock: C,
    /// How many usernames to hold before forgetting those with all their
    /// attempts back.
    sweep_at: AtomicUsize,
}

impl Attempts {
    pub fn new() -> Self {
        Self::at(DefaultClock::default())
    }
}

impl<C: Clock + Clone> Attempts<C> {
    fn at(clock: C) -> Self {
        let quota = Quota::with_period(EVERY)
            .expect("the period is not zero")
            .allow_burst(BURST);
        Self {
            limiter: RateLimiter::dashmap_with_clock(quota, clock.clone()),
            clock,
            sweep_at: AtomicUsize::new(REMEMBERED),
        }
    }

    /// Counts an attempt for `username`.
    ///
    /// # Errors
    ///
    /// How long to wait when it has none left.
    pub fn count(&self, username: &str) -> Result<(), Duration> {
        self.sweep();
        self.limiter
            .check_key(&username.to_owned())
            .map_err(|refused| refused.wait_time_from(self.clock.now()))
    }

    /// Forgets what needs no remembering once the usernames have doubled since
    /// the last time, so that a flood of them costs each attempt little.
    fn sweep(&self) {
        if self.limiter.len() < self.sweep_at.load(Ordering::Relaxed) {
            return;
        }
        self.limiter.retain_recent();
        self.limiter.shrink_to_fit();
        let next = (self.limiter.len() * 2).max(REMEMBERED);
        self.sweep_at.store(next, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use governor::clock::FakeRelativeClock;

    use super::*;

    #[test]
    fn a_username_gets_an_attempt_back_every_thirty_seconds() {
        let clock = FakeRelativeClock::default();
        let attempts = Attempts::at(clock.clone());
        for _ in 0..10 {
            assert_eq!(attempts.count("ada"), Ok(()));
        }
        assert_eq!(attempts.count("ada"), Err(Duration::from_secs(30)));
        assert_eq!(attempts.count("grace"), Ok(()), "each has its own");

        clock.advance(Duration::from_secs(29));
        assert_eq!(attempts.count("ada"), Err(Duration::from_secs(1)));
        clock.advance(Duration::from_secs(1));
        assert_eq!(attempts.count("ada"), Ok(()));
        assert!(attempts.count("ada").is_err());

        clock.advance(Duration::from_mins(5));
        for _ in 0..10 {
            assert_eq!(attempts.count("ada"), Ok(()));
        }
        assert!(attempts.count("ada").is_err());
    }

    #[test]
    fn usernames_with_all_their_attempts_back_are_forgotten() {
        let clock = FakeRelativeClock::default();
        let attempts = Attempts::at(clock.clone());
        for index in 0..5000 {
            attempts.count(&format!("user-{index}")).unwrap();
        }
        clock.advance(Duration::from_mins(5));
        // The next doubling finds none of them worth keeping.
        for index in 5000..10_000 {
            attempts.count(&format!("user-{index}")).unwrap();
        }
        assert!(attempts.limiter.len() <= 5000, "{}", attempts.limiter.len());
    }
}
