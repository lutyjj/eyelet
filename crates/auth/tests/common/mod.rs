//! What the tests share: a clock they set, a database, and an OIDC provider.

// Each test binary uses its own part of this.
#![allow(dead_code)]

pub mod provider;

use std::sync::atomic::{AtomicI64, Ordering};

use eyelet_auth::{Clock, SCHEMA};
use sqlx::sqlite::{SqlitePool, SqlitePoolOptions};

pub struct ManualClock(AtomicI64);

impl ManualClock {
    pub fn new() -> Self {
        Self(AtomicI64::new(1_800_000_000))
    }

    pub fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// An empty database. A database in memory belongs to its connection, so the
/// pool keeps one.
pub async fn database() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::raw_sql(SCHEMA).execute(&pool).await.unwrap();
    pool
}
