//! Per-key runaway circuit breaker: one-click pause and 1-hour sliding-window
//! request/token caps.
//!
//! Pure and deterministic: every time-dependent operation takes `now: DateTime<Utc>`.

use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use switchgear_core::ClientKeyScope;
use thiserror::Error;

/// Sliding window horizon for per-key request and token caps (1 hour).
pub const BREAKER_WINDOW_SECS: i64 = 3600;
/// Threshold above which same-second entries coalesce to keep memory strictly bounded.
const COALESCE_THRESHOLD: usize = 4096;

/// Reason a client key's circuit breaker tripped and rejected a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum BreakerTripped {
    #[error("client key is paused")]
    Paused,
    #[error("hourly request cap reached ({used}/{limit}); retry after {retry_after_secs}s")]
    RequestCap {
        used: u64,
        limit: u64,
        retry_after_secs: u64,
    },
    #[error("hourly token cap reached ({used}/{limit}); retry after {retry_after_secs}s")]
    TokenCap {
        used: u64,
        limit: u64,
        retry_after_secs: u64,
    },
}

impl BreakerTripped {
    /// Suggested `Retry-After` delay in seconds, if the trip is window-based.
    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::Paused => None,
            Self::RequestCap {
                retry_after_secs, ..
            }
            | Self::TokenCap {
                retry_after_secs, ..
            } => Some(*retry_after_secs),
        }
    }
}

/// Live 1-hour sliding-window counters and breaker status for one client key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBreakerStatus {
    pub requests_1h: u64,
    pub tokens_1h: u64,
    pub paused: bool,
    pub tripped: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct WindowCounter {
    entries: VecDeque<(DateTime<Utc>, u64)>,
    total: u64,
}

impl WindowCounter {
    fn evict(&mut self, now: DateTime<Utc>) {
        let cutoff = now - Duration::seconds(BREAKER_WINDOW_SECS);
        while let Some(&(ts, count)) = self.entries.front() {
            if ts <= cutoff {
                self.entries.pop_front();
                self.total = self.total.saturating_sub(count);
            } else {
                break;
            }
        }
    }

    fn record(&mut self, now: DateTime<Utc>, amount: u64) {
        if amount == 0 {
            return;
        }
        self.evict(now);
        self.total = self.total.saturating_add(amount);

        let coalesce_sec = self.entries.len() >= COALESCE_THRESHOLD;
        if let Some((last_ts, last_count)) = self.entries.back_mut() {
            if *last_ts == now || (coalesce_sec && last_ts.timestamp() == now.timestamp()) {
                *last_count = last_count.saturating_add(amount);
                return;
            }
            if now < *last_ts {
                let idx = self.entries.partition_point(|(ts, _)| *ts < now);
                if let Some((ts, count)) = self.entries.get_mut(idx)
                    && *ts == now
                {
                    *count = count.saturating_add(amount);
                } else {
                    self.entries.insert(idx, (now, amount));
                }
                return;
            }
        }
        self.entries.push_back((now, amount));
    }

    fn total(&self) -> u64 {
        self.total
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Seconds until enough oldest entries expire so the window total drops strictly below `limit`.
    fn retry_after_secs(&self, limit: u64, now: DateTime<Utc>) -> u64 {
        if limit == 0 {
            return BREAKER_WINDOW_SECS as u64;
        }
        let mut dropped: u64 = 0;
        for &(ts, amount) in &self.entries {
            dropped = dropped.saturating_add(amount);
            if self.total.saturating_sub(dropped) < limit {
                return secs_until_expiry(ts, now);
            }
        }
        self.entries
            .back()
            .map_or(1, |&(ts, _)| secs_until_expiry(ts, now))
    }
}

#[derive(Debug, Clone, Default)]
struct KeyWindow {
    requests: WindowCounter,
    tokens: WindowCounter,
}

impl KeyWindow {
    fn evict(&mut self, now: DateTime<Utc>) {
        self.requests.evict(now);
        self.tokens.evict(now);
    }

    fn is_empty(&self) -> bool {
        self.requests.is_empty() && self.tokens.is_empty()
    }
}

/// Bounded per-key 1-hour sliding-window tracker for runaway circuit breakers.
#[derive(Debug, Clone, Default)]
pub struct ClientBreakerTracker {
    keys: BTreeMap<String, KeyWindow>,
}

impl ClientBreakerTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `client_name` is permitted to send a request at `now` under `scope`.
    ///
    /// Evicts entries older than 1 hour before evaluating caps.
    pub fn check(
        &mut self,
        client_name: &str,
        scope: &ClientKeyScope,
        now: DateTime<Utc>,
    ) -> Result<(), BreakerTripped> {
        if scope.paused {
            return Err(BreakerTripped::Paused);
        }

        let (req_used, req_retry, tok_used, tok_retry) =
            if let Some(win) = self.keys.get_mut(client_name) {
                win.evict(now);
                let req_used = win.requests.total();
                let req_retry = scope
                    .max_requests_per_hour
                    .map(|limit| win.requests.retry_after_secs(limit, now));
                let tok_used = win.tokens.total();
                let tok_retry = scope
                    .max_tokens_per_hour
                    .map(|limit| win.tokens.retry_after_secs(limit, now));
                if win.is_empty() {
                    self.keys.remove(client_name);
                }
                (req_used, req_retry, tok_used, tok_retry)
            } else {
                (
                    0,
                    scope
                        .max_requests_per_hour
                        .map(|_| BREAKER_WINDOW_SECS as u64),
                    0,
                    scope
                        .max_tokens_per_hour
                        .map(|_| BREAKER_WINDOW_SECS as u64),
                )
            };

        if let Some(limit) = scope.max_requests_per_hour
            && req_used >= limit
        {
            return Err(BreakerTripped::RequestCap {
                used: req_used,
                limit,
                retry_after_secs: req_retry.unwrap_or(1).max(1),
            });
        }

        if let Some(limit) = scope.max_tokens_per_hour
            && tok_used >= limit
        {
            return Err(BreakerTripped::TokenCap {
                used: tok_used,
                limit,
                retry_after_secs: tok_retry.unwrap_or(1).max(1),
            });
        }

        Ok(())
    }

    /// Record one admitted request for `client_name` at `now`.
    pub fn record_request(&mut self, client_name: &str, now: DateTime<Utc>) {
        self.keys
            .entry(client_name.to_string())
            .or_default()
            .requests
            .record(now, 1);
    }

    /// Record observed token consumption for `client_name` at `now`.
    pub fn record_tokens(&mut self, client_name: &str, tokens: u64, now: DateTime<Utc>) {
        if tokens == 0 {
            return;
        }
        self.keys
            .entry(client_name.to_string())
            .or_default()
            .tokens
            .record(now, tokens);
    }

    /// Return current 1-hour usage counters and breaker state for `client_name` at `now`.
    pub fn status(
        &mut self,
        client_name: &str,
        scope: &ClientKeyScope,
        now: DateTime<Utc>,
    ) -> ClientBreakerStatus {
        let (requests_1h, tokens_1h) = if let Some(win) = self.keys.get_mut(client_name) {
            win.evict(now);
            let counts = (win.requests.total(), win.tokens.total());
            if win.is_empty() {
                self.keys.remove(client_name);
            }
            counts
        } else {
            (0, 0)
        };

        let tripped = self
            .check(client_name, scope, now)
            .err()
            .map(|e| e.to_string());

        ClientBreakerStatus {
            requests_1h,
            tokens_1h,
            paused: scope.paused,
            tripped,
        }
    }
}

fn secs_until_expiry(ts: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    let expire_at = ts + Duration::seconds(BREAKER_WINDOW_SECS);
    let diff = expire_at - now;
    let secs = diff.num_seconds();
    let ceil_secs = if secs >= 0 && diff.subsec_nanos() > 0 {
        secs + 1
    } else {
        secs
    };
    ceil_secs.max(1) as u64
}
