//! Wall-clock helpers used throughout the load balancer.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current wall-clock time as fractional Unix seconds (e.g. 1783243342.2778153).
pub fn now_unix_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn utc_day(timestamp: u64) -> i64 {
    (timestamp / 86_400) as i64
}
