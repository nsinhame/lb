//! Constants for signed ad callbacks and the /ad-tokens pre-watch flow.

/// How long a signed ad-callback token stays valid (covers the arolinks
/// round-trip). After this it is rejected, preventing indefinite replay.
pub const AD_TOKEN_TTL_SECS: u64 = 60 * 60; // 1 hour

/// /ad-tokens "purchase" flow: users pre-watch ads to bank ad-free time.
/// Each ad grants 12h; users are blocked once they are banked > 1 day ahead
/// (so at most ~2 ads/day worth of ad-free time can be accumulated).
pub const ONE_DAY_SECS: f64 = 24.0 * 60.0 * 60.0;
pub const TWELVE_HOURS_SECS: f64 = 12.0 * 60.0 * 60.0;
