//! Constants for signed ad callbacks.

/// How long a signed ad-callback token stays valid (covers the arolinks
/// round-trip). After this it is rejected, preventing indefinite replay.
pub const AD_TOKEN_TTL_SECS: u64 = 60 * 60; // 1 hour
