//! Per-user ad gating for plgb links (file collection → users collection).

use mongodb::bson::{doc, Document};

use crate::constants::{ACCOUNT_AGE_MIN_SECS, AD_INTERVAL_SECS, MIN_LINKS_FOR_ADS};
use crate::mongo::bson_utils::{bson_to_f64, bson_to_i64};
use crate::state::{AppState, CdnPool};
use crate::time_utils::now_unix_f64;

/// Look up a file's owner `user_id` in the file collection, keyed by the URL hash
/// (which is the document `_id` — an ObjectId hex, or a plain string fallback).
pub async fn file_user_id(state: &AppState, hash: &str) -> Option<i64> {
    let col = state.mongo_col.as_ref()?;
    let filter = match mongodb::bson::oid::ObjectId::parse_str(hash) {
        Ok(oid) => doc! { "_id": oid },
        Err(_) => doc! { "_id": hash },
    };
    let file_doc = match col.find_one(filter, None).await {
        Ok(file) => file?,
        Err(e) => {
            tracing::warn!("PLGB file owner lookup failed: {}", e);
            return None;
        }
    };
    bson_to_i64(file_doc.get("user_id"))
}

/// True if the user has generated at least `min` links (docs in the file
/// collection with this `user_id`). Uses an aggregation with `$limit` so the
/// scan stops at `min` entries; the existing `{ user_id: 1, ... }` index prefix
/// keeps the `$match` index-only, so no dedicated index is required. On error
/// returns false (fail-safe: the user then looks "new", so no ads are shown).
pub async fn user_has_min_files(state: &AppState, user_id: i64, min: u64) -> bool {
    let Some(col) = state.mongo_col.as_ref() else {
        return false;
    };
    let pipeline = vec![
        doc! { "$match": { "user_id": user_id } },
        doc! { "$limit": min as i64 },
        doc! { "$count": "n" },
    ];
    match col.aggregate(pipeline, None).await {
        Ok(mut cursor) => match cursor.advance().await {
            // $count emits { n } only when at least one doc matched; with the
            // $limit above, n == min exactly when the user has >= min files.
            Ok(true) => cursor
                .deserialize_current()
                .ok()
                .and_then(|d| bson_to_i64(d.get("n")))
                .map(|n| n >= min as i64)
                .unwrap_or(false),
            _ => false, // no matching files
        },
        Err(e) => {
            tracing::warn!("file count aggregate error for user {}: {}", user_id, e);
            false
        }
    }
}

/// Decide whether the user who owns `hash` should be shown an ad.
///
/// Only "established" users see ads — they must be at least 30 days old (by
/// join_date) AND have generated at least MIN_LINKS_FOR_ADS links (file docs).
/// For eligible users the usual ad_watch_time gate then applies:
///   * ad_watch_time older than AD_INTERVAL_SECS (36 hours) → show ads
///   * ad_watch_time field missing on an existing user doc → show ads
/// Anything unresolvable (Mongo off, user/user_id/join_date missing, too new,
/// too few links, or a query error) → serve directly (loop-safe: guarantees the
/// post-ad callback can't re-trigger ads).
pub async fn should_show_ads(state: &AppState, hash: &str) -> bool {
    let Some(users) = state.mongo_users_col.as_ref() else {
        return false;
    };
    let Some(uid) = file_user_id(state, hash).await else {
        return false;
    };

    let user_doc = match users.find_one(doc! { "id": uid }, None).await {
        Ok(Some(doc)) => doc,
        Ok(None) => return false, // no user doc → serve (loop-safe)
        Err(e) => {
            tracing::warn!("users lookup error for id {}: {}", uid, e);
            return false;
        }
    };

    // Paid ("Plus") users are never shown ads.
    if matches!(user_doc.get_str("Plan"), Ok(p) if p.eq_ignore_ascii_case("plus")) {
        return false;
    }

    let now = now_unix_f64();

    // Established-user gate 1: account at least 30 days old.
    match bson_to_f64(user_doc.get("join_date")) {
        Some(joined) if now - joined >= ACCOUNT_AGE_MIN_SECS => {}
        _ => return false, // too new, or join_date missing/unreadable → no ads
    }

    // Established-user gate 2: at least 30 generated links.
    if !user_has_min_files(state, uid, MIN_LINKS_FOR_ADS).await {
        return false;
    }

    ad_is_due(state, AdSubject::Plgb(uid), now).await
}

pub async fn update_ad_watch_time(state: &AppState, hash: &str) -> bool {
    let Some(uid) = file_user_id(state, hash).await else {
        return false;
    };
    set_ad_watch_time(state, AdSubject::Plgb(uid), now_unix_f64()).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdSubject {
    Plgb(i64),
    Telethon { bot_id: i64, user_id: i64 },
}

impl AdSubject {
    pub fn pool(self) -> CdnPool {
        match self {
            Self::Plgb(_) => CdnPool::Plgb,
            Self::Telethon { .. } => CdnPool::Telethon,
        }
    }

    pub fn user_id(self) -> i64 {
        match self {
            Self::Plgb(user_id) | Self::Telethon { user_id, .. } => user_id,
        }
    }

    pub fn scope(self) -> String {
        match self {
            Self::Plgb(_) => "plgb".to_string(),
            Self::Telethon { bot_id, .. } => format!("telethon:{}", bot_id),
        }
    }

    pub fn filter(self) -> Document {
        doc! { "_id": format!("{}:{}", self.scope(), self.user_id()) }
    }
}

pub async fn ad_is_due(state: &AppState, subject: AdSubject, now: f64) -> bool {
    match user_ad_watch_time(state, subject).await {
        Some(Some(time)) => now - time > AD_INTERVAL_SECS,
        Some(None) => true,
        None => false,
    }
}

/// Outer None means storage is unavailable; inner None means no timer is stored.
pub async fn user_ad_watch_time(state: &AppState, subject: AdSubject) -> Option<Option<f64>> {
    let times = state.mongo_ad_times.as_ref()?;
    match times.find_one(subject.filter(), None).await {
        Ok(Some(timer)) => match bson_to_f64(timer.get("ad_watch_time")) {
            Some(time) => Some(Some(time)),
            None => {
                tracing::warn!("Invalid ad timer for {:?}", subject);
                None
            }
        },
        Ok(None) => Some(None),
        Err(e) => {
            tracing::warn!("Ad timer lookup failed for {:?}: {}", subject, e);
            None
        }
    }
}

pub async fn set_ad_watch_time(state: &AppState, subject: AdSubject, value: f64) -> bool {
    let Some(times) = state.mongo_ad_times.as_ref() else {
        return false;
    };
    // Completing a link ad must not shorten previously banked time.
    let update = doc! { "$max": { "ad_watch_time": value } };
    let opts = mongodb::options::UpdateOptions::builder().upsert(true).build();
    match times.update_one(subject.filter(), update, opts).await {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!("Failed to set ad timer for {:?}: {}", subject, e);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timers_and_purchase_tokens_are_independent_per_bot() {
        use crate::ads::tokens::{sign_purchase_token, verify_purchase_token};

        let a = AdSubject::Telethon { bot_id: 1, user_id: 42 };
        let b = AdSubject::Telethon { bot_id: 2, user_id: 42 };
        let plgb = AdSubject::Plgb(42);
        assert_ne!(a.filter(), b.filter());
        assert_ne!(a.filter(), plgb.filter());
        let token = sign_purchase_token("test", &a.scope(), a.user_id(), u64::MAX);
        assert!(verify_purchase_token("test", &a.scope(), a.user_id(), &token));
        assert!(!verify_purchase_token("test", &b.scope(), b.user_id(), &token));
        assert!(!verify_purchase_token("test", &plgb.scope(), plgb.user_id(), &token));
    }
}
