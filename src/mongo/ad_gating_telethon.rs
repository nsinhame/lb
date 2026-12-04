//! Per-user ad gating for telethon-plgb links (payload decode → users/user_files).

use mongodb::bson::doc;

use crate::constants::{ACCOUNT_AGE_MIN_SECS, MIN_LINKS_FOR_ADS};
use crate::mongo::ad_gating::{ad_is_due, AdSubject};
use crate::mongo::bson_utils::{bson_datetime_to_f64, bson_to_i64};
use crate::state::AppState;
use crate::time_utils::now_unix_f64;

/// Read the ad subject from a base64url >QQBQ payload. Older links have no
/// bot ID and cannot be attributed reliably. The CDN verifies the payload HMAC.
pub fn telethon_ad_subject(payload_b64: &str) -> Option<AdSubject> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    if bytes.len() != 25 {
        return None;
    }
    let user_id = i64::from_be_bytes(bytes[0..8].try_into().ok()?);
    let bot_id = i64::from_be_bytes(bytes[17..25].try_into().ok()?);
    (bot_id > 0 && user_id > 0).then_some(AdSubject::Telethon { bot_id, user_id })
}

/// Count files for this user and bot across the user's index shards.
async fn telethon_user_has_min_files(state: &AppState, user_id: i64, bot_id: i64, min: u64, uf_clusters: &[i64]) -> bool {
    let cols = &state.mongo_user_files_cols_telethon;
    if cols.is_empty() {
        return false;
    }
    let cluster_indices: std::collections::BTreeSet<usize> = if uf_clusters.is_empty() {
        std::collections::BTreeSet::from([0])
    } else {
        uf_clusters
            .iter()
            .map(|&c| if c < 0 || c as usize >= cols.len() { 0 } else { c as usize })
            .collect()
    };

    let mut total: i64 = 0;
    for idx in cluster_indices {
        let Some(col) = cols.get(idx) else { continue };
        let remaining = min as i64 - total;
        if remaining <= 0 {
            return true;
        }
        let pipeline = vec![
            doc! { "$match": { "user_id": user_id, "bot_id": bot_id } },
            doc! { "$limit": remaining },
            doc! { "$count": "n" },
        ];
        let count = async {
            let mut cursor = col.aggregate(pipeline, None).await?;
            if cursor.advance().await? {
                let row = cursor.deserialize_current()?;
                Ok::<_, anyhow::Error>(bson_to_i64(row.get("n")).unwrap_or(0))
            } else {
                Ok(0)
            }
        }.await;
        match count {
            Ok(n) => total += n,
            Err(e) => {
                tracing::warn!("Telethon user_files count error (cluster {}): {}", idx, e);
                return false;
            }
        }
    }
    total >= min as i64
}

/// Decide whether this user should be shown an ad for the originating bot.
/// an ad. Mirrors plgb's `should_show_ads` gate-for-gate (Plus-plan bypass,
/// 30-day account age, 30+ links, then the ad_watch_time timer) against
/// telethon-plgb's own schema instead. Anything unresolvable → no ads
/// (loop-safe, same fail-open direction as plgb).
pub async fn telethon_should_show_ads(state: &AppState, subject: AdSubject) -> bool {
    let Some(users) = state.mongo_users_col_telethon.as_ref() else {
        return false;
    };
    let AdSubject::Telethon { bot_id, user_id } = subject else {
        return false;
    };

    let user_doc = match users.find_one(doc! { "_id": user_id }, None).await {
        Ok(Some(doc)) => doc,
        Ok(None) => return false,
        Err(e) => {
            tracing::warn!("telethon users lookup error for id {}: {}", user_id, e);
            return false;
        }
    };

    // Paid ("Plus") users are never shown ads. Field is lowercase "plan" here
    // (plgb's equivalent field is "Plan").
    if matches!(user_doc.get_str("plan"), Ok(p) if p.eq_ignore_ascii_case("plus")) {
        return false;
    }

    let now = now_unix_f64();

    // Established-user gate 1: account at least 30 days old (join_date is a
    // real BSON DateTime here, unlike plgb's numeric join_date).
    match bson_datetime_to_f64(user_doc.get("join_date")) {
        Some(joined) if now - joined >= ACCOUNT_AGE_MIN_SECS => {}
        _ => return false,
    }

    // Established-user gate 2: at least 30 generated links, across uf_clusters.
    let uf_clusters: Vec<i64> = user_doc
        .get_array("uf_clusters")
        .map(|arr| arr.iter().filter_map(|b| bson_to_i64(Some(b))).collect())
        .unwrap_or_default();
    if !telethon_user_has_min_files(state, user_id, bot_id, MIN_LINKS_FOR_ADS, &uf_clusters).await {
        return false;
    }

    ad_is_due(state, subject, now).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bot_id_from_extended_telethon_payload_only() {
        // Python struct.pack(">QQBQ", 42, 123, 2, 987654321).
        assert_eq!(
            telethon_ad_subject("AAAAAAAAACoAAAAAAAAAewIAAAAAOt5osQ"),
            Some(AdSubject::Telethon { bot_id: 987654321, user_id: 42 }),
        );
        assert_eq!(telethon_ad_subject("AAAAAAAAACoAAAAAAAAAewI"), None);
        assert_eq!(telethon_ad_subject("invalid!"), None);
    }
}
