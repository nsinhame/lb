use anyhow::{Context, Result};
use mongodb::{
    bson::{doc, Document},
    options::{FindOneAndUpdateOptions, ReturnDocument},
};

use super::{ad_gating::AdSubject, bson_utils::{bson_to_f64, bson_to_i64}};
use crate::{ads::providers::Provider, config::Config, state::AppState, time_utils::utc_day};

pub struct AdBank {
    pub watch_time: f64,
    pub revision: i64,
    day: Option<i64>,
    counts: Document,
}

impl AdBank {
    fn from_document(row: Document) -> Result<Self> {
        let watch_time = bson_to_f64(row.get("ad_watch_time"))
            .filter(|time| time.is_finite())
            .context("Invalid ad bank watch time")?;
        let revision = match row.get("ad_bank_revision") {
            None => 0, // Timer records created before the ad bank.
            Some(_) => row.get_i64("ad_bank_revision").context("Invalid ad bank revision")?,
        };
        Ok(Self {
            watch_time,
            revision,
            day: bson_to_i64(row.get("provider_day")),
            counts: row.get_document("provider_counts").cloned().unwrap_or_default(),
        })
    }

    pub fn can_watch(&self, config: &Config, provider: Provider, day: i64) -> bool {
        under_daily_limit(self.day, day, bson_to_i64(self.counts.get(provider.key())).unwrap_or(0), config.daily_ads_per_provider)
    }
}

fn under_daily_limit(stored_day: Option<i64>, day: i64, count: i64, limit: i64) -> bool {
    match stored_day {
        Some(stored) if stored > day => false,
        Some(stored) if stored == day => count < limit,
        _ => true,
    }
}

pub async fn open_bank(state: &AppState, subject: AdSubject) -> Result<AdBank> {
    let times = state.mongo_ad_times.as_ref().context("Ad timer storage unavailable")?;
    let options = FindOneAndUpdateOptions::builder()
        .upsert(true)
        .return_document(ReturnDocument::After)
        .build();
    let row = times.find_one_and_update(
        subject.filter(),
        doc! { "$setOnInsert": { "ad_watch_time": 0.0 } },
        options,
    ).await?.context("Ad bank was not found after opening it")?;
    AdBank::from_document(row)
}

pub enum AdCompletion {
    Link,
    Bank,
    ForcedRedirect,
}

pub async fn record_completion(
    state: &AppState, subject: AdSubject, revision: i64, provider: Provider, now: f64, completion: AdCompletion,
) -> Result<Option<AdBank>> {
    let times = state.mongo_ad_times.as_ref().context("Ad timer storage unavailable")?;
    let policy = subject.pool().ad_bank_policy(&state.config);
    let next_revision = revision.checked_add(1).context("Ad bank revision overflow")?;
    let mut filter = subject.filter();
    let watch_time = match completion {
        AdCompletion::Link => doc! { "$max": ["$ad_watch_time", now] }.into(),
        AdCompletion::Bank => {
            filter.insert("ad_watch_time", doc! { "$lte": policy.latest_watch_time_for_credit(now) });
            doc! { "$add": [{ "$max": ["$ad_watch_time", now] }, policy.credit_secs()] }.into()
        }
        AdCompletion::ForcedRedirect => mongodb::bson::Bson::String("$ad_watch_time".into()),
    };
    if revision == 0 {
        filter.insert("ad_bank_revision", doc! { "$exists": false });
    } else {
        filter.insert("ad_bank_revision", revision);
    }
    let day = utc_day(now as u64);
    let count_key = format!("provider_counts.{}", provider.key());
    filter.insert("$or", vec![
        doc! { "provider_day": { "$exists": false } },
        doc! { "provider_day": { "$lt": day } },
        doc! { "provider_day": day, "$or": [
            doc! { &count_key: { "$exists": false } },
            doc! { &count_key: { "$lt": state.config.daily_ads_per_provider } },
        ] },
    ]);
    let previous_count = format!("${count_key}");
    let increment = doc! { provider.key(): {
        "$add": [{ "$cond": [{ "$eq": ["$provider_day", day] }, { "$ifNull": [previous_count, 0] }, 0] }, 1]
    } };
    // Count the completion and consume its revision atomically with the timer change.
    let update = vec![doc! { "$set": {
        "ad_watch_time": watch_time,
        "ad_bank_revision": next_revision,
        "provider_day": day,
        "provider_counts": { "$mergeObjects": [
            { "$cond": [{ "$eq": ["$provider_day", day] }, "$provider_counts", {}] },
            increment,
        ] },
    } }];
    let options = FindOneAndUpdateOptions::builder()
        .return_document(ReturnDocument::After)
        .build();
    times.find_one_and_update(filter, update, options).await?
        .map(AdBank::from_document)
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_resets_at_utc_midnight_and_cannot_reopen_a_past_day() {
        let day = utc_day(86_399);
        assert!(under_daily_limit(None, day, 0, 2));
        assert!(under_daily_limit(Some(day), day, 1, 2));
        assert!(!under_daily_limit(Some(day), day, 2, 2));
        assert!(under_daily_limit(Some(day), utc_day(86_400), 2, 2));
        assert!(!under_daily_limit(Some(day + 1), day, 0, 2));
    }
}
