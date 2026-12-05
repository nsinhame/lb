use anyhow::{Context, Result};
use mongodb::{
    bson::{doc, Document},
    options::{FindOneAndUpdateOptions, ReturnDocument},
};

use super::{ad_gating::AdSubject, bson_utils::bson_to_f64};
use crate::state::AppState;

pub struct AdBank {
    pub watch_time: f64,
    pub revision: i64,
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
        Ok(Self { watch_time, revision })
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

pub async fn credit_bank(state: &AppState, subject: AdSubject, revision: i64, now: f64) -> Result<Option<AdBank>> {
    let times = state.mongo_ad_times.as_ref().context("Ad timer storage unavailable")?;
    let policy = subject.pool().ad_bank_policy(&state.config);
    let next_revision = revision.checked_add(1).context("Ad bank revision overflow")?;
    let mut filter = subject.filter();
    filter.insert("ad_watch_time", doc! { "$lte": policy.latest_watch_time_for_credit(now) });
    if revision == 0 {
        filter.insert("ad_bank_revision", doc! { "$exists": false });
    } else {
        filter.insert("ad_bank_revision", revision);
    }
    // Check the remaining capacity and consume this callback in the same write.
    let update = vec![doc! { "$set": {
        "ad_watch_time": { "$add": [{ "$max": ["$ad_watch_time", now] }, policy.credit_secs()] },
        "ad_bank_revision": next_revision,
    } }];
    let options = FindOneAndUpdateOptions::builder()
        .return_document(ReturnDocument::After)
        .build();
    times.find_one_and_update(filter, update, options).await?
        .map(AdBank::from_document)
        .transpose()
}
