use anyhow::{bail, Context, Result};
use mongodb::bson::{doc, Document};
use mongodb::options::{Acknowledgment, CollectionOptions, FindOptions, UpdateOptions, WriteConcern};
use mongodb::{Client, Collection, Database};

use super::ad_gating::AdSubject;
use super::bson_utils::{bson_to_f64, bson_to_i64};

pub const CDN_PLGB: &str = "cdn_registry";
pub const CDN_TELETHON: &str = "cdn_registry_telethon";
pub const AD_TIMES: &str = "ad_watch_times";
const MIGRATION: &str = "plgb_lb_state_v1";

pub async fn open() -> Result<Option<Database>> {
    let uri = match std::env::var("LB_MONGO_URI") {
        Ok(uri) => uri,
        Err(std::env::VarError::NotPresent) => {
            tracing::warn!("LB_MONGO_URI not set - CDN persistence and ad timers are disabled");
            return Ok(None);
        }
        Err(e) => return Err(e).context("Reading LB_MONGO_URI"),
    };
    let client = Client::with_uri_str(&uri).await.context("Configuring LB MongoDB")?;
    let db = client.default_database().unwrap_or_else(|| client.database("loadbalancer"));
    Ok(Some(db))
}

pub async fn migrate(
    lb: &Database,
    legacy: Option<&Database>,
    legacy_users: Option<&Collection<Document>>,
) -> Result<()> {
    let migrations = migration_collection(lb, "_lb_migrations");
    let key = doc! { "_id": MIGRATION };
    if migrations.find_one(key.clone(), None).await?.is_some() {
        return Ok(());
    }

    if let Some(legacy) = legacy {
        for name in [CDN_PLGB, CDN_TELETHON] {
            let target = migration_collection(lb, name);
            let mut cursor = legacy.collection::<Document>(name).find(None, None).await?;
            while cursor.advance().await? {
                let document = cursor.deserialize_current()?;
                let id = document.get("_id").context("Legacy CDN record has no _id")?.clone();
                insert_missing(&target, doc! { "_id": id }, document).await?;
            }
        }

        if let Some(users) = legacy_users {
            let options = FindOptions::builder().projection(doc! { "id": 1, "ad_watch_time": 1 }).build();
            let mut cursor = users.find(
                doc! { "ad_watch_time": { "$type": ["number", "string"] } },
                options,
            ).await?;
            let target = migration_collection(lb, AD_TIMES);
            while cursor.advance().await? {
                let document = cursor.deserialize_current()?;
                let (Some(user_id), Some(time)) = (
                    bson_to_i64(document.get("id")),
                    bson_to_f64(document.get("ad_watch_time")).filter(|time| time.is_finite()),
                ) else {
                    bail!("Legacy PLGB timer has an invalid user ID or watch time");
                };
                let key = AdSubject::Plgb(user_id).filter();
                insert_missing(&target, key, doc! { "ad_watch_time": time }).await?;
            }
        }
    }

    insert_missing(&migrations, key, doc! { "completed_at": mongodb::bson::DateTime::now() }).await?;
    tracing::info!("LB MongoDB bootstrap completed (legacy PLGB configured: {})", legacy.is_some());
    Ok(())
}

fn migration_collection(db: &Database, name: &str) -> Collection<Document> {
    let concern = WriteConcern::builder().w(Acknowledgment::Majority).build();
    db.collection_with_options(name, CollectionOptions::builder().write_concern(concern).build())
}

async fn insert_missing(collection: &Collection<Document>, key: Document, data: Document) -> Result<()> {
    let options = UpdateOptions::builder().upsert(true).build();
    collection.update_one(key, doc! { "$setOnInsert": data }, options).await
        .with_context(|| format!("Importing into {}", collection.name()))?;
    Ok(())
}
