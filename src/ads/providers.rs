use std::time::Duration;

use axum::{http::{header, HeaderMap}, response::Response};
use rand::Rng;
use serde_json::Value;

use crate::{config::Config, mongo::{ad_bank::{open_bank, AdBank}, ad_gating::AdSubject}, state::AppState, time_utils::{now_unix, utc_day}};

use super::pages::ad_interstitial_page;
use super::tokens::sign_provider_token;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Arolinks,
    GpLinks,
}

impl Provider {
    const ALL: [Self; 2] = [Self::Arolinks, Self::GpLinks];

    pub fn key(self) -> &'static str {
        match self {
            Self::Arolinks => "arolinks",
            Self::GpLinks => "gplinks",
        }
    }

    pub fn parse(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.key() == key)
    }

    pub fn api(self, config: &Config) -> Option<&str> {
        match self {
            Self::Arolinks => config.arolinks_api.as_deref(),
            Self::GpLinks => config.gplinks_api.as_deref(),
        }
    }

    pub async fn shorten(self, state: &AppState, destination: &str) -> Option<String> {
        let api = self.api(&state.config)?;
        let endpoint = match self {
            Self::Arolinks => "https://arolinks.com/api",
            Self::GpLinks => "https://api.gplinks.com/api",
        };
        let result = async {
            let response = state.http_client.get(endpoint)
                .query(&[("api", api), ("url", destination)])
                .timeout(Duration::from_secs(5))
                .send().await?
                .error_for_status()?;
            response.json::<Value>().await
        }.await;
        if let Ok(json) = result {
            if json["status"] == "success" {
                if let Some(url) = json["shortenedUrl"].as_str() {
                    if reqwest::Url::parse(url).is_ok_and(|url| matches!(url.scheme(), "http" | "https")) {
                        return Some(url.to_owned());
                    }
                }
            }
        }
        // Request errors and provider bodies can include the API token or callback.
        tracing::warn!("{} failed to return a usable ad URL", self.key());
        None
    }
}

pub fn any_enabled(config: &Config) -> bool {
    Provider::ALL.into_iter().any(|provider| provider.api(config).is_some())
}

fn ordered(arolinks: bool, gplinks: bool, percent: u32, draw: u32) -> impl Iterator<Item = Provider> {
    let preferred = if draw < percent { Provider::ALL } else { [Provider::GpLinks, Provider::Arolinks] };
    preferred.into_iter().filter(move |provider| match provider {
        Provider::Arolinks => arolinks,
        Provider::GpLinks => gplinks,
    })
}

pub fn providers(config: &Config, available: impl Fn(Provider) -> bool) -> impl Iterator<Item = Provider> {
    ordered(
        Provider::Arolinks.api(config).is_some() && available(Provider::Arolinks),
        Provider::GpLinks.api(config).is_some() && available(Provider::GpLinks),
        config.arolinks_percent,
        rand::thread_rng().gen_range(0..100),
    )
}

fn public_base_url(headers: &HeaderMap) -> Option<String> {
    let host = headers.get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()))
        .filter(|h| !h.is_empty())?;
    let proto = headers.get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    Some(format!("{proto}://{host}"))
}

pub async fn tracked_ad(
    state: &AppState,
    headers: &HeaderMap,
    subject: AdSubject,
    context: &str,
    callback_path: impl Fn(&str) -> String,
    action: &str,
) -> Option<Response> {
    let bank = match open_bank(state, subject).await {
        Ok(bank) => bank,
        Err(e) => {
            tracing::warn!("Could not read daily ad counts for {:?}: {}", subject, e);
            return None;
        }
    };
    offer_ad(state, headers, subject, context, callback_path, action, &bank).await
}

pub fn has_daily_capacity(config: &Config, bank: &AdBank) -> bool {
    let day = utc_day(now_unix());
    Provider::ALL.into_iter().any(|p| p.api(config).is_some() && bank.can_watch(config, p, day))
}

pub async fn offer_ad(
    state: &AppState,
    headers: &HeaderMap,
    subject: AdSubject,
    context: &str,
    callback_path: impl Fn(&str) -> String,
    action: &str,
    bank: &AdBank,
) -> Option<Response> {
    let base = public_base_url(headers)?;
    let day = utc_day(now_unix());
    for provider in providers(&state.config, |provider| bank.can_watch(&state.config, provider, day)) {
        let token = sign_provider_token(&state.config.ad_secret, subject, context, bank.revision, provider);
        let callback = format!("{base}{}", callback_path(&token));
        if let Some(short) = provider.shorten(state, &callback).await {
            return Some(ad_interstitial_page(&short, action));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_quota_override_provider_preference() {
        assert_eq!(ordered(true, true, 70, 69).next(), Some(Provider::Arolinks));
        assert_eq!(ordered(true, true, 70, 70).next(), Some(Provider::GpLinks));
        assert_eq!(ordered(false, true, 100, 0).next(), Some(Provider::GpLinks));
        assert_eq!(ordered(true, false, 1, 99).next(), Some(Provider::Arolinks));
        assert_eq!(ordered(false, false, 50, 0).next(), None);
    }
}
