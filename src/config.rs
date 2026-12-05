//! Environment-driven configuration for the load balancer.

use std::{collections::HashSet, time::Duration};

use anyhow::{Context, Result};

pub struct AdPolicy {
    pub min_account_age_secs: f64,
    pub min_links: i64,
    pub interval_secs: f64,
}

impl AdPolicy {
    fn from_env(pool: &str) -> Result<Self> {
        let read = |setting, default| {
            let name = format!("LB_AD_{}_{pool}", setting);
            match std::env::var(&name) {
                Ok(value) => value
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .filter(|&n| n >= 0)
                    .with_context(|| format!("{name} must be a non-negative whole number")),
                Err(std::env::VarError::NotPresent) => Ok(default),
                Err(err) => Err(err).with_context(|| format!("Reading {name}")),
            }
        };
        Ok(Self {
            min_account_age_secs: read("MIN_ACCOUNT_AGE_DAYS", 30)? as f64 * 86_400.0,
            min_links: read("MIN_LINKS", 30)?,
            interval_secs: read("INTERVAL_HOURS", 36)? as f64 * 3_600.0,
        })
    }
}

pub struct AdBankPolicy {
    pub hours_per_ad: u32,
    pub max_ads: u32,
}

impl AdBankPolicy {
    fn from_env(pool: &str) -> Result<Self> {
        let read = |setting, default| {
            let name = format!("LB_AD_BANK_{setting}_{pool}");
            match std::env::var(&name) {
                Ok(value) => value
                    .trim()
                    .parse::<u32>()
                    .ok()
                    .filter(|&n| n > 0)
                    .with_context(|| format!("{name} must be a positive whole number")),
                Err(std::env::VarError::NotPresent) => Ok(default),
                Err(err) => Err(err).with_context(|| format!("Reading {name}")),
            }
        };
        let hours_per_ad: u32 = read("HOURS_PER_AD", 12)?;
        let max_ads = read("MAX_ADS", 2)?;
        hours_per_ad
            .checked_mul(max_ads)
            .and_then(|hours| hours.checked_mul(3_600))
            .with_context(|| format!("LB_AD_BANK_HOURS_PER_AD_{pool} × LB_AD_BANK_MAX_ADS_{pool} exceeds the supported duration"))?;
        Ok(Self { hours_per_ad, max_ads })
    }

    pub fn credit_secs(&self) -> f64 {
        f64::from(self.hours_per_ad) * 3_600.0
    }

    pub fn latest_watch_time_for_credit(&self, now: f64) -> f64 {
        now + self.credit_secs() * f64::from(self.max_ads - 1)
    }
}

pub struct Config {
    pub arolinks_api: Option<String>,
    pub gplinks_api: Option<String>,
    pub arolinks_percent: u32,
    pub daily_ads_per_provider: i64,
    pub admin_key: String,
    /// Secret used to HMAC-sign ad-callback tokens (falls back to admin_key).
    pub ad_secret: String,
    /// Master switch for showing ads on plgb links (LB_SHOW_ADS_PLGB; default on).
    pub show_ads_plgb: bool,
    /// Master switch for showing ads on telethon-plgb links (LB_SHOW_ADS_TELETHON; default on).
    pub show_ads_telethon: bool,
    pub ad_policy_plgb: AdPolicy,
    pub ad_policy_telethon: AdPolicy,
    pub ad_bank_plgb: AdBankPolicy,
    pub ad_bank_telethon: AdBankPolicy,
    pub tg_redirect: String,
    /// Master switch for the plgb CDN pool/routes (LB_ENABLE_PLGB; default on).
    pub enable_plgb: bool,
    /// Master switch for the telethon-plgb CDN pool/routes (LB_ENABLE_TELETHON; default on).
    pub enable_telethon: bool,
    pub max_requests_per_ip: usize,
    pub ttl_seconds: u64,
    pub poll_interval: u64,
    pub redirect_code: u16,
    pub fail_threshold: u64,
    pub referer_whitelist: HashSet<String>,
    pub best_cdn_ttl: Duration,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let poll_interval: u64 = std::env::var("LB_POLL_INTERVAL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(30);

        // Same formula as Python: math.ceil((5 * 60) / POLL_INTERVAL)
        let fail_threshold = (((5 * 60) as f64) / poll_interval as f64).ceil() as u64;

        // Secret for signing ad-callback tokens. Falls back to the admin key so the
        // feature works out-of-the-box; set LB_AD_SECRET for proper key separation.
        let admin_key = std::env::var("LB_ADMIN_KEY").unwrap_or_default();
        let ad_secret = std::env::var("LB_AD_SECRET")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| admin_key.clone());

        // Unset -> ads on; "0"/"false"/"no"/"off" -> ads disabled for that pool.
        // Split per-pool (rather than one global switch) so plgb and telethon-plgb
        // monetization can be toggled independently.
        let show_ads_plgb = std::env::var("LB_SHOW_ADS_PLGB")
            .ok()
            .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);
        let show_ads_telethon = std::env::var("LB_SHOW_ADS_TELETHON")
            .ok()
            .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);

        // Per-pool master switches. Unset -> pool on; "0"/"false"/"no"/"off" -> that
        // pool's routes/poller/CDN loading are skipped entirely.
        let enable_plgb = std::env::var("LB_ENABLE_PLGB")
            .ok()
            .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);
        let enable_telethon = std::env::var("LB_ENABLE_TELETHON")
            .ok()
            .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);

        let read_positive = |name, default, max| match std::env::var(name) {
            Ok(value) => value
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|&value| (1..=max).contains(&value))
                .with_context(|| format!("{name} must be a whole number between 1 and {max}")),
            Err(std::env::VarError::NotPresent) => Ok(default),
            Err(e) => Err(e).with_context(|| format!("Reading {name}")),
        };

        Ok(Config {
            arolinks_api: provider_token("LB_ENABLE_AROLINKS", "AROLINKS_API_TOKEN", true)?,
            gplinks_api: provider_token("LB_ENABLE_GPLINKS", "GPLINKS_API_TOKEN", false)?,
            arolinks_percent: read_positive("LB_AD_AROLINKS_PERCENT", 50, 100)?,
            daily_ads_per_provider: i64::from(read_positive("LB_AD_DAILY_LIMIT_PER_PROVIDER", 2, u32::MAX)?),
            admin_key,
            ad_secret,
            show_ads_plgb,
            show_ads_telethon,
            ad_policy_plgb: AdPolicy::from_env("PLGB")?,
            ad_policy_telethon: AdPolicy::from_env("TELETHON")?,
            ad_bank_plgb: AdBankPolicy::from_env("PLGB")?,
            ad_bank_telethon: AdBankPolicy::from_env("TELETHON")?,
            tg_redirect: std::env::var("REDIRECT_TO").unwrap_or_default(),
            enable_plgb,
            enable_telethon,
            max_requests_per_ip: std::env::var("LB_MAX_REQUESTS_PER_IP")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(100),
            ttl_seconds: std::env::var("LB_TTL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(18000),
            poll_interval,
            redirect_code: std::env::var("LB_REDIRECT_CODE")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(307),
            fail_threshold,
            referer_whitelist: std::env::var("LB_REFERER_WHITELIST")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            best_cdn_ttl: Duration::from_secs(poll_interval),
        })
    }
}

fn provider_token(switch: &str, token_var: &str, default: bool) -> Result<Option<String>> {
    let enabled = match std::env::var(switch) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => anyhow::bail!("{switch} must be on or off"),
        },
        Err(std::env::VarError::NotPresent) => default,
        Err(e) => return Err(e).with_context(|| format!("Reading {switch}")),
    };
    if !enabled {
        return Ok(None);
    }
    match std::env::var(token_var) {
        Ok(token) if !token.trim().is_empty() => Ok(Some(token)),
        Ok(_) | Err(std::env::VarError::NotPresent) => {
            tracing::warn!("{token_var} is missing; provider will not be used");
            Ok(None)
        }
        Err(e) => Err(e).with_context(|| format!("Reading {token_var}")),
    }
}

/// Read an ordered list of numbered env vars sharing `prefix`: the bare
/// `prefix` (if set) comes first, then `prefix1`, `prefix2`, ... sorted
/// ascending. Mirrors telethon-plgb's own `ConfigBase.get_numbered_tokens`, so
/// the same MONGODB_INDEX_URI[N] values can be copied verbatim into
/// LB_MONGO_TELETHON_INDEX_URI[N].
pub fn numbered_env_values(prefix: &str) -> Vec<String> {
    let mut bare: Option<String> = None;
    let mut numbered: Vec<(u32, String)> = Vec::new();
    for (key, value) in std::env::vars() {
        if key == prefix {
            bare = Some(value);
        } else if let Some(suffix) = key.strip_prefix(prefix) {
            if let Ok(n) = suffix.parse::<u32>() {
                numbered.push((n, value));
            }
        }
    }
    numbered.sort_by_key(|(n, _)| *n);
    let mut result: Vec<String> = bare.into_iter().collect();
    result.extend(numbered.into_iter().map(|(_, v)| v));
    result
}

#[cfg(test)]
mod tests {
    use super::AdBankPolicy;

    #[test]
    fn ad_bank_leaves_room_for_full_credits_and_reopens_after_time_passes() {
        let policy = AdBankPolicy { hours_per_ad: 5, max_ads: 3 };
        let now = 1_000_000.0;
        let mut watch_time = now;
        for _ in 0..3 {
            assert!(watch_time <= policy.latest_watch_time_for_credit(now));
            watch_time += policy.credit_secs();
        }
        assert_eq!(watch_time, now + 15.0 * 3_600.0);
        assert!(watch_time > policy.latest_watch_time_for_credit(now + 5.0 * 3_600.0 - 1.0));
        assert!(watch_time <= policy.latest_watch_time_for_credit(now + 5.0 * 3_600.0));

        let lowered_cap = AdBankPolicy { hours_per_ad: 5, max_ads: 1 };
        assert!(watch_time > lowered_cap.latest_watch_time_for_credit(watch_time - 1.0));
        assert_eq!(watch_time, lowered_cap.latest_watch_time_for_credit(watch_time));
    }
}
