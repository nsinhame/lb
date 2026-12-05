//! /ad-tokens pre-watch flow, scoped to a PLGB user or a Telethon bot/user pair.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;

use crate::ads::pages::{
    ad_token_active_page, ad_token_ads_off_page, ad_token_incremented_page, ad_token_daily_limit_page,
    ad_token_invalid_page, ad_token_retry_page, ad_token_unavailable_page, human_duration,
};
use crate::ads::providers::{any_enabled, has_daily_capacity, offer_ad};
use crate::ads::tokens::verify_provider_token;
use crate::mongo::ad_bank::{open_bank, record_completion, AdBank, AdCompletion};
use crate::mongo::ad_gating::AdSubject;
use crate::state::AppState;
use crate::time_utils::now_unix_f64;

fn entry_path(subject: AdSubject, rand: &str) -> String {
    match subject {
        AdSubject::Plgb(user_id) => format!("/ad-tokens/{}/{}", user_id, rand),
        AdSubject::Telethon { bot_id, user_id } => format!("/t/ad-tokens/{}/{}/{}", bot_id, user_id, rand),
    }
}

fn valid_code(code: &str) -> bool {
    !code.is_empty() && code.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

async fn show_purchase_ad(state: &AppState, headers: &HeaderMap, subject: AdSubject, rand: &str, bank: &AdBank) -> Response {
    let path = entry_path(subject, rand);
    let duration = human_duration(subject.pool().ad_bank_policy(&state.config).credit_secs());
    offer_ad(
        state, headers, subject, &path, |token| format!("{path}/{token}"),
        &format!("your ad-free time will be extended by {duration}"), bank,
    ).await.unwrap_or_else(ad_token_unavailable_page)
}

async fn ad_tokens_entry_generic(state: AppState, subject: AdSubject, rand: String, headers: HeaderMap) -> Response {
    if !valid_code(&rand) {
        return ad_token_invalid_page();
    }
    if !subject.pool().show_ads(&state) {
        return ad_token_ads_off_page();
    }
    if !any_enabled(&state.config) {
        return ad_token_unavailable_page();
    }
    let bank = match open_bank(&state, subject).await {
        Ok(bank) => bank,
        Err(e) => {
            tracing::warn!("Could not open ad bank for {:?}: {}", subject, e);
            return ad_token_unavailable_page();
        }
    };
    let now = now_unix_f64();
    let cutoff = subject.pool().ad_bank_policy(&state.config).latest_watch_time_for_credit(now);
    if bank.watch_time > cutoff {
        return ad_token_active_page(bank.watch_time - now, bank.watch_time - cutoff);
    }
    if !has_daily_capacity(&state.config, &bank) {
        return ad_token_daily_limit_page();
    }
    show_purchase_ad(&state, &headers, subject, &rand, &bank).await
}

pub async fn ad_tokens_entry(
    State(state): State<AppState>,
    Path((user_id_str, rand)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Ok(user_id) = user_id_str.parse::<i64>() else {
        return ad_token_invalid_page();
    };
    ad_tokens_entry_generic(state, AdSubject::Plgb(user_id), rand, headers).await
}

pub async fn t_ad_tokens_entry(
    State(state): State<AppState>,
    Path((bot_id, user_id, rand)): Path<(i64, i64, String)>,
    headers: HeaderMap,
) -> Response {
    if bot_id <= 0 || user_id <= 0 {
        return ad_token_invalid_page();
    }
    ad_tokens_entry_generic(state, AdSubject::Telethon { bot_id, user_id }, rand, headers).await
}

async fn ad_tokens_callback_generic(state: AppState, subject: AdSubject, rand: String, token: String) -> Response {
    if !valid_code(&rand) {
        return ad_token_invalid_page();
    }
    if !subject.pool().show_ads(&state) {
        return ad_token_ads_off_page();
    }
    let path = entry_path(subject, &rand);
    let Some((provider, revision)) = verify_provider_token(&state.config.ad_secret, subject, &path, &token) else {
        return ad_token_retry_page(&path);
    };
    let now = now_unix_f64();
    let policy = subject.pool().ad_bank_policy(&state.config);
    match record_completion(&state, subject, revision, provider, now, AdCompletion::Bank).await {
        Ok(Some(bank)) => {
            let next = (bank.watch_time <= policy.latest_watch_time_for_credit(now)
                && has_daily_capacity(&state.config, &bank)).then_some(path.as_str());
            ad_token_incremented_page(bank.watch_time - now, policy.credit_secs(), next)
        }
        Ok(None) => ad_token_retry_page(&path),
        Err(e) => {
            tracing::warn!("Could not credit ad bank for {:?}: {}", subject, e);
            ad_token_unavailable_page()
        }
    }
}

pub async fn ad_tokens_callback(
    State(state): State<AppState>,
    Path((user_id_str, rand, token)): Path<(String, String, String)>,
) -> Response {
    let Ok(user_id) = user_id_str.parse::<i64>() else {
        return ad_token_invalid_page();
    };
    ad_tokens_callback_generic(state, AdSubject::Plgb(user_id), rand, token).await
}

pub async fn t_ad_tokens_callback(
    State(state): State<AppState>,
    Path((bot_id, user_id, rand, token)): Path<(i64, i64, String, String)>,
) -> Response {
    if bot_id <= 0 || user_id <= 0 {
        return ad_token_invalid_page();
    }
    ad_tokens_callback_generic(state, AdSubject::Telethon { bot_id, user_id }, rand, token).await
}
