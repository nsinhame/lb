//! /ad-tokens pre-watch flow, scoped to a PLGB user or a Telethon bot/user pair.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;

use crate::ads::arolinks::{arolinks_shorten, public_base_url};
use crate::ads::pages::{
    ad_interstitial_page, ad_token_active_page, ad_token_ads_off_page, ad_token_incremented_page,
    ad_token_invalid_page, ad_token_unavailable_page,
};
use crate::ads::tokens::{sign_purchase_token, verify_purchase_token};
use crate::constants::{AD_TOKEN_TTL_SECS, ONE_DAY_SECS, TWELVE_HOURS_SECS};
use crate::http_utils::redirect_to;
use crate::mongo::ad_gating::{set_ad_watch_time, user_ad_watch_time, AdSubject};
use crate::state::AppState;
use crate::time_utils::{now_unix, now_unix_f64};

fn entry_path(subject: AdSubject, rand: &str) -> String {
    match subject {
        AdSubject::Plgb(user_id) => format!("/ad-tokens/{}/{}", user_id, rand),
        AdSubject::Telethon { bot_id, user_id } => format!("/t/ad-tokens/{}/{}/{}", bot_id, user_id, rand),
    }
}

async fn show_purchase_ad(state: &AppState, headers: &HeaderMap, subject: AdSubject, rand: &str) -> Response {
    let exp = now_unix() + AD_TOKEN_TTL_SECS;
    let token = sign_purchase_token(&state.config.ad_secret, &subject.scope(), subject.user_id(), exp);
    let callback_path = format!("{}/{}", entry_path(subject, rand), token);

    if let Some(api) = state.config.arolinks_api.as_ref() {
        if let Some(base) = public_base_url(headers) {
            let callback_abs = format!("{}{}", base, callback_path);
            if let Some(short) = arolinks_shorten(
                &state.http_client,
                api,
                &state.config.arolinks_endpoint,
                &callback_abs,
            )
            .await
            {
                return ad_interstitial_page(
                    &short,
                    "your ad-free time will be extended by 12 hours",
                );
            }
        }
    }
    tracing::warn!("Unable to build pre-watch ad for {:?}", subject);
    ad_token_unavailable_page()
}

async fn ad_tokens_entry_generic(state: AppState, subject: AdSubject, rand: String, headers: HeaderMap) -> Response {
    if !subject.pool().show_ads(&state) {
        return ad_token_ads_off_page();
    }
    let now = now_unix_f64();
    match user_ad_watch_time(&state, subject).await {
        // Banked more than a day ahead already → no ad, just inform the user.
        Some(Some(awt)) if awt - now > ONE_DAY_SECS => ad_token_active_page(awt - now),
        // Eligible (awt in the past, within a day, missing, or user not found) → show ad.
        Some(_) => show_purchase_ad(&state, &headers, subject, &rand).await,
        None => ad_token_unavailable_page(),
    }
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
    if !subject.pool().show_ads(&state) {
        return ad_token_ads_off_page();
    }
    if !verify_purchase_token(&state.config.ad_secret, &subject.scope(), subject.user_id(), &token) {
        // Stale / tampered → restart the flow so a fresh ad is watched.
        return redirect_to(&state, &entry_path(subject, &rand));
    }
    let now = now_unix_f64();
    match user_ad_watch_time(&state, subject).await {
        // Re-check the cap so a replayed callback can't push beyond ~1 day ahead.
        Some(Some(awt)) if awt - now > ONE_DAY_SECS => ad_token_active_page(awt - now),
        Some(existing) => {
            // Extend from whichever is later: the stored ad_watch_time or now. This
            // guarantees each ad adds usable time even if awt was in the past, so the
            // token can never get "stuck" behind the current time.
            let base = existing.unwrap_or(now).max(now);
            let new_awt = base + TWELVE_HOURS_SECS;
            if set_ad_watch_time(&state, subject, new_awt).await {
                ad_token_incremented_page(new_awt - now)
            } else {
                ad_token_unavailable_page()
            }
        }
        None => ad_token_unavailable_page(),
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
