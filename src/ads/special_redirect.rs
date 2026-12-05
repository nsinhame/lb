//! PLGB forced redirects to Telegram, optionally via one or two ads.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};

use crate::{
    mongo::{ad_bank::{record_completion, AdCompletion}, ad_gating::AdSubject},
    state::AppState,
    time_utils::now_unix_f64,
};

use super::{providers::{any_enabled, providers, tracked_ad}, tokens::verify_provider_token};

fn telegram(state: &AppState) -> Response {
    Redirect::to(&state.config.tg_redirect).into_response()
}

fn stage_path(subject: AdSubject, remaining: u8) -> String {
    format!("/ad-special/{}/{remaining}", subject.user_id())
}

async fn tracked_stage(state: &AppState, headers: &HeaderMap, subject: AdSubject, remaining: u8) -> Response {
    if remaining == 0 {
        return telegram(state);
    }
    let path = stage_path(subject, remaining);
    let action = if remaining == 1 { "you'll continue to Telegram" } else { "you'll continue to the next step" };
    tracked_ad(state, headers, subject, &path, |token| format!("{path}/{token}"), action)
        .await.unwrap_or_else(|| telegram(state))
}

pub async fn handle_special_redirect(state: &AppState, headers: &HeaderMap, special_type: &str, uid: Option<i64>) -> Response {
    let count = match special_type {
        "one_ad" => 1,
        "two_ad" => 2,
        _ => return telegram(state),
    };
    if !state.config.show_ads_plgb || !any_enabled(&state.config) {
        return telegram(state);
    }
    if let Some(uid) = uid {
        return tracked_stage(state, headers, AdSubject::Plgb(uid), count).await;
    }

    // Anonymous redirects have no durable identity to apply a per-user cap to.
    let mut destination = state.config.tg_redirect.clone();
    for _ in 0..count {
        let mut shortened = None;
        for provider in providers(&state.config, |_| true) {
            if let Some(url) = provider.shorten(state, &destination).await {
                shortened = Some(url);
                break;
            }
        }
        match shortened {
            Some(url) => destination = url,
            None => break,
        }
    }
    Redirect::to(&destination).into_response()
}

pub async fn special_ad_callback(
    State(state): State<AppState>,
    Path((uid, remaining, token)): Path<(i64, u8, String)>,
    headers: HeaderMap,
) -> Response {
    if !state.config.show_ads_plgb || !any_enabled(&state.config) || !(1..=2).contains(&remaining) {
        return telegram(&state);
    }
    let subject = AdSubject::Plgb(uid);
    let path = stage_path(subject, remaining);
    let Some((provider, revision)) = verify_provider_token(&state.config.ad_secret, subject, &path, &token) else {
        return telegram(&state);
    };
    match record_completion(&state, subject, revision, provider, now_unix_f64(), AdCompletion::ForcedRedirect).await {
        Ok(Some(_)) => tracked_stage(&state, &headers, subject, remaining - 1).await,
        Ok(None) => telegram(&state),
        Err(e) => {
            tracing::warn!("Could not record forced PLGB ad completion: {}", e);
            telegram(&state)
        }
    }
}
