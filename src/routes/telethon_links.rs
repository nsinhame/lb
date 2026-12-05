//! /t/dl and /t/wt route handlers (telethon-plgb pool): ad-callback token
//! detection, per-user ad gating, then redirect to the best CDN.
//!
//! Route is `*rest` (not a plain `:sig`) so an ad-callback token can be
//! squeezed in as `<token>/<sig>`, mirroring plgb's `*filename` trick.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;
use serde_json::json;

use crate::ads::providers::{any_enabled, tracked_ad};
use crate::ads::tokens::{looks_like_ad_token, verify_provider_token};
use crate::cdn_selection::get_best_cdn;
use crate::http_utils::redirect_to;
use crate::mongo::ad_bank::{record_completion, AdCompletion};
use crate::mongo::ad_gating_telethon::{telethon_ad_subject, telethon_should_show_ads};
use crate::state::{AppState, CdnPool};
use crate::time_utils::now_unix_f64;

#[derive(Deserialize)]
pub struct PayloadRestPath {
    payload: String,
    rest: String,
}

/// Shared request pipeline for both /t/dl and /t/wt. `is_admin` is true for
/// the `/t/dl/a/...` and `/t/wt/a/...` bypass links, which skip the arolinks
/// per-user ad gate.
async fn serve_telethon(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
    payload: &str,
    mut rest: String,
    is_admin: bool,
) -> Response {
    let subject = telethon_ad_subject(payload);
    let ads_enabled = !is_admin && state.config.show_ads_telethon && any_enabled(&state.config);
    let mut completed_ad = false;
    // 0. Ad callback: <token>/<sig> — a valid, unexpired token proves the user
    //    went through the ad flow, so record the watch time and redirect to
    //    the clean link when there is a cooldown. With no cooldown, serve this
    //    request without re-gating. An invalid/expired token-shaped segment is stripped
    //    so the request re-gates instead of leaking it into the CDN path.
    if let Some(slash) = rest.find('/') {
        let seg = rest[..slash].to_string();
        if looks_like_ad_token(&seg) {
            let sig = rest[slash + 1..].to_string();
            if let Some(subject) = subject.filter(|_| ads_enabled) {
                let context = format!("/t/{path}/{payload}/{sig}");
                if let Some((provider, revision)) = verify_provider_token(&state.config.ad_secret, subject, &context, &seg) {
                    let result = record_completion(state, subject, revision, provider, now_unix_f64(), AdCompletion::Link).await;
                    match result {
                        Ok(Some(_)) if state.config.ad_policy_telethon.interval_secs > 0.0 => {
                            return redirect_to(state, &context);
                        }
                        Err(e) => tracing::warn!("Could not record Telethon ad completion: {}", e),
                        _ => {}
                    }
                    completed_ad = true;
                }
            }
            rest = sig;
        }
    }
    let sig = rest;

    // 1. Per-user ad gate (independent LB_SHOW_ADS_TELETHON toggle from plgb's).
    //    Skipped for admin bypass links (/t/dl/a/..., /t/wt/a/...).
    if ads_enabled && !completed_ad {
        if let Some(subject) = subject {
            if telethon_should_show_ads(state, subject).await {
                let context = format!("/t/{path}/{payload}/{sig}");
                let action = if path == "dl" { "your download will start" } else { "your video will start playing" };
                if let Some(resp) = tracked_ad(
                    state, headers, subject, &context,
                    |token| format!("/t/{path}/{payload}/{token}/{sig}"), action,
                ).await {
                    return resp;
                }
            }
        }
    }

    // 2. Redirect to the best telethon-plgb CDN.
    match get_best_cdn(state, CdnPool::Telethon).await {
        Some(cdn) => redirect_to(state, &format!("{}/{}/{}/{}", cdn, path, payload, sig)),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "No CDN online"})),
        )
            .into_response(),
    }
}

pub async fn t_dl(
    State(state): State<AppState>,
    Path(PayloadRestPath { payload, rest }): Path<PayloadRestPath>,
    headers: HeaderMap,
) -> Response {
    serve_telethon(&state, &headers, "dl", &payload, rest, false).await
}

pub async fn t_wt(
    State(state): State<AppState>,
    Path(PayloadRestPath { payload, rest }): Path<PayloadRestPath>,
    headers: HeaderMap,
) -> Response {
    serve_telethon(&state, &headers, "wt", &payload, rest, false).await
}

/// Admin bypass variants: `/t/dl/a/:payload/*rest` and `/t/wt/a/:payload/*rest`.
pub async fn t_dl_admin(
    State(state): State<AppState>,
    Path(PayloadRestPath { payload, rest }): Path<PayloadRestPath>,
    headers: HeaderMap,
) -> Response {
    serve_telethon(&state, &headers, "dl", &payload, rest, true).await
}

pub async fn t_wt_admin(
    State(state): State<AppState>,
    Path(PayloadRestPath { payload, rest }): Path<PayloadRestPath>,
    headers: HeaderMap,
) -> Response {
    serve_telethon(&state, &headers, "wt", &payload, rest, true).await
}
