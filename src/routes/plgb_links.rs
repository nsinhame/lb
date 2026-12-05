//! /dl and /watch route handlers (plgb pool): ad-callback detection, special
//! hash / referer / per-user ad gating, rate limiting, then serve/redirect.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde::Deserialize;
use serde_json::json;

use crate::ads::providers::{any_enabled, tracked_ad};
use crate::ads::special_redirect::handle_special_redirect;
use crate::ads::tokens::{looks_like_ad_token, verify_provider_token};
use crate::cdn_selection::get_best_cdn;
use crate::http_utils::redirect_to;
use crate::link_kind::LinkKind;
use crate::mongo::ad_bank::{record_completion, AdCompletion};
use crate::mongo::ad_gating::{file_user_id, should_show_ads, AdSubject};
use crate::proxy::stream_upstream;
use crate::rate_limiter::record_ip;
use crate::state::{AppState, CdnPool};
use crate::trusted_hosts::referer_blocked;
use crate::time_utils::now_unix_f64;

#[derive(Deserialize)]
pub struct HashFilePath {
    hash: String,
    filename: String,
}

/// Redirect the client to the best CDN's /dl endpoint.
async fn serve_dl(state: &AppState, hash: &str, filename: &str) -> Response {
    match get_best_cdn(state, CdnPool::Plgb).await {
        Some(cdn) => redirect_to(state, &format!("{}/dl/{}/{}", cdn, hash, filename)),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "No CDN online"})),
        )
            .into_response(),
    }
}

/// Stream the best CDN's /watch endpoint back to the client (rewriting HTML).
async fn serve_watch(state: &AppState, hash: &str, filename: &str, headers: HeaderMap) -> Response {
    match get_best_cdn(state, CdnPool::Plgb).await {
        Some(cdn) => {
            let upstream_url = format!("{}/watch/{}/{}", cdn, hash, filename);
            match stream_upstream(&state.http_client, &upstream_url, headers, hash, filename).await {
                Ok(resp) => resp,
                Err(status) => (status, Json(json!({"error": "upstream error"}))).into_response(),
            }
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "No CDN online"})),
        )
            .into_response(),
    }
}

/// Shared request pipeline for both /dl and /watch. `is_admin` is true for the
/// `/dl/a/...` and `/watch/a/...` bypass links, which skip all arolinks ad
/// gating (special-hash forced ad, referer blocking, per-user ad gate).
async fn handle_link(
    state: AppState,
    addr: SocketAddr,
    kind: LinkKind,
    hash: String,
    mut filename: String,
    headers: HeaderMap,
    is_admin: bool,
) -> Response {
    let ip = addr.ip().to_string();
    let ads_enabled = !is_admin && state.config.show_ads_plgb && any_enabled(&state.config);
    let uid = if ads_enabled { file_user_id(&state, &hash).await } else { None };
    let mut completed_ad = false;

    // A verified callback serves the clean CDN path without rechecking the
    // provider's referrer or showing another ad.
    if let Some(slash) = filename.find('/') {
        let seg = filename[..slash].to_string();
        if looks_like_ad_token(&seg) {
            let rest = filename[slash + 1..].to_string();
            if let Some(uid) = uid {
                let subject = AdSubject::Plgb(uid);
                let context = format!("/{}/{}/{}", kind.path(), hash, rest);
                if let Some((provider, revision)) = verify_provider_token(&state.config.ad_secret, subject, &context, &seg) {
                    if let Err(e) = record_completion(&state, subject, revision, provider, now_unix_f64(), AdCompletion::Link).await {
                        tracing::warn!("Could not record PLGB ad completion: {}", e);
                    }
                    completed_ad = true;
                }
            }
            filename = rest;
        }
    }

    // 1. Special hash → forced ad flow. Admin bypass links skip this.
    if !is_admin && !completed_ad {
        if let Some(stype) = state.special_hashes.get(&hash).map(|v| v.clone()) {
            return handle_special_redirect(&state, &headers, &stype, uid).await;
        }
    }

    // 2. Referer blocking. Admin bypass links skip this.
    if !is_admin && !completed_ad && referer_blocked(&state, &headers, &ip).await {
        return handle_special_redirect(&state, &headers, "one_ad", uid).await;
    }

    // 3. Per-user ad gate. Skipped when ads are disabled for plgb
    //    (LB_SHOW_ADS_PLGB), no provider is configured, or the link is an
    //    admin bypass link (/dl/a/..., /watch/a/...).
    if let Some(uid) = uid.filter(|_| !completed_ad) {
        if should_show_ads(&state, uid).await {
            let context = format!("/{}/{}/{}", kind.path(), hash, filename);
            let action = match kind {
                LinkKind::Dl => "your download will start",
                LinkKind::Watch => "your video will start playing",
            };
            if let Some(resp) = tracked_ad(
                &state, &headers, AdSubject::Plgb(uid), &context,
                |token| format!("/{}/{}/{token}/{}", kind.path(), hash, filename), action,
            ).await {
                return resp;
            }
        }
    }

    // 4. Rate limit (unchanged).
    if record_ip(&state, &ip, &hash) > state.config.max_requests_per_ip {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": "IP limit exceeded"})),
        )
            .into_response();
    }

    // 5. Serve the content.
    match kind {
        LinkKind::Dl => serve_dl(&state, &hash, &filename).await,
        LinkKind::Watch => serve_watch(&state, &hash, &filename, headers).await,
    }
}

pub async fn dl(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(HashFilePath { hash, filename }): Path<HashFilePath>,
    headers: HeaderMap,
) -> Response {
    handle_link(state, addr, LinkKind::Dl, hash, filename, headers, false).await
}

pub async fn watch(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(HashFilePath { hash, filename }): Path<HashFilePath>,
    headers: HeaderMap,
) -> Response {
    handle_link(state, addr, LinkKind::Watch, hash, filename, headers, false).await
}

/// Admin bypass variants: `/dl/a/:hash/*filename` and `/watch/a/:hash/*filename`.
pub async fn dl_admin(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(HashFilePath { hash, filename }): Path<HashFilePath>,
    headers: HeaderMap,
) -> Response {
    handle_link(state, addr, LinkKind::Dl, hash, filename, headers, true).await
}

pub async fn watch_admin(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(HashFilePath { hash, filename }): Path<HashFilePath>,
    headers: HeaderMap,
) -> Response {
    handle_link(state, addr, LinkKind::Watch, hash, filename, headers, true).await
}
