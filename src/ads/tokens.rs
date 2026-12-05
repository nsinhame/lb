//! Signed callbacks for provider ads.

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{constants::AD_TOKEN_TTL_SECS, mongo::ad_gating::AdSubject, time_utils::now_unix};

use super::providers::Provider;

type HmacSha256 = Hmac<Sha256>;

fn canonical(
    subject: AdSubject,
    context: &str,
    revision: i64,
    provider: Provider,
    expiry: u64,
) -> String {
    format!(
        "ad-provider:v1:{}:{}:{}:{revision}:{expiry}:{context}",
        subject.scope(),
        subject.user_id(),
        provider.key(),
    )
}

pub fn sign_provider_token(
    secret: &str,
    subject: AdSubject,
    context: &str,
    revision: i64,
    provider: Provider,
) -> String {
    let expiry = now_unix() + AD_TOKEN_TTL_SECS;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any size");
    mac.update(canonical(subject, context, revision, provider, expiry).as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    format!("ad.{}.{revision}.{expiry}-{signature}", provider.key())
}

pub fn verify_provider_token(
    secret: &str,
    subject: AdSubject,
    context: &str,
    token: &str,
) -> Option<(Provider, i64)> {
    let (provider, revision, signed) = split_provider_token(token)?;
    let (expiry, signature) = signed.split_once('-')?;
    let expiry = expiry.parse::<u64>().ok()?;
    if now_unix() > expiry {
        return None;
    }
    let signature = hex::decode(signature).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(canonical(subject, context, revision, provider, expiry).as_bytes());
    mac.verify_slice(&signature).ok()?;
    Some((provider, revision))
}

fn split_provider_token(token: &str) -> Option<(Provider, i64, &str)> {
    let (provider, token) = token.strip_prefix("ad.")?.split_once('.')?;
    let (revision, signed) = token.split_once('.')?;
    Some((Provider::parse(provider)?, revision.parse().ok()?, signed))
}

/// Recognize current and old callbacks so neither is forwarded to the CDN.
pub fn looks_like_ad_token(segment: &str) -> bool {
    let signed = split_provider_token(segment).map_or(segment, |(_, _, signed)| signed);
    signed.split_once('-').is_some_and(|(expiry, signature)| {
        !expiry.is_empty()
            && expiry.bytes().all(|b| b.is_ascii_digit())
            && signature.len() == 64
            && signature.bytes().all(|b| b.is_ascii_hexdigit())
    })
}
