# loadbalancer

An async HTTP load balancer / reverse proxy written in Rust ([axum](https://github.com/tokio-rs/axum)), fronting two independent Telegram-file-streaming backends:

- **plgb** ([WebStreamer](plgb/)) — `/dl` and `/watch` links
- **telethon-plgb** ([tgfs](telethon-plgb/)) — `/t/dl` and `/t/wt` links

Each backend is treated as an independent "CDN pool": its own health-checked CDN registry, its own best-CDN selection, and (optionally) its own ad-monetization gating. The two pools share nothing except the process and the admin dashboard.

Both Python projects live in this repo only as reference implementations for the schemas/behaviour this load balancer talks to — they are git-ignored and not deployed by this project.

## Features

- **Load-balanced CDN routing** — picks the CDN with the lowest reported load (±1 tie-break, random), deduplicated by resolved IP so multi-hostname CDNs on the same box aren't double-counted.
- **Background health checks** — polls every registered CDN on a timer, auto-purges CDNs that fail health checks `fail_threshold` times in a row, and persists the registry in MongoDB so it survives restarts across instances.
- **Streaming reverse proxy for `/watch`** — buffers and rewrites the HTML watch page (video `src` injection) from the chosen plgb CDN; everything else (downloads, telethon links) is a plain redirect.
- **Ad monetization (optional)** — Arolinks and GPLinks use configurable eligibility, cooldowns, traffic split, and daily provider caps. PLGB special hashes can use `zero_ad`/`one_ad`/`two_ad` flows. Users can pre-watch ads to bank time, independently per bot in Telethon. Ad callbacks are HMAC-signed and expire after 1 hour.
- **Referer blocking & per-IP rate limiting** (plgb only).
- **Admin dashboard** at `/nitai` — live CDN status/load table for both pools, admin-key gated.
- **Per-pool master switches** — each pool's routes, poller and ad monetization can be independently disabled via env vars.

## Project structure

```
src/
  main.rs              composition root: config validation, state wiring, router, serve
  config.rs            env-driven Config
  constants.rs          ad-gating / token-TTL constants
  state.rs              AppState, CdnPool, CdnMeta, best-CDN cache
  link_kind.rs           shared /dl vs /watch discriminant
  time_utils.rs          now_unix / now_unix_f64
  lmdb_store.rs          LMDB CDN-registry CRUD (embedded, per-instance)
  cdn_selection.rs       best-CDN pick (load ±1, IP dedup, cached)
  rate_limiter.rs        per-IP sliding window
  trusted_hosts.rs       CDN host whitelist + referer blocking (plgb only)
  admin_auth.rs          x-admin-key check
  health_check.rs        CDN health probe
  poller.rs              background health-check loop, one per pool
  proxy.rs               /watch streaming reverse-proxy + HTML rewrite
  http_utils.rs          shared redirect-response helper
  mongo/                 MongoDB-backed special hashes, CDN persistence, ad gating
  ads/                   HMAC tokens, Arolinks calls, interstitial/message pages
  routes/                axum handlers, one file per route group
```

## Getting started

Requires Rust (see `Cargo.toml` for the edition) and, optionally, a MongoDB instance for CDN persistence / ad monetization.

```bash
cp .env.example .env   # create your own — see Configuration below
cargo run
```

The server binds `0.0.0.0:$PORT` (default `8000`) immediately on startup — before LMDB/MongoDB/pollers finish initializing — so health checks pass during slow cold starts.

### Docker

```bash
docker build -t loadbalancer .
docker run --rm -p 8000:8000 --env-file .env loadbalancer
```

## Configuration

All configuration is via environment variables (loaded from `.env` if present).

### Core (required)

| Variable | Description |
|---|---|
| `LB_ADMIN_KEY` | Required always. Value expected in the `x-admin-key` header for `/add_cdn*`, `/stats`, `/reload_special`. |
| `REDIRECT_TO` | Required only if the plgb pool is enabled (default). Telegram bot deep-link used as the final destination of special-hash / no-CDN-available flows. |

### Core (optional)

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8000` | HTTP listen port. |
| `LB_AD_SECRET` | falls back to `LB_ADMIN_KEY` | HMAC secret for signing ad-callback / purchase tokens. Set separately from the admin key in production. |
| `LB_POLL_INTERVAL` | `30` | Seconds between CDN health-check rounds (also the best-CDN cache TTL). `fail_threshold` = `ceil(300 / LB_POLL_INTERVAL)`. |
| `LB_MAX_REQUESTS_PER_IP` | `100` | Per-IP-per-hash request cap within `LB_TTL_SECONDS`. |
| `LB_TTL_SECONDS` | `18000` (5h) | Sliding window for the rate limiter. |
| `LB_REDIRECT_CODE` | `307` | HTTP status used for CDN redirects. |
| `LB_REFERER_WHITELIST` | *(empty)* | Comma-separated list of allowed referer hostnames (suffix-matched). CDN hostnames and loopback are always trusted. plgb only. |
| `IS_LEADER` | `1` | Set to `0` to disable this instance's CDN pollers (e.g. secondary replicas). Not needed on Koyeb's free tier (single instance). |

### Per-pool switches

| Variable | Default | Effect when off |
|---|---|---|
| `LB_ENABLE_PLGB` | on | Removes `/add_cdn`, `/dl/*`, `/watch/*`, skips the plgb poller and CDN loading entirely. |
| `LB_ENABLE_TELETHON` | on | Removes `/add_cdn_telethon`, `/t/dl/*`, `/t/wt/*`, `/t/ad-tokens/*`, skips the telethon poller and CDN loading entirely. |
| `LB_SHOW_ADS_PLGB` | on | Disables all PLGB ads. Special-hash and blocked-referer redirects still go straight to Telegram; `/ad-tokens` shows an "ads are off" page. |
| `LB_SHOW_ADS_TELETHON` | on | Disables Telethon ads on `/t/dl`, `/t/wt`, and `/t/ad-tokens`. |

Any of these accept `0`/`false`/`no`/`off` (case-insensitive) to disable; anything else, or unset, means on.

### Ad providers and daily limits

| Variable | Default | Meaning |
|---|---|---|
| `LB_ENABLE_AROLINKS` | `on` | Allow Arolinks when its token is configured. |
| `AROLINKS_API_TOKEN` | *(unset)* | Arolinks API token. |
| `LB_ENABLE_GPLINKS` | `off` | Allow GPLinks when its token is configured. |
| `GPLINKS_API_TOKEN` | *(unset)* | GPLinks API token. |
| `LB_AD_AROLINKS_PERCENT` | `50` | Target percentage (`1`–`100`) of new ads offered through Arolinks when both providers are available. GPLinks gets the remainder. |
| `LB_AD_DAILY_LIMIT_PER_PROVIDER` | `2` | Positive whole-number limit of completed ads per provider, per user, per UTC day. Telethon counts separately for each bot/user pair. |

Set API tokens as Koyeb secrets. The percentage is a weighted choice, not an exact daily allocation. A disabled, capped, or failing provider gives way to the other available provider. For example, after completing two Arolinks ads with the default cap, the next eligible ad uses GPLinks even if Arolinks is set to `100`. Once both providers reach the cap, regular links skip ads and the ad bank stops offering them. With only one provider enabled, its cap alone applies.

Only ads completed through a load-balancer callback count. Regular links, pre-watch ads, and PLGB forced redirects with a known owner share the same MongoDB counters. Anonymous PLGB forced redirects still use enabled providers but cannot apply a per-user cap. Counts reset at **00:00 UTC**; existing cooldowns, eligibility rules, and ad-bank capacity still apply.

### Per-pool ad thresholds

These settings apply when a regular download or watch link is opened. Set them independently in Koyeb and restart the load balancer. Unset variables keep the defaults; invalid values prevent startup and report the variable name.

| PLGB | Telethon | Default | Meaning |
|---|---|---:|---|
| `LB_AD_MIN_ACCOUNT_AGE_DAYS_PLGB` | `LB_AD_MIN_ACCOUNT_AGE_DAYS_TELETHON` | `30` | Minimum account age in days. |
| `LB_AD_MIN_LINKS_PLGB` | `LB_AD_MIN_LINKS_TELETHON` | `30` | Minimum generated links. Telethon counts links on the originating bot only. |
| `LB_AD_INTERVAL_HOURS_PLGB` | `LB_AD_INTERVAL_HOURS_TELETHON` | `36` | Hours before an eligible user is shown another ad. Telethon tracks this independently per bot. |

Use non-negative whole numbers. Set a minimum to `0` to skip that requirement, or the interval to `0` for no cooldown (banked ad-free time still applies). These settings do not change the Plus bypass or PLGB's special-hash and referer rules.

### Ad bank

Set these on the **Koyeb load balancer** and redeploy. The `/ad-tokens/` route uses PLGB settings and stores credit per user. The `/t/ad-tokens/` route uses Telethon settings and stores credit per bot/user pair.

| PLGB | Telethon | Default | Meaning |
|---|---|---:|---|
| `LB_AD_BANK_MAX_ADS_PLGB` | `LB_AD_BANK_MAX_ADS_TELETHON` | `2` | Number of ads a user can bank back-to-back from an empty balance. |
| `LB_AD_BANK_HOURS_PER_AD_PLGB` | `LB_AD_BANK_HOURS_PER_AD_TELETHON` | `12` | Hours credited per completed ad. |

These replace the unsuffixed `LB_AD_BANK_MAX_ADS` and `LB_AD_BANK_HOURS_PER_AD` settings. If you set custom values before, copy them to the appropriate per-pool variables.

Both values must be positive whole numbers. The bank holds at most `MAX_ADS × HOURS_PER_AD` hours (24 by default). Another ad is offered only when a full credit fits. If you lower the cap, existing credit isn't removed; users can bank more once it has counted down far enough. Refreshing or reusing a callback won't add credit again. The banked time is separate from the normal download/watch cooldown.

In either bot, users can send `/adtokens`. Deploy the updated TGFS bot with `PUBLIC_URL` set to the load balancer's Telethon base, for example `https://lb.example.com/t`, so the command opens the bank for that bot.

### CDN seeding

| Variable | Description |
|---|---|
| `LB_CDN_URLS` | Comma-separated plgb CDN base URLs to register on startup (in addition to whatever MongoDB has persisted). |
| `LB_CDN_URLS_TELETHON` | Same, for the telethon-plgb pool. |

CDNs can also be registered live via `POST /add_cdn` / `POST /add_cdn_telethon` (see below).

### MongoDB — dedicated load balancer database

Set `LB_MONGO_URI` to the new MongoDB connection string. The load balancer uses the database named in that URI, or `loadbalancer` if none is named. Both CDN registries and ad-watch timers live there. Without it, CDN state is local and per-user ad timers are disabled; the load balancer does not write to PLGB as a fallback.

On the **first Koyeb restart**, keep the existing PLGB MongoDB env vars set. Before serving traffic, the load balancer copies both CDN registries and existing PLGB ad-watch timers into the new database. It records completion only after a successful copy. An interrupted startup retries without overwriting destination records, and later restarts skip the import. The source is not modified. Start with one instance for the initial import, and make sure it has time to finish before the startup health check times out.

### MongoDB — PLGB source data

The load balancer still reads PLGB's own file ownership, special-hash settings, and user eligibility from PLGB MongoDB. This keeps changes from the PLGB bot live without copying its file or user records.

| Variable | Default | Description |
|---|---|---|
| `MONGO_URL` | — | PLGB connection string, used read-only for migration and live PLGB metadata. |
| `MONGO_DB_NAME` | — | Required if `MONGO_URL` is set. |
| `MONGO_DB_COLLECTION_NAME_PLGB` | — | Required if `MONGO_URL` is set. plgb's "file" collection — also holds `special_type` and each file's owner `user_id`. |
| `MONGO_USERS_COLLECTION_NAME_PLGB` | `users` | Collection holding `id`, `Plan`, and `join_date`. The old `ad_watch_time` is read only during migration. |

### MongoDB — telethon-plgb ad gating (optional, independent deployment)

Unset `LB_MONGO_TELETHON_URI` disables telethon-plgb ad gating (pure load balancing still works).

| Variable | Default | Description |
|---|---|---|
| `LB_MONGO_TELETHON_URI` | — | telethon-plgb's own primary MongoDB URI (same value as its `MONGODB_URI`). |
| `LB_MONGO_TELETHON_DBNAME` | `TGFS` | Database name (matches telethon-plgb's own default). |
| `LB_MONGO_TELETHON_INDEX_URI`, `LB_MONGO_TELETHON_INDEX_URI1`, `LB_MONGO_TELETHON_INDEX_URI2`, ... | — | Optional sharded `user_files` connections — copy telethon-plgb's own `MONGODB_INDEX_URI[N]` values verbatim. Falls back to a single shard on the primary connection if unset. |

Telethon ad timers and pre-watch credit are independent for each **bot/user pair**. Telethon uses its own account-age and per-bot link thresholds. Existing Telethon-wide timers are not imported because they have no bot ID. Existing download/watch links without a bot ID still work, but skip per-bot ads.

Deploy the updated Telethon code as well as the load balancer so newly generated links include the bot ID. The local `telethon-plgb` checkout is ignored by this repository; for a separate, unmodified Telethon checkout, run `git apply` with the absolute path to [telethon-bot-ads.patch](patches/telethon-bot-ads.patch) from its root before deploying.

## API routes

Always registered:

| Method | Path | Description |
|---|---|---|
| GET | `/health` | Liveness probe (`ok`). |
| GET | `/nitai` | Admin dashboard (pass `?key=<LB_ADMIN_KEY>`). |
| GET | `/stats` | Admin-only JSON snapshot of both pools' CDN registries. Requires `x-admin-key`. |
| POST | `/reload_special` | Admin-only: re-sync special hashes from MongoDB. Requires `x-admin-key`. |
| GET | `/ad-tokens/:user_id/:rand` | plgb "pre-watch an ad" entry point. |
| GET | `/ad-tokens/:user_id/:rand/:token` | plgb ad-watch callback. |

Registered when `LB_ENABLE_PLGB` (default):

| Method | Path | Description |
|---|---|---|
| POST | `/add_cdn` | Admin-only: register plgb CDN URL(s). Body `{"urls": ["https://..."]}`. Requires `x-admin-key`. |
| GET | `/dl/:hash/*filename` | Download link — redirects to the best plgb CDN (after ad/rate-limit/referer gating). |
| GET | `/watch/:hash/*filename` | Streaming watch link — proxied + HTML-rewritten from the best plgb CDN. |
| GET | `/dl/a/:hash/*filename` | Admin bypass download link — same as `/dl/...` but skips all arolinks ad gating. |
| GET | `/watch/a/:hash/*filename` | Admin bypass watch link — same as `/watch/...` but skips all arolinks ad gating. |

Registered when `LB_ENABLE_TELETHON` (default):

| Method | Path | Description |
|---|---|---|
| POST | `/add_cdn_telethon` | Admin-only: register telethon-plgb CDN URL(s). Same body/auth as `/add_cdn`. |
| GET | `/t/dl/:payload/*rest` | Download link — redirects to the best telethon-plgb CDN. |
| GET | `/t/wt/:payload/*rest` | Inline-watch link — redirects to the best telethon-plgb CDN. |
| GET | `/t/dl/a/:payload/*rest` | Admin bypass download link — same as `/t/dl/...` but skips the arolinks ad gate. |
| GET | `/t/wt/a/:payload/*rest` | Admin bypass watch link — same as `/t/wt/...` but skips the arolinks ad gate. |
| GET | `/t/ad-tokens/:bot_id/:user_id/:rand` | Telethon "pre-watch an ad" entry point for one bot. |
| GET | `/t/ad-tokens/:bot_id/:user_id/:rand/:token` | Telethon ad-watch callback for that bot. |

## Deploying on Koyeb (free tier)

This repo's `Dockerfile` is a two-stage build (compiles with `cargo build --release`, then ships a slim `debian:bookworm-slim` runtime image) — point Koyeb at this repo/Dockerfile directly.

Notes specific to the free tier:

- The free tier runs a **single instance** with **ephemeral storage** — the embedded LMDB registry (`cdn.lmdb/`) does not persist across redeploys/restarts. Set `LB_MONGO_URI` as a secret so CDN registrations and ad-watch timers survive restarts. On boot the LB reloads Mongo-persisted CDNs into LMDB before re-polling them.
- Leave `IS_LEADER` unset (defaults to on) — it exists for disabling the poller on secondary replicas, which the free tier doesn't have.
- Koyeb sets `PORT` automatically; the app already binds to it (defaulting to `8000` if unset).
- Set the Koyeb health-check path to `/health`.
- Set `LB_ADMIN_KEY` (and ideally a separate `LB_AD_SECRET`) as encrypted/secret env vars, not plain ones.
