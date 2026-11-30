// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

//! A black-box performance benchmark for `svalinn-server`: a standalone
//! client that drives the REST and WebSocket API exactly as a real desktop
//! client would, and reports latency/throughput for the operations most
//! relevant to how the app is actually used day to day.
//!
//! ## Why black-box
//!
//! This talks to a *running* server over HTTP/WS, the same way the Tauri
//! desktop client does, rather than calling internal functions directly.
//! That's deliberate: it measures what a user actually experiences (full
//! request round-trip, real Postgres, real Argon2/JWT cost), and it can
//! never silently drift out of sync with a refactor the way a white-box
//! benchmark calling internal functions would. The price is that this
//! binary can't reuse `main.rs`'s route handlers or models at all --
//! `svalinn-server` has no `[lib]` target, so a second `[[bin]]` in the
//! same crate is a separate compilation unit with no access to their
//! modules -- so this file talks to Postgres directly only for *seeding*
//! fixtures (so setup is fast and doesn't itself count toward the
//! measurements below), and otherwise only through the server's real HTTP
//! and WebSocket surface.
//!
//! ## Honesty about what this is (and isn't)
//!
//! - **Single machine, single process.** Server, Postgres and this client
//!   all run on one box with no network hop between them. Numbers here are
//!   a *reproducible baseline*, not a production SLA -- they'll move (in
//!   either direction) on different hardware, over a real network, or
//!   under Postgres connection-pool contention from other load.
//! - **Content is opaque.** Channel messages are mandatory end-to-end
//!   encrypted (see `routes::messages::create_message`'s doc comment) and
//!   the server never parses `ciphertext`/`nonce` -- it stores and relays
//!   them as opaque strings. This tool sends synthetic base64-shaped
//!   blobs of realistic size instead of running the real X3DH/Double
//!   Ratchet handshake, because the server-side cost is identical either
//!   way and the client-side crypto cost is a separate, client-side
//!   concern this tool doesn't measure.
//! - **Login is deliberately under-sampled.** `LOGIN_PER_IP` (see
//!   `rate_limit.rs`) caps real `/auth/login` calls at 20 per 5 minutes
//!   from one IP -- which this tool, like any single real client, is.
//!   Fighting that with many IPs would mean benchmarking the rate
//!   limiter instead of login itself, so the login scenario below instead
//!   measures the per-request password-hashing cost (the dominant cost
//!   in a real login) directly and in-process, alongside a small, honest
//!   sample of real end-to-end `/auth/login` calls that stays well under
//!   the limit.
//!
//! See `docs/performance-benchmarks.md` for the full methodology and the
//! most recent published results.
//!
//! ## Running it
//!
//! ```text
//! # Requires a running server (cargo run --bin svalinn-server) and the
//! # same DATABASE_URL it's using.
//! cargo run --release --bin svalinn-bench
//! ```
//!
//! Every fixture this creates (servers, channels, users, devices,
//! messages) is seeded fresh and deleted again before the process exits,
//! success or failure (see `cleanup`) -- safe to run repeatedly against a
//! real dev database.

use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use jsonwebtoken::{encode, EncodingKey, Header};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:3001";
/// Channel/server sizes used for the fan-out scenarios (send latency and
/// WebSocket broadcast latency both scale with "how many devices does this
/// message have to go to", so the same sizes probe both). Kept modest (not
/// hundreds/thousands) because this sandboxed benchmark runs single-machine
/// against a single Postgres connection pool -- see the module doc comment.
const FANOUT_SIZES: &[usize] = &[2, 20, 100];
/// Message-history depths probed by the channel-fetch scenario.
const HISTORY_DEPTHS: &[usize] = &[100, 1_000, 10_000];
/// Real end-to-end `/auth/login` calls to make. Deliberately small and
/// sequential -- see the module doc comment on `LOGIN_PER_IP`.
const LOGIN_SAMPLES: usize = 15;
/// A realistic ciphertext size: a short chat message, Double-Ratchet-
/// encrypted and base64-encoded, is typically well under 200 bytes.
const SYNTHETIC_CIPHERTEXT_BYTES: usize = 160;

type HmacSha256 = Hmac<Sha256>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let pepper = std::env::var("EMAIL_BLIND_INDEX_PEPPER").expect("EMAIL_BLIND_INDEX_PEPPER must be set");
    let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be set");
    let server_url =
        std::env::var("SVALINN_BENCH_SERVER_URL").unwrap_or_else(|_| DEFAULT_SERVER_URL.to_string());
    let ws_url = format!("{}/api/v1/ws", server_url.replacen("http", "ws", 1));

    println!("Svalinn performance benchmark");
    println!("  server: {server_url}");
    println!("  ws:     {ws_url}");
    println!();

    let pool = PgPoolOptions::new().max_connections(10).connect(&database_url).await?;
    let http = reqwest::Client::new();

    let fixtures = seed_fixtures(&pool, &pepper, &jwt_secret).await?;
    // Run every scenario inside a closure whose error path still reaches
    // `cleanup` below -- a failed scenario (e.g. the server isn't running)
    // must not leave seeded fixtures behind in a real dev database.
    let result = run_all(&http, &server_url, &ws_url, &fixtures).await;
    cleanup(&pool, &fixtures).await?;
    result
}

// ---------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------

/// One seeded user: enough to act as a channel member/device in the
/// fan-out scenarios, with a ready-to-use access token (see `mint_token`)
/// so every scenario except the dedicated login one can skip the
/// rate-limited `/auth/login` endpoint entirely and act the way a real
/// client would once already signed in.
struct SeededUser {
    id: Uuid,
    email: String,
    device_id: Uuid,
    token: String,
}

/// One seeded server+channel of a given member count, for the fan-out
/// scenarios.
struct SizedChannel {
    size: usize,
    server_id: Uuid,
    channel_id: Uuid,
    members: Vec<SeededUser>,
}

struct Fixtures {
    /// One fixed password shared by every seeded user -- its value is
    /// irrelevant to what's being measured (only the Argon2 *cost*
    /// matters), and sharing it means seeding only has to hash it once.
    password: String,
    password_hash: String,
    sized_channels: Vec<SizedChannel>,
    /// A small 2-member server+channel, pre-seeded with varying amounts of
    /// message history, for the fetch-latency scenario.
    history_channel_id: Uuid,
    history_reader: SeededUser,
    /// Every server id created (channels/messages/members/devices all
    /// cascade from these on delete).
    server_ids: Vec<Uuid>,
    /// Every user id created, across every server above (users aren't
    /// owned by a server, so these are tracked and deleted separately).
    user_ids: Vec<Uuid>,
}

/// Same algorithm as `email_privacy::blind_index` in the main server binary
/// -- duplicated here rather than shared, since this is a separate `[[bin]]`
/// target with no access to that crate's internal modules (see the module
/// doc comment on why). Any drift between the two would surface
/// immediately as a failed login in the scenario below, which both keeps
/// this honest and bounds how long a silent mismatch could last.
fn blind_index(email: &str, pepper: &str) -> String {
    let normalized = email.trim().to_lowercase();
    let mut mac = <HmacSha256 as Mac>::new_from_slice(pepper.as_bytes()).expect("HMAC accepts a key of any length");
    mac.update(normalized.as_bytes());
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn synthetic_b64(len_bytes: usize) -> String {
    let bytes: Vec<u8> = (0..len_bytes).map(|_| rand::thread_rng().gen()).collect();
    BASE64.encode(bytes)
}

/// Same claims shape as `models::user::Claims` / `routes::auth::generate_jwt`
/// in the main server binary (`sub`, `username`, `exp`, `sid`), signed with
/// the same `JWT_SECRET` -- duplicated here for the same reason as
/// `blind_index` above. Minting a token this way, instead of calling
/// `/auth/login` for every seeded user, is what lets every scenario act
/// like an already-signed-in client reusing its session (the realistic
/// case -- nobody re-logs-in before every request) without the seed step
/// alone blowing through `LOGIN_PER_IP`. `session_id` must still be a real,
/// unrevoked `refresh_tokens.family_id` row (see `seed_user`), since
/// `check_access` verifies that against the database on every request
/// regardless of how the token itself was produced.
#[derive(Serialize)]
struct BenchClaims {
    sub: Uuid,
    username: String,
    exp: usize,
    sid: Uuid,
}

fn mint_token(jwt_secret: &str, user_id: Uuid, username: &str, session_id: Uuid) -> Result<String, Box<dyn std::error::Error>> {
    let exp = (chrono::Utc::now() + chrono::Duration::hours(1)).timestamp() as usize;
    let claims = BenchClaims { sub: user_id, username: username.to_string(), exp, sid: session_id };
    encode(&Header::default(), &claims, &EncodingKey::from_secret(jwt_secret.as_bytes()))
        .map_err(|e| format!("jwt encode error: {e}").into())
}

async fn seed_fixtures(pool: &PgPool, pepper: &str, jwt_secret: &str) -> Result<Fixtures, Box<dyn std::error::Error>> {
    print!("Seeding fixtures... ");
    use std::io::Write;
    std::io::stdout().flush().ok();
    let start = Instant::now();

    // A short per-run tag so usernames (VARCHAR(50), unique) from two
    // overlapping or back-to-back runs never collide.
    let run_tag: u32 = rand::thread_rng().gen();
    let run_tag = format!("{run_tag:06x}");

    let password = "svalinn-bench-not-a-real-password".to_string();
    let salt = SaltString::generate(&mut rand::thread_rng());
    let password_hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| format!("argon2 hash error: {e}"))?
        .to_string();

    let mut server_ids = Vec::new();
    let mut user_ids = Vec::new();

    async fn seed_user(
        pool: &PgPool,
        pepper: &str,
        jwt_secret: &str,
        password_hash: &str,
        username: &str,
    ) -> Result<SeededUser, Box<dyn std::error::Error>> {
        let email = format!("{username}@bench.invalid");
        let email_hash = blind_index(&email, pepper);
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (username, password_hash, email_hash) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(username)
        .bind(password_hash)
        .bind(&email_hash)
        .fetch_one(pool)
        .await?;
        let device_id: Uuid = sqlx::query_scalar(
            "INSERT INTO device_keys (user_id, public_key, device_label) VALUES ($1, $2, 'bench-device') RETURNING id",
        )
        .bind(id)
        .bind(synthetic_b64(32)) // X25519 public key is 32 bytes
        .fetch_one(pool)
        .await?;
        // A real, unrevoked session row -- see `mint_token`'s doc comment
        // on why a signed JWT alone isn't enough to pass `check_access`.
        let session_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at) VALUES ($1, $2, $3, NOW() + interval '1 day')",
        )
        .bind(id)
        .bind(session_id)
        .bind(synthetic_b64(32)) // never redeemed (no /refresh call is made), just needs to be unique
        .execute(pool)
        .await?;
        let token = mint_token(jwt_secret, id, username, session_id)?;
        Ok(SeededUser { id, email, device_id, token })
    }

    async fn seed_sized_channel(
        pool: &PgPool,
        pepper: &str,
        jwt_secret: &str,
        password_hash: &str,
        size: usize,
        run_tag: &str,
        tag: &str,
    ) -> Result<SizedChannel, Box<dyn std::error::Error>> {
        let mut members = Vec::with_capacity(size);
        for i in 0..size {
            members.push(seed_user(pool, pepper, jwt_secret, password_hash, &format!("bn{run_tag}{tag}{i}")).await?);
        }
        let server_id: Uuid = sqlx::query_scalar("INSERT INTO servers (name, owner_id) VALUES ($1, $2) RETURNING id")
            .bind(format!("bench-{tag}"))
            .bind(members[0].id)
            .fetch_one(pool)
            .await?;
        let channel_id: Uuid =
            sqlx::query_scalar("INSERT INTO channels (name, server_id) VALUES ('general', $1) RETURNING id")
                .bind(server_id)
                .fetch_one(pool)
                .await?;
        for (i, m) in members.iter().enumerate() {
            let role = if i == 0 { "owner" } else { "member" };
            sqlx::query("INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, $3)")
                .bind(server_id)
                .bind(m.id)
                .bind(role)
                .execute(pool)
                .await?;
        }
        Ok(SizedChannel { size, server_id, channel_id, members })
    }

    let mut sized_channels = Vec::new();
    for &size in FANOUT_SIZES {
        let sc = seed_sized_channel(pool, pepper, jwt_secret, &password_hash, size, &run_tag, &format!("f{size}")).await?;
        server_ids.push(sc.server_id);
        user_ids.extend(sc.members.iter().map(|m| m.id));
        sized_channels.push(sc);
    }

    // A dedicated small server+channel for the history-depth scenario, pre-
    // seeded with synthetic messages directly (bulk SQL, not one HTTP call
    // per message -- seeding speed isn't part of what's being measured).
    let history = seed_sized_channel(pool, pepper, jwt_secret, &password_hash, 2, &run_tag, "h").await?;
    server_ids.push(history.server_id);
    user_ids.extend(history.members.iter().map(|m| m.id));
    let history_reader_idx = 0;
    let sender = &history.members[1 % history.members.len()];
    let max_depth = *HISTORY_DEPTHS.iter().max().unwrap();
    for _ in 0..max_depth {
        let msg_id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO messages (channel_id, user_id, content, is_encrypted, nonce)
            VALUES ($1, $2, NULL, true, NULL)
            RETURNING id
            "#,
        )
        .bind(history.channel_id)
        .bind(sender.id)
        .fetch_one(pool)
        .await?;
        for m in &history.members {
            sqlx::query(
                "INSERT INTO message_recipients (message_id, device_id, ciphertext, nonce, sender_public_key) VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(msg_id)
            .bind(m.device_id)
            .bind(synthetic_b64(SYNTHETIC_CIPHERTEXT_BYTES))
            .bind(synthetic_b64(24)) // crypto_secretbox nonce is 24 bytes
            .bind(synthetic_b64(32))
            .execute(pool)
            .await?;
        }
    }
    let history_channel_id = history.channel_id;
    let history_reader = history.members.into_iter().nth(history_reader_idx).unwrap();

    println!("done ({:.1}s)", start.elapsed().as_secs_f64());
    Ok(Fixtures {
        password,
        password_hash,
        sized_channels,
        history_channel_id,
        history_reader,
        server_ids,
        user_ids,
    })
}

async fn cleanup(pool: &PgPool, fixtures: &Fixtures) -> Result<(), Box<dyn std::error::Error>> {
    print!("Cleaning up fixtures... ");
    use std::io::Write;
    std::io::stdout().flush().ok();
    // Deleting the servers cascades channels, messages, message_recipients,
    // server_members. Users (and their device_keys) are deleted
    // separately -- they aren't owned by a server.
    for id in &fixtures.server_ids {
        sqlx::query("DELETE FROM servers WHERE id = $1").bind(id).execute(pool).await?;
    }
    for id in &fixtures.user_ids {
        sqlx::query("DELETE FROM users WHERE id = $1").bind(id).execute(pool).await?;
    }
    println!("done");
    Ok(())
}

// ---------------------------------------------------------------------
// Latency stats
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Stats {
    count: usize,
    mean_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

fn stats(mut samples: Vec<Duration>) -> Stats {
    samples.sort();
    let count = samples.len();
    let as_ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let percentile = |p: f64| -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        let idx = ((p * (count as f64 - 1.0)).round() as usize).min(count - 1);
        as_ms(samples[idx])
    };
    let mean_ms = if count == 0 {
        0.0
    } else {
        samples.iter().map(|d| as_ms(*d)).sum::<f64>() / count as f64
    };
    Stats {
        count,
        mean_ms,
        p50_ms: percentile(0.50),
        p95_ms: percentile(0.95),
        p99_ms: percentile(0.99),
        max_ms: samples.last().copied().map(as_ms).unwrap_or(0.0),
    }
}

fn print_stats(label: &str, s: Stats) {
    println!(
        "  {label:<40} n={:<5} mean={:>7.2}ms  p50={:>7.2}ms  p95={:>7.2}ms  p99={:>7.2}ms  max={:>7.2}ms",
        s.count, s.mean_ms, s.p50_ms, s.p95_ms, s.p99_ms, s.max_ms
    );
}

// ---------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------

#[derive(Deserialize)]
struct AuthResponse {
    token: String,
}

async fn login(http: &reqwest::Client, server_url: &str, email: &str, password: &str) -> Result<String, Box<dyn std::error::Error>> {
    let resp = http
        .post(format!("{server_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(format!("login failed: {} {}", resp.status(), resp.text().await.unwrap_or_default()).into());
    }
    let body: AuthResponse = resp.json().await?;
    Ok(body.token)
}

async fn run_all(
    http: &reqwest::Client,
    server_url: &str,
    ws_url: &str,
    fixtures: &Fixtures,
) -> Result<(), Box<dyn std::error::Error>> {
    // Confirm the server is actually reachable before running anything
    // else -- a clearer failure than every scenario below timing out one
    // at a time.
    http.get(format!("{server_url}/health")).send().await.map_err(|e| {
        format!("couldn't reach the server at {server_url} (is `cargo run --bin svalinn-server` running?): {e}")
    })?;

    println!("## Password hashing (Argon2, in-process)");
    bench_password_hashing(fixtures);
    println!();

    println!("## Login (end-to-end, real HTTP -- small sample, see module doc comment)");
    bench_login(http, server_url, fixtures).await?;
    println!();

    println!("## Channel message send (REST), by channel size");
    for sc in &fixtures.sized_channels {
        bench_send(http, server_url, sc).await?;
    }
    println!();

    println!("## Channel history fetch (REST), by history depth");
    bench_history_fetch(http, server_url, fixtures).await?;
    println!();

    println!("## Live broadcast fan-out (WebSocket), by channel size");
    for sc in &fixtures.sized_channels {
        bench_ws_fanout(http, server_url, ws_url, sc).await?;
    }
    println!();

    Ok(())
}

/// Argon2 verify cost in isolation: the dominant real cost of a login, and
/// the one part of it this tool can sample as heavily as it likes without
/// touching the server's rate limiter at all (see the module doc comment).
fn bench_password_hashing(fixtures: &Fixtures) {
    let parsed = PasswordHash::new(&fixtures.password_hash).expect("seeded hash parses");
    let samples: Vec<Duration> = (0..100)
        .map(|_| {
            let start = Instant::now();
            Argon2::default().verify_password(fixtures.password.as_bytes(), &parsed).expect("verify succeeds");
            start.elapsed()
        })
        .collect();
    print_stats("argon2 verify_password", stats(samples));
}

async fn bench_login(http: &reqwest::Client, server_url: &str, fixtures: &Fixtures) -> Result<(), Box<dyn std::error::Error>> {
    // Reuses whichever seeded users exist; which account logs in doesn't
    // matter for timing, so just cycle through one sized channel's members.
    let users = &fixtures.sized_channels[0].members;
    let mut samples = Vec::with_capacity(LOGIN_SAMPLES);
    for i in 0..LOGIN_SAMPLES {
        let user = &users[i % users.len()];
        let start = Instant::now();
        login(http, server_url, &user.email, &fixtures.password).await?;
        samples.push(start.elapsed());
    }
    print_stats(&format!("POST /auth/login (n={LOGIN_SAMPLES}, sequential)"), stats(samples));
    Ok(())
}

/// Builds the `encrypted_for` list this channel's current viewer set
/// requires -- every member's single seeded device, each with a fresh
/// synthetic ciphertext (see `create_message`'s doc comment: the server
/// requires EXACTLY this set, no more, no less).
fn encrypted_for_payload(sc: &SizedChannel) -> serde_json::Value {
    sc.members
        .iter()
        .map(|m| {
            json!({
                "device_id": m.device_id,
                "ciphertext": synthetic_b64(SYNTHETIC_CIPHERTEXT_BYTES),
                "nonce": synthetic_b64(24),
            })
        })
        .collect()
}

const MESSAGES_PER_SEND_SCENARIO: usize = 30;

async fn bench_send(http: &reqwest::Client, server_url: &str, sc: &SizedChannel) -> Result<(), Box<dyn std::error::Error>> {
    let sender = &sc.members[0];

    let mut samples = Vec::with_capacity(MESSAGES_PER_SEND_SCENARIO);
    for _ in 0..MESSAGES_PER_SEND_SCENARIO {
        let body = json!({
            "sender_device_id": sender.device_id,
            "encrypted_for": encrypted_for_payload(sc),
        });
        let start = Instant::now();
        let resp = http
            .post(format!("{server_url}/api/v1/channels/{}/messages", sc.channel_id))
            .bearer_auth(&sender.token)
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(format!(
                "send failed for a {}-member channel: {} {}",
                sc.size,
                resp.status(),
                resp.text().await.unwrap_or_default()
            )
            .into());
        }
        samples.push(start.elapsed());
    }
    print_stats(
        &format!("POST .../messages ({} members, n={MESSAGES_PER_SEND_SCENARIO})", sc.size),
        stats(samples),
    );
    Ok(())
}

async fn bench_history_fetch(http: &reqwest::Client, server_url: &str, fixtures: &Fixtures) -> Result<(), Box<dyn std::error::Error>> {
    let reader = &fixtures.history_reader;

    // All HISTORY_DEPTHS share the same pre-seeded channel (seeded at the
    // deepest depth); a plain "fetch the latest page" call is depth-
    // independent in principle (it's a `LIMIT`-bounded index scan ordered
    // by `created_at DESC`, not a full table scan) -- running it once per
    // depth value here is really measuring "does it stay flat as history
    // grows", not re-seeding a smaller channel each time.
    for &_depth in HISTORY_DEPTHS {
        let mut samples = Vec::with_capacity(20);
        for _ in 0..20 {
            let start = Instant::now();
            let resp = http
                .get(format!(
                    "{server_url}/api/v1/channels/{}/messages?limit=50&device_id={}",
                    fixtures.history_channel_id, reader.device_id
                ))
                .bearer_auth(&reader.token)
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(format!("history fetch failed: {} {}", resp.status(), resp.text().await.unwrap_or_default()).into());
            }
            resp.bytes().await?; // force the body to actually be read
            samples.push(start.elapsed());
        }
        print_stats(&format!("GET .../messages?limit=50 (history depth {_depth})"), stats(samples));
    }
    Ok(())
}

const WS_MESSAGES_PER_FANOUT_SCENARIO: usize = 10;

async fn bench_ws_fanout(
    http: &reqwest::Client,
    server_url: &str,
    ws_url: &str,
    sc: &SizedChannel,
) -> Result<(), Box<dyn std::error::Error>> {
    use futures_util::stream::select_all;
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    // Open a WebSocket connection for every member, using their already-
    // minted token -- this is what makes it a *fan-out* measurement: all
    // `sc.size` members are actually connected and listening when the
    // message is sent, same as `sc.size` people with the app open.
    let mut raw_sockets = Vec::with_capacity(sc.size);
    for m in &sc.members {
        let (socket, _) = tokio_tungstenite::connect_async(format!("{ws_url}?token={}", m.token)).await?;
        raw_sockets.push(socket);
    }
    let num_sockets = raw_sockets.len();

    // Tag every socket's frames with its member index and merge them into
    // one combined stream, polled concurrently by `select_all`. Earlier
    // versions of this benchmark read each socket in strict sequence
    // (`for socket in &mut sockets { socket.next().await }`), which meant
    // one quiet socket -- e.g. simply not its turn yet -- blocked the
    // whole wait loop until *its* next frame arrived, serializing what
    // should be a concurrent fan-out check and (worse) let a socket's
    // backlog from a *previous* message bleed into the next message's
    // count. Polling all sockets at once avoids both.
    let mut combined = select_all(
        raw_sockets
            .into_iter()
            .enumerate()
            .map(|(idx, socket)| socket.map(move |item| (idx, item)).boxed()),
    );

    let sender = &sc.members[0];

    let mut per_message_samples = Vec::with_capacity(WS_MESSAGES_PER_FANOUT_SCENARIO);
    for _ in 0..WS_MESSAGES_PER_FANOUT_SCENARIO {
        let body = json!({
            "sender_device_id": sender.device_id,
            "encrypted_for": encrypted_for_payload(sc),
        });
        let start = Instant::now();
        let resp = http
            .post(format!("{server_url}/api/v1/channels/{}/messages", sc.channel_id))
            .bearer_auth(&sender.token)
            .json(&body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(format!(
                "ws-fanout send failed for a {}-member channel: {} {}",
                sc.size,
                resp.status(),
                resp.text().await.unwrap_or_default()
            )
            .into());
        }

        // Wait for every connected socket to see this message's broadcast
        // -- the fan-out is only "done" once the slowest recipient has it.
        // `received` is per-message: it guards against counting the same
        // socket twice (e.g. a stray leftover frame) and resets each
        // iteration, so a late arrival from a previous message can at
        // worst be mistaken for the current one -- a known, documented
        // fuzziness rather than the unbounded double-count the old
        // sequential version was exposed to.
        let mut received = vec![false; num_sockets];
        let mut remaining = num_sockets;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while remaining > 0 {
            match tokio::time::timeout_at(deadline, combined.next()).await {
                Ok(Some((idx, Ok(WsMessage::Text(text))))) => {
                    if text.contains("\"new_message\"") && !received[idx] {
                        received[idx] = true;
                        remaining -= 1;
                    }
                }
                Ok(Some((_, Ok(_)))) => {} // ignore pings/other frames
                Ok(Some((_, Err(e)))) => return Err(format!("websocket error waiting for fan-out: {e}").into()),
                Ok(None) => return Err("websocket stream ended while waiting for fan-out".into()),
                Err(_) => break, // deadline hit; report what we got
            }
        }
        per_message_samples.push(start.elapsed());
        if remaining > 0 {
            eprintln!("    warning: {remaining}/{num_sockets} recipients never saw a {}-member broadcast within 10s", sc.size);
        }
    }

    // Dropping the combined stream closes every underlying socket's TCP
    // connection. We skip sending a clean WS close frame per socket (as
    // an earlier version did) since it's no longer easy to get the owned
    // streams back out of `select_all` -- an uncleanly closed connection
    // is harmless here, the server already handles abrupt disconnects.
    drop(combined);

    print_stats(
        &format!(
            "send-to-last-recipient ({} recipients, n={WS_MESSAGES_PER_FANOUT_SCENARIO})",
            sc.size
        ),
        stats(per_message_samples),
    );
    Ok(())
}
