# Performance benchmarks

This document describes `svalinn-bench`, a black-box load-testing tool for
`svalinn-server`, and the most recent results from running it against a
local development stack.

## What it measures, and how

`svalinn-bench` is a second `[[bin]]` target in the `svalinn-server` crate
(`crates/svalinn-server/src/bench.rs`). It drives the server exactly the way
the real Tauri desktop client does: real HTTP requests and a real WebSocket
connection against a running server, not internal Rust function calls. Two
things make that the right approach here rather than an implementation
shortcut:

- It measures what a user actually experiences — the full request
  round-trip, real Postgres queries, real Argon2 password hashing, real JWT
  handling — rather than whatever a white-box in-process benchmark happens
  to short-circuit.
- `svalinn-server` has no `[lib]` target (only `[[bin]]` targets), so a
  second binary in the same crate has no access to `main.rs`'s route
  handlers or models anyway. The benchmark talks to Postgres directly only
  to *seed* fixtures quickly (so setup time doesn't pollute the
  measurements), and otherwise exclusively through the server's real HTTP
  and WebSocket API.

Five scenario groups are measured, in order:

1. **Password hashing** (`Argon2::default().verify_password`, in-process,
   n=100) — the dominant per-request cost of a real login, measured
   directly against the seeded password hash rather than through the rate
   limiter (see "Login is deliberately under-sampled" below).
2. **Login**, end-to-end (`POST /auth/login`, n=15, real HTTP) — a small,
   honest sample that stays well under the per-IP rate limit.
3. **Channel message send** (`POST /channels/:id/messages`, n=30 per size)
   — across channels of 2, 20, and 100 members, to see how send latency
   scales with channel size.
4. **Channel history fetch** (`GET /channels/:id/messages?limit=50`, n=20
   per depth) — against channels pre-seeded with 100, 1,000, and 10,000
   historical messages, to see how fetch latency scales with history
   depth.
5. **Live broadcast fan-out** (WebSocket, n=10 per size) — every member of
   a channel holds open a real WebSocket connection, one member sends a
   message over REST, and the benchmark times how long it takes for
   *every* connected member to see the `new_message` event, across
   channels of 2, 20, and 100 members.

Every fixture (servers, channels, users, device keys, messages, and the
sessions created so the benchmark's minted tokens pass the server's session
check) is seeded fresh before the run and deleted again afterward — on
success or failure — so it's safe to run repeatedly against a real
development database without leaving anything behind.

### Honesty about what this is (and isn't)

- **Single machine, single process.** Server, Postgres, and the benchmark
  client all ran on one box with no network hop between them. These
  numbers are a *reproducible baseline*, not a production SLA — they will
  move, in either direction, on different hardware, over a real network, or
  under Postgres connection-pool contention from other concurrent load.
- **Message content is opaque.** Channel messages are mandatory end-to-end
  encrypted, and the server never parses `ciphertext`/`nonce` — it stores
  and relays them as opaque strings (bounded by
  `MAX_FANOUT_CIPHERTEXT_B64_CHARS = 24_000`). The benchmark sends
  synthetic, realistic-sized base64 blobs instead of running the real
  X3DH/Double Ratchet handshake, because the server-side cost is identical
  either way, and the client-side cryptography is a separate, client-side
  concern this tool isn't trying to measure.
- **Login is deliberately under-sampled.** The server's per-IP rate limiter
  (`LOGIN_PER_IP`, in `rate_limit.rs`) caps real `/auth/login` calls at 20
  per 5 minutes — a limit this benchmark, like any single real client,
  runs into. Rather than defeat that limiter with many source IPs (which
  would end up benchmarking the rate limiter instead of login), every
  scenario other than the small, dedicated login sample mints its own JWT
  directly and inserts a matching `refresh_tokens` row, so it authenticates
  like a real session without an extra round-trip through `/auth/login`.
  The login scenario itself stays at a small sample (n=15) specifically to
  stay well clear of the limit.
- **Fan-out is measured concurrently, not sequentially.** All of a
  channel's WebSocket connections are polled at once (via
  `futures_util::stream::select_all`), so a quiet connection waiting on its
  turn can't block the whole measurement the way reading connections one
  at a time would.

## Environment

| | |
|---|---|
| CPU | 2 vCPUs, Intel(R) Xeon(R) @ 2.10GHz |
| Memory | 7.8 GiB |
| OS | Linux (container) |
| Rust | 1.97.0 |
| PostgreSQL | 16.15 |
| Build profile | `--release` |
| Topology | Server, Postgres, and benchmark client co-located on one machine; no network hop |

## Results

All times are milliseconds unless noted. `n` is the sample count; `p50`,
`p95`, `p99`, and `max` are latency percentiles.

### Password hashing (Argon2, in-process)

| Scenario | n | mean | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| `Argon2::verify_password` | 100 | 18.14 | 17.55 | 21.77 | 25.97 | 29.21 |

### Login (end-to-end, real HTTP)

| Scenario | n | mean | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| `POST /auth/login` | 15 | 23.15 | 22.47 | 26.94 | 30.11 | 30.11 |

Password hashing accounts for nearly all of login's cost, as expected —
end-to-end login latency tracks the in-process Argon2 number closely.

### Channel message send (REST), by channel size

| Channel size | n | mean | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| 2 members | 30 | 7.53 | 6.72 | 11.47 | 12.97 | 12.97 |
| 20 members | 30 | 45.42 | 43.83 | 56.18 | 58.05 | 58.05 |
| 100 members | 30 | 212.04 | 211.57 | 258.32 | 262.48 | 262.48 |

Send latency scales roughly linearly with channel size. This is consistent
with the server's architecture: `create_message` resolves the exact set of
currently-viewing members by calling `members_who_can_view`, which in turn
calls `resolve_channel` once per server member to check permissions — an
O(N) permission resolution on every send, where N is server membership, not
just channel membership. This is a real, known architectural cost rather
than benchmark noise, and the most visible candidate for optimization if
send latency on large servers becomes a concern (e.g. caching resolved
permissions, or batching the resolution into a single query).

### Channel history fetch (REST), by history depth

| History depth | n | mean | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| 100 messages | 20 | 3.66 | 3.24 | 4.61 | 6.47 | 6.47 |
| 1,000 messages | 20 | 3.19 | 3.14 | 3.64 | 3.82 | 3.82 |
| 10,000 messages | 20 | 2.96 | 2.91 | 3.29 | 3.86 | 3.86 |

Fetch latency is flat — if anything, slightly *lower* at greater depth,
which is noise at this sample size rather than a real effect. This is
consistent with `idx_messages_channel_history` (a btree index on
channel + time) making a `LIMIT 50` history fetch an index-bounded scan
rather than one that degrades with total table size.

### Live broadcast fan-out (WebSocket), by channel size

| Channel size | n | mean | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| 2 recipients | 10 | 7.44 | 6.93 | 11.67 | 11.67 | 11.67 |
| 20 recipients | 10 | 49.85 | 48.66 | 63.68 | 63.68 | 63.68 |
| 100 recipients | 10 | 288.05 | 266.57 | 505.71 | 505.71 | 505.71 |

Fan-out time (send-to-last-recipient) scales with channel size similarly to
REST send latency above — expected, since the WebSocket broadcast is fed by
the same `members_who_can_view` resolution that the REST send path pays for
before it can hand recipients off to `db.message_tx`.

## Reproducing these results

```sh
# 1. Start a local Postgres and apply migrations (see the project README's
#    development setup), then start the server:
cargo run --release --bin svalinn-server

# 2. In another terminal, with the same DATABASE_URL and JWT_SECRET the
#    server is using:
cargo run --release --bin svalinn-bench
```

The benchmark seeds its own fixtures (users, servers, channels of each
tested size, and a channel with pre-seeded history) at startup, and tears
them all down again afterward, success or failure — it's safe to run
against a real development database repeatedly.
