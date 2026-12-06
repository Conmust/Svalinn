# Metadata minimization: scoping

Context: `routes::billing`'s customer-id fixes (#91, #92) and the friend-invite-code
feature (#93) are the first two pieces of a broader push to close the gap privacy
research keeps naming -- not "is it encrypted," but "what does the service still
know about who I talk to, and for how long." This document scopes the next,
bigger piece: what Svalinn's server can currently reconstruct about who's talking
to whom, and what's realistic to change, in what order.

## What the server already can't see

This is stronger than it might look from the outside:

- Message **content** for anything sent through the per-device fan-out path
  (`device_keys` / `message_recipients`, `migrations/0030_device_keys_and_fanout.sql`)
  is end-to-end encrypted with per-device X25519 keys, with the Double Ratchet
  (`routes::ratchet`) giving forward secrecy on top. The server stores ciphertext
  it cannot read, full stop.
- Billing identity is already decoupled from tier grants for anyone who pays
  out-of-band: `blind_tokens.rs` implements RFC 9474 blind RSA signatures so a
  "patron/guild/enterprise" grant can be redeemed on any account, at any time,
  with no way for the server to link the redemption back to the receipt that
  produced it.

That second one matters for this plan specifically: it's a working example, already
in production, of "prove you're entitled to do X without revealing which account
did the proving" -- the exact primitive sealed-sender-style delivery needs (see
Stage C below).

## What the server can still see today

From the actual schema, not a guess:

- **The full DM/group social graph, in plaintext, indefinitely.**
  `conversation_participants(conversation_id, user_id)` (`migrations/0012_fix_dm_schema.sql`)
  is a queryable table of exactly who is in conversation with whom. There is no
  expiry on this table and nothing in `retention.rs` touches it.
- **The full timing graph.** Every `messages` row carries `user_id`,
  `conversation_id` (or `channel_id`), and `created_at` in plaintext, even for
  fan-out messages whose `content` is NULL. The server (or anyone who
  compromises it) can reconstruct exactly who messaged whom and when, down to
  the message, without ever decrypting a single byte of content.
- **Device fingerprints.** `device_keys` ties every device's public key to a
  `user_id` and a human-readable `device_label`, kept indefinitely.
- **No DM retention at all.** `retention.rs`'s own doc comment is explicit:
  *"DMs are untouched: a message only becomes a candidate here if its channel
  has a `server_id`... which conversation-based DM messages never do."* The
  server-wide sweep is a count-based cap for server channels only --
  conversations have no analogous mechanism, so this metadata doesn't just
  exist, it persists forever by default.

Channel messages inside a server are a different case and mostly out of scope
here: a channel's whole point is that its members can see who posted in it, so
"hiding the sender from the server" buys nothing when every other member (and,
functionally, the server on their behalf) already has that information by
design. The real leverage is in DMs/small-group conversations, where content is
already private but the fact-of-conversation isn't.

## Why "just turn on sealed sender" doesn't transplant cleanly

Signal's sealed-sender works because the server's only job for a 1:1 message is
"relay this envelope to a recipient it already has a channel open to," and
authorization-to-send is proven by a short-lived, unlinkable certificate rather
than by the server recognizing *who* is asking. Svalinn's server does more than
relay: it is also where moderation, abuse reports, read receipts, rate limiting,
and "which of my devices should wake up for this" all currently key off
`messages.user_id`. Any plan has to either preserve those or deliberately
redesign them -- it can't just delete the column.

## Staged plan

**Stage A -- disappearing DM messages (near-term, low-risk, ships a real feature).**
The highest-leverage move that doesn't touch authorization or moderation at all:
give conversations an optional per-conversation TTL, and have a sweep (parallel
to `retention.rs`'s channel sweep, but DM-specific) actually delete the
`messages` row, its `message_recipients` ciphertext rows, and any read-receipt
rows once the TTL elapses -- not just hide them client-side. This doesn't make
the graph unlinkable, but it bounds *how long* the standing record of who-talked-
to-whom-and-when exists, which is the single biggest gap called out above (DMs
currently have no retention story whatsoever). It's also a user-facing feature
people already expect from a privacy-positioned app (Signal/Telegram both have
it), so it pays for itself even before the metadata angle.

**Stage B -- tighten what's retained in the meantime.** Smaller, independent
items that reduce standing metadata without any architecture change:
- Device labels/fingerprints: confirm `device_keys` rows are actually removed
  when a device is deauthorized (check `routes::devices`), not just marked
  inactive.
- Read receipts (if/where they exist as persisted rows rather than ephemeral
  WS events): same TTL treatment as Stage A, or confirm they're already
  ephemeral.
- Audit what, if anything, persists IP addresses beyond `rate_limit.rs`'s
  in-memory window (that module already resets on restart and isn't query-able
  historical data, which is the right shape -- this is a confirmation pass, not
  expected to find a problem).

**Stage B results (audited, no code changes needed -- all three came back clean):**
- **Device fingerprints**: `routes::devices::delete_device` is a real
  `DELETE FROM device_keys`, not a soft-deactivate flag -- confirmed by
  reading the handler directly, not inferred. `device_prekeys` and
  `ratchet_sessions` both `ON DELETE CASCADE` off `device_keys.id`
  (migration 0038), so removing a device also removes its prekey pool and
  ratchet session backups in the same statement. The one deliberate
  exception: `message_recipients.sender_public_key` is denormalized onto
  already-delivered ciphertext specifically so it stays decryptable after
  the sending device is removed (see migration 0030's own comment) --
  that's a scoped, documented trade-off for already-sent messages, not a
  standing fingerprint, and it's now bounded by Stage A's TTL in any
  conversation that has one set.
- **Read receipts**: `channel_reads` is one row per `(user, channel or
  conversation)`, upserted in place (`last_read_message_id`/`last_read_at`
  overwritten on every read) -- never a growing history table. Nothing to
  add a TTL to; this was already the right shape.
- **IP addresses**: grepped the whole server crate and every migration --
  no column, table, or log sink stores a request's IP anywhere.
  `rate_limit.rs`'s in-memory window (via `ConnectInfo`/`X-Forwarded-For`)
  is the only place an IP is ever held, exactly as expected, and it's
  gone on restart.

**Stage C -- capability-token delivery (the "real" sealed sender, bigger lift).**
Replace "the server knows `user_id` sent this because the authenticated session
says so" with a per-conversation, unlinkable capability token: reuse the
blind-RSA pattern already proven in `blind_tokens.rs` so that joining a
conversation issues each participant a blind-signed "I may post in conversation
X" token, redeemed per-send instead of the session's own identity. This needs
its own design pass before any code, specifically on:
- **Abuse/moderation -- done.** Today "who sent this" is how a report gets
  actioned. Signal's answer is client-side: the recipient's client retains
  enough to include sender info in a report it generates, so moderation
  happens via opt-in disclosure at report time rather than server-side
  visibility at send time. Before this piece, Svalinn had neither path --
  no automated DM abuse detection existed, and there was no in-app report
  flow at all, only an out-of-band complaint followed by a human looking
  up `messages.user_id` directly in the database. `routes::dm_reports`
  (migration `0060_dm_reports.sql`) now ships the Signal-style version: the
  reporting client bundles the decrypted message content and the sender's
  identity into the report itself (`dm_reports.reported_content`/
  `reported_user_id`), reviewed through a site-owner-only queue
  (`GET`/`PATCH /api/v1/admin/dm-reports`). This was deliberately built
  *before* Stage C rather than assumed as a given: shipping sealed-sender
  delivery without it first would have left DMs with zero way to action a
  harassment report, which is worse than today, not better. A report can
  also carry up to 10 messages of surrounding conversation immediately
  before the reported one (`dm_reports.context_messages`, migration
  `0061_dm_report_context.sql`), so a reviewer isn't judging one line
  quoted with nothing around it -- same client-trusted-content model as
  `reported_content`, same reason it has to be the client's job and not
  the server's.
- **Device fan-out.** The server still needs to know which *devices* to wake up
  for a conversation (that's routing, not identity) -- the design has to keep
  that working without the per-device mapping degenerating back into a full
  identity graph.
- **Rate limiting / abuse throttling**, which today key off `user_id` directly
  (`rate_limit.rs`) and would need a different anti-abuse primitive (e.g.
  per-token spend limits) if sender identity isn't visible per-send.

Stage C is a multi-week redesign touching auth, delivery, moderation, and
abuse-prevention simultaneously, and shouldn't be started until Stage A has
shipped and Stage B's audit is done -- partly to de-risk, partly because
Stage A alone (bounding *how long* the graph persists) may turn out to satisfy
most of the actual user-facing privacy ask without Stage C's much larger
moderation trade-offs.

## Recommended next step

Build Stage A: per-conversation disappearing messages, with a real deletion
sweep (not a client-side hide), as its own scoped PR.
