// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// A local, encrypted-at-rest cache of each channel's and each DM
// conversation's most recent already-decrypted messages, so switching into
// a channel or a conversation -- or opening the app with no network at all
// -- can render its last known history immediately, instead of a blank
// panel until the server responds. This is the "Local SQLite message
// cache" / "Local message cache for offline/fast-start" item from the
// README roadmap, covering both channels and DMs.
//
// --- How this differs from message-history.ts -----------------------------
//
// `message-history.ts` already caches every individual decrypted message's
// plaintext (keyed by message id, in IndexedDB) so a message already read
// once stays readable even after its one-time ratchet key is gone -- see
// that file's header comment. But it has no notion of *which* messages
// belong to a channel/conversation or in what order, so it can't answer
// "what did this look like" without the server's own paginated history
// endpoint having already run (and succeeded) first.
//
// This module fills that specific gap: a per-channel (or per-conversation),
// ordered snapshot of the last page or so of messages this device has
// actually rendered, stored in SQLite (via the Tauri sql plugin, not
// IndexedDB -- see `src-tauri/src/lib.rs`'s `MESSAGE_CACHE_DB_URL` for why
// a *second*, differently-shaped local store rather than extending the
// first one). `ChatArea.svelte` and `DMChatArea.svelte` each write to their
// own half of this module opportunistically, every time they finish
// rendering a page with everything decrypted, and read from it the instant
// a channel/conversation is opened, before the network fetch resolves.
//
// Channels and DMs get separate tables (`cached_channel_messages` /
// `cached_conversation_messages`) rather than one shared table, because
// their source rows genuinely differ in shape: a channel message carries a
// sender's server-wide `nickname`/`avatar_url`/`patron_tier`, while a DM
// message (`ConversationMessage` in `lib/conversations.ts`) carries none of
// that -- there's no "nickname in this channel" concept for a DM -- nor
// does it ever carry `updated_at` (DMs have no edit feature yet). Forcing
// both into one table would mean either fabricating values for the half
// that doesn't have them or widening every column to nullable for no
// benefit; two narrow tables keep each shape honest. Both tables live in
// the same database and under the same derived key, though, since this is
// still conceptually one "local fast-start cache" with one clearing action.
//
// Same trade as `message-history.ts`, same mitigation: content is
// encrypted under a key derived from this device's own long-term identity
// (a different HKDF `info` string, so the two keys can never collide even
// though both come from the same private key), never leaves this device,
// and `clearMessageCache` gives back today's stricter guarantee for anyone
// who wants it -- wired into the same "clear message history on this
// device" action in `AccountSettings.svelte` as `clearMessageHistoryCache`.
//
// --- Never touches the server, never touches another device ---------------
//
// Exactly like `message-history.ts`: this SQLite file lives purely on this
// device, is never backed up, synced, or shared with any other device this
// user owns. A second device starts with an empty cache and only ever
// shows history it has personally rendered.
import sodium from 'libsodium-wrappers-sumo';
import { ensureDeviceKeypair } from './crypto';
import { b64, fromB64, hmac, hkdfExpand } from './ratchet';

/** Must match `MESSAGE_CACHE_DB_URL` in `src-tauri/src/lib.rs` -- that's
 * where the migration creating `cached_channel_messages` lives. */
const DB_URL = 'sqlite:message-cache.db';

/** The most messages kept cached per channel. This is a fast-start/offline
 * convenience, not the real history store (the server is, and always has
 * been) -- so it only needs to cover "what did this channel look like
 * last time", not unbounded scrollback. Matches `PAGE_SIZE` in
 * `ChatArea.svelte`/`messages.rs` for a single page's worth. */
const MAX_CACHED_PER_CHANNEL = 50;

/** Same idea as `MAX_CACHED_PER_CHANNEL`, for DM conversations. Matches
 * `PAGE_SIZE` in `DMChatArea.svelte`/`conversations.rs`. Kept as its own
 * constant (even though it's the same number today) since the two page
 * sizes are defined independently server-side and have no reason to be
 * forced to match forever. */
const MAX_CACHED_PER_CONVERSATION = 50;

/** One message as this cache stores (and returns) it -- a trimmed-down
 * version of `Message` from `lib/messages.ts` covering only what's needed
 * to render text content instantly. Deliberately excludes anything
 * attachment-related: a cached attachment reference is useless without
 * re-downloading and re-decrypting the file anyway, so there's nothing to
 * gain by carrying attachment fields through this cache -- a cached
 * message with an attachment simply renders as text-only until the real
 * fetch completes. */
export interface CachedMessage {
  id: string;
  channel_id: string;
  user_id: string;
  username: string;
  nickname: string | null;
  avatar_url: string | null;
  patron_tier: string | null;
  content: string;
  created_at: string;
  is_edited: boolean;
  updated_at: string | null;
}

interface StoredRow {
  id: string;
  channel_id: string;
  user_id: string;
  username: string;
  nickname: string | null;
  avatar_url: string | null;
  patron_tier: string | null;
  content: string;
  nonce: string;
  created_at: string;
  is_edited: number;
  updated_at: string | null;
}

/** One DM message as this cache stores (and returns) it -- a trimmed-down
 * version of `ConversationMessage` from `lib/conversations.ts`, the DM
 * counterpart to `CachedMessage` above. Deliberately excludes attachment
 * fields for the same reason `CachedMessage` does (see its doc comment),
 * and has no `nickname`/`avatar_url`/`patron_tier`/`updated_at` because
 * `ConversationMessage` itself has none -- see this module's header
 * comment for why channels and DMs get separate shapes here. */
export interface CachedDmMessage {
  id: string;
  conversation_id: string;
  user_id: string;
  username: string;
  content: string;
  created_at: string;
  is_edited: boolean;
}

interface StoredDmRow {
  id: string;
  conversation_id: string;
  user_id: string;
  username: string;
  content: string;
  nonce: string;
  created_at: string;
  is_edited: number;
}

let dbPromise: Promise<import('@tauri-apps/plugin-sql').default> | null = null;

/** Opens (and migrates, on first use) this device's message-cache
 * database. Memoized per module instance, same pattern as
 * `message-history.ts`'s `openDb`. Rejects when the sql plugin genuinely
 * isn't reachable -- most notably the plain web build (no Tauri runtime at
 * all) and unit tests -- which every public function below treats as "the
 * cache just isn't available right now", never a hard failure. */
async function openDb() {
  if (!dbPromise) {
    dbPromise = import('@tauri-apps/plugin-sql').then((mod) => mod.default.load(DB_URL));
  }
  return dbPromise;
}

/** Deterministically derives this device's message-cache encryption key
 * from its own long-term identity private key via HKDF -- same approach
 * as `message-history.ts`'s `deriveHistoryKey` and `ratchet.ts`'s
 * `derivePickleKey`, just under yet another `info` string so none of the
 * three keys can ever collide despite all three coming from the same
 * private key. An entry written before an identity change (see
 * `recovery.ts`'s `adoptRecoveredKeypair`) simply becomes undecryptable
 * afterward -- `getCachedChannelMessages` below treats that exactly like
 * an empty cache, not an error. */
async function deriveCacheKey(): Promise<Uint8Array> {
  const { privateKey } = await ensureDeviceKeypair();
  const zeroSalt = new Uint8Array(sodium.crypto_auth_hmacsha256_KEYBYTES);
  const prk = hmac(zeroSalt, fromB64(privateKey));
  return hkdfExpand(prk, 'SvalinnMessageCacheKey', sodium.crypto_secretbox_KEYBYTES);
}

function encryptContent(content: string, key: Uint8Array): { content: string; nonce: string } {
  const nonceBytes = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const ciphertextBytes = sodium.crypto_secretbox_easy(sodium.from_string(content), nonceBytes, key);
  return { content: b64(ciphertextBytes), nonce: b64(nonceBytes) };
}

function decryptContent(row: { content: string; nonce: string }, key: Uint8Array): string | null {
  try {
    const plaintextBytes = sodium.crypto_secretbox_open_easy(fromB64(row.content), fromB64(row.nonce), key);
    return sodium.to_string(plaintextBytes);
  } catch {
    // Undecryptable under the current identity key (see `deriveCacheKey`'s
    // doc comment) -- treat this one row as missing rather than failing
    // the whole read.
    return null;
  }
}

/** Returns a channel's cached messages, oldest first (matching the order
 * `ChatArea.svelte` renders in), or `[]` if nothing is cached -- never
 * cached before on this device, the cache is unavailable, or every row
 * was written under a now-superseded identity key. Callers should treat an
 * empty array exactly like "no cache yet" and proceed with the normal
 * network fetch; this function never throws. */
export async function getCachedChannelMessages(channelId: string): Promise<CachedMessage[]> {
  try {
    const db = await openDb();
    const rows = await db.select<StoredRow[]>(
      'SELECT * FROM cached_channel_messages WHERE channel_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2',
      [channelId, MAX_CACHED_PER_CHANNEL]
    );
    const key = await deriveCacheKey();
    const out: CachedMessage[] = [];
    for (const row of rows) {
      const content = decryptContent(row, key);
      if (content === null) continue;
      out.push({
        id: row.id,
        channel_id: row.channel_id,
        user_id: row.user_id,
        username: row.username,
        nickname: row.nickname,
        avatar_url: row.avatar_url,
        patron_tier: row.patron_tier,
        content,
        created_at: row.created_at,
        is_edited: row.is_edited !== 0,
        updated_at: row.updated_at,
      });
    }
    out.reverse(); // rows came back newest-first; callers want oldest-first
    return out;
  } catch {
    return [];
  }
}

/** Replaces a channel's cached snapshot with `messages` (already decrypted,
 * oldest first -- the same shape `ChatArea.svelte` renders). Best-effort,
 * like every other local write in this app: a failure here never blocks
 * the caller, which already has the real, freshly-fetched messages to
 * show regardless of whether this cache write succeeds. Only the most
 * recent `MAX_CACHED_PER_CHANNEL` are kept, so this is safe to call with a
 * longer, scrolled-back list too. */
export async function cacheChannelMessages(channelId: string, messages: CachedMessage[]): Promise<void> {
  try {
    const db = await openDb();
    const key = await deriveCacheKey();
    const toKeep = messages.slice(-MAX_CACHED_PER_CHANNEL);
    await db.execute('DELETE FROM cached_channel_messages WHERE channel_id = $1', [channelId]);
    for (const m of toKeep) {
      const { content, nonce } = encryptContent(m.content, key);
      await db.execute(
        `INSERT INTO cached_channel_messages
          (id, channel_id, user_id, username, nickname, avatar_url, patron_tier, content, nonce, created_at, is_edited, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [m.id, channelId, m.user_id, m.username, m.nickname, m.avatar_url, m.patron_tier, content, nonce, m.created_at, m.is_edited ? 1 : 0, m.updated_at]
      );
    }
  } catch (err) {
    console.warn('Failed to update the local message cache for this channel (fast-start next time will fall back to a network fetch):', err);
  }
}

/** Removes one cached message -- call this wherever a message is deleted,
 * so an explicit delete is honored here too, not just against the
 * server's copy or the in-memory message list. Best-effort and silent,
 * same reasoning as `message-history.ts`'s `deleteCachedPlaintext`. */
export async function deleteCachedChannelMessage(messageId: string): Promise<void> {
  try {
    const db = await openDb();
    await db.execute('DELETE FROM cached_channel_messages WHERE id = $1', [messageId]);
  } catch {
    /* best-effort, see doc comment above */
  }
}

/** Returns a conversation's cached DM messages, oldest first. DM
 * counterpart to `getCachedChannelMessages` -- see its doc comment, which
 * applies here unchanged. */
export async function getCachedConversationMessages(conversationId: string): Promise<CachedDmMessage[]> {
  try {
    const db = await openDb();
    const rows = await db.select<StoredDmRow[]>(
      'SELECT * FROM cached_conversation_messages WHERE conversation_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2',
      [conversationId, MAX_CACHED_PER_CONVERSATION]
    );
    const key = await deriveCacheKey();
    const out: CachedDmMessage[] = [];
    for (const row of rows) {
      const content = decryptContent(row, key);
      if (content === null) continue;
      out.push({
        id: row.id,
        conversation_id: row.conversation_id,
        user_id: row.user_id,
        username: row.username,
        content,
        created_at: row.created_at,
        is_edited: row.is_edited !== 0,
      });
    }
    out.reverse(); // rows came back newest-first; callers want oldest-first
    return out;
  } catch {
    return [];
  }
}

/** Replaces a conversation's cached DM snapshot with `messages`. DM
 * counterpart to `cacheChannelMessages` -- see its doc comment, which
 * applies here unchanged. */
export async function cacheConversationMessages(conversationId: string, messages: CachedDmMessage[]): Promise<void> {
  try {
    const db = await openDb();
    const key = await deriveCacheKey();
    const toKeep = messages.slice(-MAX_CACHED_PER_CONVERSATION);
    await db.execute('DELETE FROM cached_conversation_messages WHERE conversation_id = $1', [conversationId]);
    for (const m of toKeep) {
      const { content, nonce } = encryptContent(m.content, key);
      await db.execute(
        `INSERT INTO cached_conversation_messages
          (id, conversation_id, user_id, username, content, nonce, created_at, is_edited)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [m.id, conversationId, m.user_id, m.username, content, nonce, m.created_at, m.is_edited ? 1 : 0]
      );
    }
  } catch (err) {
    console.warn('Failed to update the local message cache for this conversation (fast-start next time will fall back to a network fetch):', err);
  }
}

/** Removes one cached DM message. DM counterpart to
 * `deleteCachedChannelMessage` -- kept for API symmetry and for whenever
 * DMs grow a delete feature server-side (see `routes/conversations.rs`,
 * which has none today); nothing calls this yet. */
export async function deleteCachedConversationMessage(messageId: string): Promise<void> {
  try {
    const db = await openDb();
    await db.execute('DELETE FROM cached_conversation_messages WHERE id = $1', [messageId]);
  } catch {
    /* best-effort, see doc comment above */
  }
}

/** Wipes this device's entire local message cache -- both the channel and
 * the DM tables -- wired into the same "clear message history on this
 * device" action in `AccountSettings.svelte` as `message-history.ts`'s
 * `clearMessageHistoryCache`, so that one control clears every local store
 * together rather than leaving any of them behind. Does not touch any
 * other device, and does not delete anything server-side -- this cache
 * never had a server-side copy to begin with. */
export async function clearMessageCache(): Promise<void> {
  try {
    const db = await openDb();
    await db.execute('DELETE FROM cached_channel_messages', []);
    await db.execute('DELETE FROM cached_conversation_messages', []);
  } catch {
    /* best-effort, see doc comment above */
  }
}
