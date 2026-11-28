// Tests for the local, SQLite-backed fast-start/offline channel message
// cache (see that module's header comment for the full design). Runs
// against a small in-memory stand-in for `@tauri-apps/plugin-sql`'s
// `Database` rather than a real SQLite file -- this module's entire SQL
// surface is three trivial, fixed queries this file also defines the
// schema for (see `src-tauri/src/lib.rs`'s migration), so a faithful
// array-based double that understands exactly those queries exercises
// this module's OWN logic (the encrypt/decrypt round-trip, the delete-then
// -reinsert replace semantics, the per-channel row cap, oldest-first
// ordering on read) without needing a real database engine in the test
// run -- unlike `message-history.test.ts`'s use of `fake-indexeddb`, where
// the browser API being stood in for has enough of its own
// transaction/request subtlety that a hand-rolled fake would be testing
// itself instead.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { CachedMessage } from './message-cache';

const fakeKeypair = {
  publicKey: 'ZmFrZS1wdWJsaWMta2V5LWZvci1oaXN0b3J5LXRlc3RzMDA',
  privateKey: 'ZmFrZS1wcml2YXRlLWtleS1mb3ItaGlzdG9yeS10ZXN0czAw',
  deviceId: 'device-under-test',
};
let currentKeypair = fakeKeypair;

vi.mock('./crypto', () => ({
  ensureDeviceKeypair: async () => currentKeypair,
}));

interface Row {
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

/** A minimal stand-in for a loaded `@tauri-apps/plugin-sql` `Database`,
 * understanding only the handful of fixed queries `message-cache.ts`
 * actually issues -- see this file's header comment. */
class FakeDatabase {
  rows: Row[] = [];

  async execute(query: string, params: unknown[] = []) {
    if (query.startsWith('DELETE FROM cached_channel_messages WHERE channel_id')) {
      this.rows = this.rows.filter(r => r.channel_id !== params[0]);
    } else if (query.startsWith('DELETE FROM cached_channel_messages WHERE id')) {
      this.rows = this.rows.filter(r => r.id !== params[0]);
    } else if (query === 'DELETE FROM cached_channel_messages') {
      this.rows = [];
    } else if (query.startsWith('INSERT INTO cached_channel_messages')) {
      const [id, channel_id, user_id, username, nickname, avatar_url, patron_tier, content, nonce, created_at, is_edited, updated_at] = params as [
        string, string, string, string, string | null, string | null, string | null, string, string, string, number, string | null,
      ];
      this.rows.push({ id, channel_id, user_id, username, nickname, avatar_url, patron_tier, content, nonce, created_at, is_edited, updated_at });
    } else {
      throw new Error(`FakeDatabase doesn't understand this query: ${query}`);
    }
    return { rowsAffected: 0 };
  }

  async select<T>(query: string, params: unknown[] = []): Promise<T> {
    if (query.startsWith('SELECT * FROM cached_channel_messages WHERE channel_id')) {
      const [channelId, limit] = params as [string, number];
      const matched = this.rows
        .filter(r => r.channel_id === channelId)
        .sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : b.id.localeCompare(a.id)));
      return matched.slice(0, limit) as unknown as T;
    }
    throw new Error(`FakeDatabase doesn't understand this query: ${query}`);
  }
}

let fakeDb: FakeDatabase;

vi.mock('@tauri-apps/plugin-sql', () => ({
  default: { load: async () => fakeDb },
}));

function message(overrides: Partial<CachedMessage> = {}): CachedMessage {
  return {
    id: 'msg-1',
    channel_id: 'chan-1',
    user_id: 'user-1',
    username: 'alice',
    nickname: null,
    avatar_url: null,
    patron_tier: null,
    content: 'hello',
    created_at: '2026-01-01T00:00:00Z',
    is_edited: false,
    updated_at: null,
    ...overrides,
  };
}

describe('message-cache', () => {
  beforeEach(() => {
    fakeDb = new FakeDatabase();
    currentKeypair = fakeKeypair;
    vi.resetModules();
  });

  it('a channel with nothing cached yet returns an empty list', async () => {
    const { getCachedChannelMessages } = await import('./message-cache');
    expect(await getCachedChannelMessages('chan-1')).toEqual([]);
  });

  it('round-trips a cached channel snapshot', async () => {
    const { getCachedChannelMessages, cacheChannelMessages } = await import('./message-cache');
    const msgs = [message({ id: 'msg-1', created_at: '2026-01-01T00:00:00Z' }), message({ id: 'msg-2', content: 'world', created_at: '2026-01-01T00:00:01Z' })];
    await cacheChannelMessages('chan-1', msgs);
    expect(await getCachedChannelMessages('chan-1')).toEqual(msgs);
  });

  it('stores content encrypted at rest, not as plaintext', async () => {
    const { cacheChannelMessages } = await import('./message-cache');
    await cacheChannelMessages('chan-1', [message({ content: 'a secret only this device should hold' })]);
    expect(fakeDb.rows).toHaveLength(1);
    expect(fakeDb.rows[0].content).not.toContain('secret');
  });

  it('returns messages oldest first, regardless of insertion order', async () => {
    const { getCachedChannelMessages, cacheChannelMessages } = await import('./message-cache');
    await cacheChannelMessages('chan-1', [
      message({ id: 'msg-2', created_at: '2026-01-01T00:00:02Z' }),
      message({ id: 'msg-1', created_at: '2026-01-01T00:00:01Z' }),
      message({ id: 'msg-3', created_at: '2026-01-01T00:00:03Z' }),
    ]);
    const result = await getCachedChannelMessages('chan-1');
    expect(result.map(m => m.id)).toEqual(['msg-1', 'msg-2', 'msg-3']);
  });

  it('caching a channel again replaces its previous snapshot rather than appending', async () => {
    const { getCachedChannelMessages, cacheChannelMessages } = await import('./message-cache');
    await cacheChannelMessages('chan-1', [message({ id: 'msg-1' })]);
    await cacheChannelMessages('chan-1', [message({ id: 'msg-2' })]);
    const result = await getCachedChannelMessages('chan-1');
    expect(result.map(m => m.id)).toEqual(['msg-2']);
  });

  it("never mixes up two channels' snapshots", async () => {
    const { getCachedChannelMessages, cacheChannelMessages } = await import('./message-cache');
    await cacheChannelMessages('chan-1', [message({ id: 'msg-1', channel_id: 'chan-1' })]);
    await cacheChannelMessages('chan-2', [message({ id: 'msg-2', channel_id: 'chan-2' })]);
    expect((await getCachedChannelMessages('chan-1')).map(m => m.id)).toEqual(['msg-1']);
    expect((await getCachedChannelMessages('chan-2')).map(m => m.id)).toEqual(['msg-2']);
  });

  it('deleting one cached message removes only that message', async () => {
    const { getCachedChannelMessages, cacheChannelMessages, deleteCachedChannelMessage } = await import('./message-cache');
    await cacheChannelMessages('chan-1', [message({ id: 'msg-1' }), message({ id: 'msg-2' })]);
    await deleteCachedChannelMessage('msg-1');
    expect((await getCachedChannelMessages('chan-1')).map(m => m.id)).toEqual(['msg-2']);
  });

  it('clearMessageCache wipes every channel', async () => {
    const { getCachedChannelMessages, cacheChannelMessages, clearMessageCache } = await import('./message-cache');
    await cacheChannelMessages('chan-1', [message({ id: 'msg-1', channel_id: 'chan-1' })]);
    await cacheChannelMessages('chan-2', [message({ id: 'msg-2', channel_id: 'chan-2' })]);
    await clearMessageCache();
    expect(await getCachedChannelMessages('chan-1')).toEqual([]);
    expect(await getCachedChannelMessages('chan-2')).toEqual([]);
  });

  it('a snapshot cached under one identity key is not readable under another', async () => {
    const { getCachedChannelMessages, cacheChannelMessages } = await import('./message-cache');
    await cacheChannelMessages('chan-1', [message({ id: 'msg-1' })]);
    currentKeypair = {
      publicKey: 'ZGlmZmVyZW50LXB1YmxpYy1rZXktZm9yLWlkZW50aXR5LWIwMA',
      privateKey: 'ZGlmZmVyZW50LXByaXZhdGUta2V5LWZvci1pZGVudGl0eS1iMDA',
      deviceId: 'a-different-device',
    };
    expect(await getCachedChannelMessages('chan-1')).toEqual([]);
  });

  it('keeps only the most recent MAX_CACHED_PER_CHANNEL messages', async () => {
    const { getCachedChannelMessages, cacheChannelMessages } = await import('./message-cache');
    const many = Array.from({ length: 60 }, (_, i) =>
      message({ id: `msg-${i}`, created_at: `2026-01-01T00:${String(i).padStart(2, '0')}:00Z` })
    );
    await cacheChannelMessages('chan-1', many);
    const result = await getCachedChannelMessages('chan-1');
    expect(result).toHaveLength(50);
    expect(result[0].id).toBe('msg-10'); // the oldest 10 were trimmed off
    expect(result[result.length - 1].id).toBe('msg-59');
  });
});
