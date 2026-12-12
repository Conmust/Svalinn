// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Tests for the web build's encrypted-at-rest key vault (see that module's
// header comment for why it exists and what it does/doesn't protect
// against). Runs against a real (in-memory, pure-JS) IndexedDB
// implementation via `fake-indexeddb`, same approach `message-history.
// test.ts` takes, and Node's real `crypto.subtle` (Node has implemented
// WebCrypto globally since well before this project's minimum version).
import 'fake-indexeddb/auto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { IDBFactory } from 'fake-indexeddb';

describe('web-crypto-vault', () => {
  beforeEach(() => {
    // A fresh, empty IndexedDB for every test, and a fresh module instance
    // (`vi.resetModules()`) so its memoized `dbPromise`/`vaultKeyPromise`/
    // `availablePromise` don't carry a vault key -- or an `isAvailable`
    // verdict -- over from the PREVIOUS test's (now-replaced) database.
    (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB = new IDBFactory();
    vi.resetModules();
  });

  it('wraps a value and unwraps it back to the exact original plaintext', async () => {
    const { wrap, unwrap } = await import('./web-crypto-vault');
    const wrapped = await wrap('top-secret-private-key-bytes');
    expect(wrapped).not.toContain('top-secret');
    const roundTripped = await unwrap(wrapped);
    expect(roundTripped).toBe('top-secret-private-key-bytes');
  });

  it('wrapping the same plaintext twice produces different ciphertext (fresh IV each time)', async () => {
    const { wrap } = await import('./web-crypto-vault');
    const a = await wrap('same-plaintext');
    const b = await wrap('same-plaintext');
    expect(a).not.toBe(b);
  });

  it('isWrapped distinguishes wrapped values from pre-existing plaintext', async () => {
    const { wrap, isWrapped } = await import('./web-crypto-vault');
    const wrapped = await wrap('a-secret');
    expect(isWrapped(wrapped)).toBe(true);
    expect(isWrapped('ZmFrZS1wcml2YXRlLWtleQ==')).toBe(false);
    expect(isWrapped('[{"publicKey":"a","privateKey":"b"}]')).toBe(false);
  });

  it('unwrap returns null for a value that was never wrapped', async () => {
    const { unwrap } = await import('./web-crypto-vault');
    expect(await unwrap('ZmFrZS1wcml2YXRlLWtleQ==')).toBeNull();
  });

  it('unwrap returns null (never throws) for a tampered wrapped value', async () => {
    const { wrap, unwrap } = await import('./web-crypto-vault');
    const wrapped = await wrap('a-secret');
    const tampered = wrapped.slice(0, -4) + 'XXXX';
    await expect(unwrap(tampered)).resolves.toBeNull();
  });

  it('persists the same vault key across separate module instances against the same database (survives a reload)', async () => {
    const first = await import('./web-crypto-vault');
    const wrapped = await first.wrap('survives-a-reload');

    // A fresh module instance (as a reload would give), same underlying
    // IndexedDB -- `vi.resetModules()` isn't used here specifically so the
    // SAME `globalThis.indexedDB` instance carries over, the same way a
    // real page reload keeps the same on-disk database but starts every
    // module's in-memory state (including this one's memoized vault key)
    // from scratch.
    const reloadPath = './web-crypto-vault?reload-1';
    const { unwrap } = await import(/* @vite-ignore */ reloadPath);
    expect(await unwrap(wrapped)).toBe('survives-a-reload');
  });

  it('two concurrent first-ever callers (simulating two tabs) converge on the same vault key', async () => {
    // Two independent module instances sharing one IndexedDB, both racing
    // to create the vault key for the first time -- `ensureVaultKey`'s
    // `add`-then-fall-back-to-re-read race handling (see its own doc
    // comment) must leave both able to decrypt the other's output.
    const tabAPath = './web-crypto-vault?tab-a';
    const tabBPath = './web-crypto-vault?tab-b';
    const tabA = await import(/* @vite-ignore */ tabAPath);
    const tabB = await import(/* @vite-ignore */ tabBPath);

    const [wrappedByA, wrappedByB] = await Promise.all([tabA.wrap('from-tab-a'), tabB.wrap('from-tab-b')]);

    expect(await tabA.unwrap(wrappedByB)).toBe('from-tab-b');
    expect(await tabB.unwrap(wrappedByA)).toBe('from-tab-a');
  });

  it('isAvailable is true when IndexedDB and crypto.subtle both work', async () => {
    const { isAvailable } = await import('./web-crypto-vault');
    expect(await isAvailable()).toBe(true);
  });

  it('isAvailable is false when IndexedDB is missing', async () => {
    delete (globalThis as { indexedDB?: unknown }).indexedDB;
    const { isAvailable } = await import('./web-crypto-vault');
    expect(await isAvailable()).toBe(false);
  });
});
