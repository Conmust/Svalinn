// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Tests for `secure-storage.ts`'s two paths: routing through Tauri's
// `invoke` (the desktop/mobile build, backed by `src-tauri/src/
// secure_storage.rs`'s Stronghold vault) and falling back to `localStorage`
// (the plain web build, where there is no Tauri backend to invoke at all --
// see that module's header comment). Each test gets a fresh module instance
// (`vi.resetModules()`) since `detectTauri()`'s result is memoized at
// module scope.
import { beforeEach, describe, expect, it, vi } from 'vitest';

class FakeLocalStorage {
  private store = new Map<string, string>();
  getItem(key: string): string | null {
    return this.store.has(key) ? (this.store.get(key) as string) : null;
  }
  setItem(key: string, value: string): void {
    this.store.set(key, value);
  }
  removeItem(key: string): void {
    this.store.delete(key);
  }
}

function activate(storage: FakeLocalStorage): void {
  (globalThis as unknown as { localStorage: FakeLocalStorage }).localStorage = storage;
}

describe('secure-storage on the web build (no Tauri backend)', () => {
  beforeEach(() => {
    vi.resetModules();
    vi.doMock('@tauri-apps/api/core', () => ({
      // Mirrors `@tauri-apps/api/core`'s real behavior with no
      // `window.__TAURI_INTERNALS__` present: `invoke` is an async
      // function, so it never throws synchronously, only rejects.
      invoke: vi.fn(async () => {
        throw new TypeError("Cannot read properties of undefined (reading 'invoke')");
      }),
    }));
  });

  it('falls back to localStorage for get/set/remove', async () => {
    const storage = new FakeLocalStorage();
    activate(storage);
    const secureStorage = await import('./secure-storage');

    expect(await secureStorage.getItem('k')).toBeNull();
    await secureStorage.setItem('k', 'v');
    expect(storage.getItem('k')).toBe('v');
    expect(await secureStorage.getItem('k')).toBe('v');
    await secureStorage.removeItem('k');
    expect(storage.getItem('k')).toBeNull();
    expect(await secureStorage.getItem('k')).toBeNull();
  });

  it('removeItem on an absent key is a no-op, not an error', async () => {
    activate(new FakeLocalStorage());
    const secureStorage = await import('./secure-storage');
    await expect(secureStorage.removeItem('never-set')).resolves.toBeUndefined();
  });
});

describe('secure-storage under Tauri (routes through invoke, never touches localStorage)', () => {
  const calls: { cmd: string; args: unknown }[] = [];
  const vault = new Map<string, string>();

  beforeEach(() => {
    vi.resetModules();
    calls.length = 0;
    vault.clear();
    vi.doMock('@tauri-apps/api/core', () => ({
      invoke: vi.fn(async (cmd: string, args: { key: string; value?: string }) => {
        calls.push({ cmd, args });
        if (cmd === 'secure_get') return vault.get(args.key) ?? null;
        if (cmd === 'secure_set') {
          vault.set(args.key, args.value as string);
          return undefined;
        }
        if (cmd === 'secure_remove') {
          vault.delete(args.key);
          return undefined;
        }
        throw new Error(`unexpected command: ${cmd}`);
      }),
    }));
  });

  it('reads, writes, and removes via invoke instead of localStorage', async () => {
    // A FakeLocalStorage IS still installed here, same as any real Tauri
    // webview still has a working `localStorage` object sitting right
    // there -- the point of this test is that secure-storage never
    // touches it once the Tauri probe succeeds.
    const storage = new FakeLocalStorage();
    activate(storage);
    const secureStorage = await import('./secure-storage');

    expect(await secureStorage.getItem('svalinn_e2ee_private_key')).toBeNull();
    await secureStorage.setItem('svalinn_e2ee_private_key', 'top-secret');
    expect(await secureStorage.getItem('svalinn_e2ee_private_key')).toBe('top-secret');
    await secureStorage.removeItem('svalinn_e2ee_private_key');
    expect(await secureStorage.getItem('svalinn_e2ee_private_key')).toBeNull();

    // Never fell back to localStorage for the real key -- only the
    // one-time detection probe (an unrelated, never-written key) touched
    // `invoke`, and none of it reached the fake localStorage at all.
    expect(storage.getItem('svalinn_e2ee_private_key')).toBeNull();
    const commands = calls.map((c) => c.cmd);
    expect(commands).toContain('secure_set');
    expect(commands).toContain('secure_remove');
  });

  it('probes detectTauri only once across multiple calls', async () => {
    activate(new FakeLocalStorage());
    const secureStorage = await import('./secure-storage');

    await secureStorage.getItem('a');
    await secureStorage.getItem('b');
    await secureStorage.setItem('c', '1');

    const probeCalls = calls.filter((c) => (c.args as { key: string }).key === '__svalinn_secure_storage_probe__');
    expect(probeCalls).toHaveLength(1);
  });
});
