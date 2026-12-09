// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Storage for the handful of private-key-shaped values in `crypto.ts` and
// `ratchet.ts` that genuinely need to survive a restart but should never
// have sat in plaintext `localStorage` in the first place: the long-term
// X25519 identity private key, the Double Ratchet Ed25519 signing private
// key, and the current signed-prekey's private key.
//
// Under Tauri (the desktop/mobile client), this calls through to the
// `secure_get`/`secure_set`/`secure_remove` commands in
// `src-tauri/src/secure_storage.rs`, which keep the actual value inside an
// IOTA Stronghold vault -- a snapshot file encrypted at rest with a
// randomly generated password that never leaves the Rust process, rather
// than an unencrypted entry in the webview's `localStorage` database. See
// that file's header comment for the full threat model this closes (and
// the one thing it doesn't: an in-session XSS that can call this app's own
// `invoke()` bridge still gets the same plaintext value back from
// `secure_get` that it could have read from `localStorage` before --
// that's deliberately left as follow-up work, tracked alongside this
// module rather than silently implied to be solved).
//
// Under the plain web build (app.svalinnmsg.app -- this same Svelte
// codebase, served without a Tauri backend at all, per `README.md`'s site
// layout section), there is no Rust process to hold a vault password
// outside the page's own origin, so there is nothing for this module to
// call through to: it falls back to `localStorage`, exactly as every
// caller already did before this file existed. That's not a regression --
// it's the status quo for that one deployment target, called out
// explicitly here instead of silently inherited, so a future reader isn't
// left assuming the web build got the same fix the desktop/mobile one did.
import { invoke } from '@tauri-apps/api/core';

/** Resolved once, the first time any call needs it, rather than probed on
 * every single `getItem`/`setItem`/`removeItem` -- same reasoning as
 * `crypto.ts`'s `ready()` memoizing libsodium's init promise. A failed
 * probe (the common case on the web build, where `invoke` rejects because
 * there is no Tauri backend listening at all) is remembered as "use
 * localStorage from here on", not retried every call. */
let tauriAvailable: Promise<boolean> | null = null;

/** `invoke('secure_get', { key: '__svalinn_secure_storage_probe__' })`
 * either resolves (we're under Tauri, and the command exists on this
 * platform -- see `lib.rs`, where it's registered unconditionally, desktop
 * and mobile alike) or rejects (no Tauri backend at all, i.e. the web
 * build). The probe key is never written to, so this never touches real
 * data; only whether the round trip itself succeeds matters. */
function detectTauri(): Promise<boolean> {
  if (!tauriAvailable) {
    tauriAvailable = invoke<string | null>('secure_get', {
      key: '__svalinn_secure_storage_probe__',
    })
      .then(() => true)
      .catch(() => false);
  }
  return tauriAvailable;
}

/** Reads `key`'s stored value, or `null` if nothing has been stored under
 * it (or storage of any kind is unavailable -- same "nothing stored yet"
 * treatment `crypto.ts`'s `readStoredKeypair` already gives a broken
 * `localStorage`, so a caller migrating from direct `localStorage.getItem`
 * calls doesn't need to add new error handling). */
export async function getItem(key: string): Promise<string | null> {
  if (await detectTauri()) {
    try {
      return await invoke<string | null>('secure_get', { key });
    } catch {
      return null;
    }
  }
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

/** Stores `value` under `key`, overwriting whatever was there before.
 * Best-effort, same as every other local write in `crypto.ts`/`ratchet.ts`
 * (a thrown/rejected write here surfaces to the caller, which already
 * knows how to turn that into a `DeviceSetupError` the same way a failed
 * `localStorage.setItem` does today -- this function itself doesn't swallow
 * write failures, only read failures, since a caller that thinks a write
 * succeeded when it didn't is worse than one that sees the failure). */
export async function setItem(key: string, value: string): Promise<void> {
  if (await detectTauri()) {
    await invoke('secure_set', { key, value });
    return;
  }
  localStorage.setItem(key, value);
}

/** Removes `key` if present; a no-op if it wasn't there, same as
 * `localStorage.removeItem`. */
export async function removeItem(key: string): Promise<void> {
  if (await detectTauri()) {
    await invoke('secure_remove', { key });
    return;
  }
  try {
    localStorage.removeItem(key);
  } catch {
    /* best-effort, same as every other local write in this subsystem */
  }
}
