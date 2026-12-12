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
// call through to Tauri's commands for. Instead it falls back to
// `web-crypto-vault.ts`: `localStorage` still holds the stored bytes (no
// Rust process here to hold them instead), but wrapped under a
// non-extractable `CryptoKey` rather than written in the clear -- see
// that module's header comment for why that's a real encryption-at-rest
// boundary and not just moving the same plaintext around. A value from
// before that module existed (or from a browser where it genuinely can't
// be used -- see its own `isAvailable`) is still read and used exactly as
// before; `getItem` below self-heals it into the wrapped format in the
// background rather than requiring a dedicated migration.
import { invoke } from '@tauri-apps/api/core';
import * as webCryptoVault from './web-crypto-vault';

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
  let raw: string | null;
  try {
    raw = localStorage.getItem(key);
  } catch {
    return null;
  }
  if (raw === null) return null;
  if (!webCryptoVault.isWrapped(raw)) {
    // A pre-existing plaintext value (or `web-crypto-vault.ts` genuinely
    // unavailable in this browser) -- return it as-is, the same value a
    // caller would have gotten before this module's vault existed, and
    // try to upgrade it into the wrapped format for next time. Fire-and-
    // forget: this read must not block on (or fail because of) the
    // write-back, and a failed upgrade just means this value stays
    // plaintext a while longer, not a lost or corrupted read.
    webCryptoVault
      .isAvailable()
      .then((available) => (available ? webCryptoVault.wrap(raw as string) : null))
      .then((wrapped) => {
        if (wrapped) localStorage.setItem(key, wrapped);
      })
      .catch(() => {
        /* best-effort upgrade; the plaintext value this call already returned is unaffected */
      });
    return raw;
  }
  // Wrapped but undecryptable (lost/corrupted vault key, tampered value)
  // is treated the same as "nothing stored" -- there is no safe fallback
  // to plaintext for a value that was deliberately encrypted.
  return await webCryptoVault.unwrap(raw);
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
  // Wrap before writing whenever the vault is usable here; fall back to
  // plain `localStorage` (today's pre-existing behavior) only when it
  // genuinely isn't -- an old/unusual browser, or IndexedDB/WebCrypto
  // disabled -- rather than losing the write outright.
  const wrapped = (await webCryptoVault.isAvailable()) ? await webCryptoVault.wrap(value).catch(() => null) : null;
  localStorage.setItem(key, wrapped ?? value);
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
