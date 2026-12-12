// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Encrypted-at-rest storage for `secure-storage.ts`'s web-build fallback
// (no Tauri backend, so no `src-tauri/src/secure_storage.rs` Stronghold
// vault to call through to -- see that module's header comment for the
// full split). Without this, the web build's private-key material (the
// long-term X25519 identity key, the Double Ratchet signing/signed-prekey/
// one-time-prekey/ML-KEM private keys) sat in plain `localStorage`, which
// is a CWE-312 "clear-text storage of sensitive information" on any
// deployment target, web build included -- CodeQL's
// `js/clear-text-storage-of-sensitive-data` query flags exactly this.
//
// There is still no Rust process on the web build to hold a vault
// password outside the page's own origin, so this can't just be
// `secure_storage.rs` ported to TypeScript -- any symmetric key this
// module generated and stored itself, in the clear, anywhere JS can read
// it back out as raw bytes, would just move the same problem one level
// down (encrypting a secret with a key that's exactly as exposed as the
// secret was is not a fix). Instead this uses the Web Crypto API's
// non-extractable `CryptoKey` support: a key generated with
// `extractable: false` can be used (via `SubtleCrypto.encrypt`/`.decrypt`)
// but its raw bytes can never be read out by ANY script, including this
// one, in this or any other tab -- there is no API that returns them. Per
// the WebCrypto spec and every major engine's implementation, a
// non-extractable key persisted via IndexedDB's structured-clone support
// is kept wrapped by the browser's own OS-backed key storage when the
// browser itself persists it to disk (the same mechanism browsers already
// use to protect, say, a WebAuthn platform credential's key material) --
// so an attacker who copies this profile's files wholesale off disk (the
// actual CWE-312 "accessible to an attacker who gains access to the
// storage" threat model) gets ciphertext plus an opaque, OS-wrapped key
// handle, not the key itself.
//
// **What this does NOT fix, same residual case `secure_storage.rs`
// documents for the Tauri vault:** a sufficiently capable in-session XSS
// that can call `SubtleCrypto.decrypt` using this module's own stored key
// handle can still decrypt a value, the same way it could already read
// plain `localStorage` before. Non-extractability stops a script from
// exporting the raw key, not from asking the browser to use it. Closing
// that needs the encryption/signing *operations* themselves moved
// somewhere a same-origin script can't reach at all, which this
// deployment target has no equivalent of (no Rust process, no OS
// keychain this JS can broker through) -- out of scope here, same as it
// is for the Tauri vault.
//
// --- Backward compatibility with existing plaintext values ----------------
//
// `crypto.ts`'s identity private key (and, as of this file's sibling
// change, every private key `ratchet.ts` manages) has been going through
// `secure-storage.ts`'s web-build fallback in PLAIN `localStorage` since
// before this module existed -- so an already-registered web-build
// install has real plaintext sitting under these keys today. `wrap`'s
// output is always prefixed with `VAULT_PREFIX`, which a raw base64 key
// (or this module's own JSON one-time-prekey/retired-prekey arrays, which
// start with `[` or are otherwise never `:`-containing base64) can never
// collide with -- so `unwrap` treats anything without that prefix as a
// pre-existing plaintext value, returns it as-is (nothing is lost or
// bricked), and opportunistically re-encrypts it in the background so the
// NEXT read/write for that key is wrapped. There is no dedicated migration
// step; the store simply heals itself one key at a time as each is read.

const DB_NAME = 'svalinn-secure-vault';
const DB_VERSION = 1;
const STORE_NAME = 'keys';
const VAULT_KEY_ID = 'vault-key';
const VAULT_PREFIX = 'svvault1:';

/** AES-GCM-256; 12 bytes is the standard, recommended nonce size for
 * AES-GCM (a longer one is accepted but costs an extra internal hash
 * step for no benefit here) -- NIST SP 800-38D. */
const AES_ALGO = 'AES-GCM';
const IV_BYTES = 12;

let dbPromise: Promise<IDBDatabase> | null = null;

/** Opens (creating on first use) this device's key-vault database.
 * Memoized per module instance, same pattern as `message-history.ts`'s
 * `openDb` -- every caller in this tab/process shares one connection.
 * Rejects if IndexedDB genuinely isn't available here; every public
 * function below treats that as "no vault available right now" rather
 * than letting it become an uncaught error that could block reading or
 * sending a message. */
function openDb(): Promise<IDBDatabase> {
  if (!dbPromise) {
    dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      if (typeof indexedDB === 'undefined') {
        reject(new Error('IndexedDB is not available in this environment'));
        return;
      }
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error ?? new Error('Failed to open the secure-vault key database'));
    });
  }
  return dbPromise;
}

function withStore<T>(mode: IDBTransactionMode, fn: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, mode);
        const request = fn(tx.objectStore(STORE_NAME));
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error ?? new Error('IndexedDB request failed'));
      })
  );
}

function generateVaultKey(): Promise<CryptoKey> {
  // `extractable: false` is the entire point -- see this file's header
  // comment. Usable for encrypt/decrypt only; this key never needs to
  // sign or derive anything else.
  return crypto.subtle.generateKey({ name: AES_ALGO, length: 256 }, false, ['encrypt', 'decrypt']);
}

let vaultKeyPromise: Promise<CryptoKey> | null = null;

/** Returns this device's one AES-GCM vault key, generating and persisting
 * it (via IndexedDB's structured-clone support for non-extractable
 * `CryptoKey`s -- see this file's header comment) on first use. Memoized
 * in-memory per module instance, same as `openDb`'s connection, so
 * repeated calls within one tab/session don't re-open IndexedDB each
 * time.
 *
 * Two tabs (or two launches) racing to do this for the first time ever is
 * handled with `add` (not `put`): whichever tab's `add` lands first wins
 * and every other tab's `add` rejects with a `ConstraintError` (the key
 * already exists), at which point that tab discards the key it generated
 * and re-reads the winner's instead -- no separate claim/mutex dance
 * needed, since IndexedDB's own per-key uniqueness constraint already
 * gives exactly one winner for free. */
function ensureVaultKey(): Promise<CryptoKey> {
  if (!vaultKeyPromise) {
    vaultKeyPromise = (async () => {
      const existing = await withStore<CryptoKey | undefined>('readonly', (store) => store.get(VAULT_KEY_ID));
      if (existing) return existing;

      const generated = await generateVaultKey();
      try {
        await withStore('readwrite', (store) => store.add(generated, VAULT_KEY_ID));
        return generated;
      } catch {
        // Lost the race: another tab's `add` already landed between our
        // `get` above and this `add`. Re-read rather than erroring --
        // the winning key is just as usable as the one we generated.
        const winner = await withStore<CryptoKey | undefined>('readonly', (store) => store.get(VAULT_KEY_ID));
        if (!winner) throw new Error('Lost the vault-key creation race but no key was found afterward');
        return winner;
      }
    })().catch((err) => {
      vaultKeyPromise = null;
      throw err;
    });
  }
  return vaultKeyPromise;
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** True if `value` is already this module's own wrapped format, as
 * opposed to a pre-existing plaintext value from before this module
 * existed -- see this file's header comment on backward compatibility.
 * Exported only for `secure-storage.ts`'s own best-effort "don't bother
 * re-wrapping what's already wrapped" check; everything else here is
 * reached through `wrap`/`unwrap` alone. */
export function isWrapped(value: string): boolean {
  return value.startsWith(VAULT_PREFIX);
}

/** Encrypts `plaintext` under this device's vault key, returning a string
 * safe to hand to `localStorage.setItem` as-is. Throws if a vault key
 * genuinely isn't obtainable here (IndexedDB/WebCrypto unavailable or
 * broken) -- callers decide what "can't wrap" should fall back to, same
 * as `secure-storage.ts` already decides for every other storage failure
 * in this subsystem. */
export async function wrap(plaintext: string): Promise<string> {
  const key = await ensureVaultKey();
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: AES_ALGO, iv }, key, new TextEncoder().encode(plaintext))
  );
  const combined = new Uint8Array(iv.length + ciphertext.length);
  combined.set(iv, 0);
  combined.set(ciphertext, iv.length);
  return VAULT_PREFIX + toBase64(combined);
}

/** Decrypts a value previously returned by `wrap`. Returns `null` (never
 * throws) on any failure -- wrong/missing key, corrupted value, or a
 * value that was never actually wrapped in the first place -- so a
 * caller's read path degrades the same way every other decrypt-ish
 * function in this codebase does (`decryptFromSender`, `decapsulate`,
 * ...): a bad value becomes "nothing usable here", never a crash. Callers
 * that need to tell "wrapped but undecryptable" apart from "never
 * wrapped" should check `isWrapped` first, same as `unwrap`'s own callers
 * in `secure-storage.ts` do. */
export async function unwrap(wrapped: string): Promise<string | null> {
  if (!isWrapped(wrapped)) return null;
  try {
    const key = await ensureVaultKey();
    const combined = fromBase64(wrapped.slice(VAULT_PREFIX.length));
    const iv = combined.slice(0, IV_BYTES);
    const ciphertext = combined.slice(IV_BYTES);
    const plaintextBytes = await crypto.subtle.decrypt({ name: AES_ALGO, iv }, key, ciphertext);
    return new TextDecoder().decode(plaintextBytes);
  } catch {
    return null;
  }
}

/** Whether this module can actually be used here -- IndexedDB and
 * `crypto.subtle` both exist. `crypto.subtle` specifically requires a
 * secure context (HTTPS, or `localhost`/a loopback address, which every
 * major browser treats as secure for this purpose); a deployment that
 * somehow serves the web build over plain HTTP would fail this check,
 * same as it already fails to get a usable `crypto.subtle` for anything
 * else in this app. Checked once per module instance, same memoization
 * reasoning as `ensureVaultKey`. */
let availablePromise: Promise<boolean> | null = null;
export function isAvailable(): Promise<boolean> {
  if (!availablePromise) {
    availablePromise = (async () => {
      if (typeof indexedDB === 'undefined' || typeof crypto === 'undefined' || !crypto.subtle) return false;
      try {
        await ensureVaultKey();
        return true;
      } catch {
        return false;
      }
    })();
  }
  return availablePromise;
}
