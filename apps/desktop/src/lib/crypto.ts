// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// End-to-end encryption for direct messages: X25519 key agreement +
// XSalsa20-Poly1305 (libsodium's `crypto_box` construction, via
// libsodium-wrappers). The server only ever sees ciphertext and public
// keys -- private keys never leave this client, on any code path, ever.
//
// Per-device model: every device a user logs in on generates and keeps its
// OWN keypair, forever. There is no way to move a private key to another
// device -- a second device is just a second, independent identity that
// has to be encrypted to separately. See `lib/devices.ts` for registering/
// listing/removing devices and discovering a conversation's participant
// devices.
import sodium from 'libsodium-wrappers-sumo';
import { registerDevice } from './devices';
import { withTimeout, TimeoutError } from './timeout';
import { getCurrentUser } from './auth';
import * as secureStorage from './secure-storage';

const PUBLIC_KEY_STORAGE_KEY = 'svalinn_e2ee_public_key';
// The private half lives in `secure-storage.ts` (an encrypted Stronghold
// vault under Tauri, falling back to this same `localStorage` key on the
// web build) rather than in plain `localStorage` -- see that module's
// header comment for why. Everything else in this file (public key,
// device id, owner marker, cross-tab setup claim) is NOT secret, so it
// stays in ordinary `localStorage`: there's no confidentiality benefit to
// moving it, and keeping the device id synchronously readable (see
// `getMyDeviceId`) matters for at least one hot, non-async call site.
const PRIVATE_KEY_STORAGE_KEY = 'svalinn_e2ee_private_key';
const DEVICE_ID_STORAGE_KEY = 'svalinn_e2ee_device_id';
/** Which account this localStorage identity was generated for -- see
 * `ownerMatchesCurrentUser`'s doc comment for why this exists. */
const OWNER_USER_ID_STORAGE_KEY = 'svalinn_e2ee_owner_user_id';

export interface DeviceKeypair {
  publicKey: string;
  privateKey: string;
  /** This device's own id, as returned by `POST /users/me/devices`. Used
   * to pick this device's own ciphertext out of a fan-out message, and to
   * manage (rename/remove) this device from the devices settings UI. */
  deviceId: string;
}

// --- Distinct, non-conflated failure modes --------------------------------
//
// Everything below used to end up as a bare `Error` (or wasn't caught at
// all), which meant a genuine bug -- libsodium's WASM module never loading,
// `localStorage` being unavailable, a device-registration request that
// keeps failing -- looked, to a caller, exactly like any other rejected
// promise. That's fine for "retry and move on" logic, but it's not enough
// for UI that's supposed to tell a user (or a test) WHY encrypted messaging
// isn't working right now. These classes exist so call sites can tell "the
// crypto library itself is broken" apart from "this device couldn't be
// registered" apart from "unexpected error", instead of guessing from a
// free-text message.

/** The libsodium WASM module never finished loading (or threw while
 * loading) -- e.g. a webview without real WASM support, a blocked/corrupt
 * asset, or a CSP that forbids it. Nothing that depends on `sodium` can
 * work at all until this is fixed; there is no key-specific recovery from
 * it. */
export class CryptoLibraryError extends Error {
  constructor(message = 'The encryption library failed to load.') {
    super(message);
    this.name = 'CryptoLibraryError';
  }
}

/** This device couldn't be prepared for encrypted messaging for a reason
 * that has nothing to do with any particular key or passphrase -- e.g.
 * `localStorage` is unavailable/full/disabled (private/incognito-like
 * webview modes), or the device-registration request to the server kept
 * failing. Distinct from `CryptoLibraryError`: the crypto library itself
 * is fine, this device specifically just isn't set up. */
export class DeviceSetupError extends Error {
  constructor(message = 'This device could not be set up for encrypted messaging.') {
    super(message);
    this.name = 'DeviceSetupError';
  }
}

/** How long we're willing to wait for libsodium's WASM module to finish
 * initializing before giving up and surfacing `CryptoLibraryError`, rather
 * than leaving every caller (device setup, recovery, every DM view) stuck
 * on a promise that may simply never resolve. */
const SODIUM_READY_TIMEOUT_MS = 8000;

let readyPromise: Promise<void> | null = null;

/** Resolves once libsodium's WASM module has finished loading, or rejects
 * with `CryptoLibraryError` if it hasn't within `SODIUM_READY_TIMEOUT_MS`.
 * A timeout here doesn't cancel the real `sodium.ready` -- if it later
 * resolves on its own, the NEXT call to `ready()` (this promise is reset on
 * failure) picks it up immediately instead of staying stuck forever. */
function ready(): Promise<void> {
  if (!readyPromise) {
    readyPromise = withTimeout(
      sodium.ready,
      SODIUM_READY_TIMEOUT_MS,
      'The encryption library took too long to load.'
    ).catch((err) => {
      readyPromise = null;
      throw err instanceof CryptoLibraryError
        ? err
        : new CryptoLibraryError(err instanceof TimeoutError ? err.message : undefined);
    });
  }
  return readyPromise;
}

/** `localStorage.setItem`/`.getItem` can throw synchronously -- full quota,
 * disabled storage, or some private/incognito-like webview modes reject it
 * outright. Checked once, up front, so a broken store surfaces as one clear
 * `DeviceSetupError` instead of a confusing failure deep inside whichever
 * `localStorage` call happened to run first. */
let keypairPromise: Promise<DeviceKeypair> | null = null;

function checkStorageAvailable(): void {
  const probeKey = '__svalinn_storage_probe__';
  try {
    localStorage.setItem(probeKey, '1');
    localStorage.removeItem(probeKey);
  } catch {
    throw new DeviceSetupError(
      'This device cannot store an encryption key (local storage is unavailable, full, or disabled).'
    );
  }
}

/** True unless this localStorage identity was recorded as belonging to a
 * DIFFERENT, currently-logged-in account than the one asking.
 *
 * The per-device model (this file's header comment) was written assuming
 * one account per browser/install forever -- "a different device
 * (different browser profile, different install, cleared localStorage,
 * ...) always gets its own independent keypair". That assumption silently
 * breaks the moment a SECOND account logs in on the same shared
 * browser/install without the first one's local storage ever being
 * cleared: `logout()` (see `api.ts`'s `clearSession`) only clears the
 * session tokens, not this identity, so the next account to log in here
 * would otherwise inherit the PREVIOUS account's device keypair wholesale
 * -- including its private key -- via `readStoredKeypair` below, with no
 * indication anything was wrong. Worse, since `ratchet.ts`'s own signing
 * identity and `message-history.ts`'s cache both derive from or are keyed
 * independently of this keypair, the same leak would extend to a
 * Double-Ratchet signing/prekey identity and locally-cached decrypted
 * message plaintext too (see `recovery.ts`'s `forgetLocalDeviceIdentity`
 * orchestration, which this function's own export,
 * `storedDeviceOwnerUserId`, feeds into).
 *
 * A key stored before this field existed (pre-existing installs) has no
 * recorded owner -- treated as "assume valid" rather than forcing every
 * existing single-account install to silently re-register its device on
 * next launch, same backward-compatibility stance `ratchet.ts` takes for
 * its own `myIdentityPublicKey` field. Likewise, if there's no
 * currently-logged-in account to compare against (shouldn't happen in
 * practice -- every caller here runs only once logged in), this doesn't
 * invalidate anything either; there's nothing to compare. */
function ownerMatchesCurrentUser(): boolean {
  let ownerUserId: string | null;
  try {
    ownerUserId = localStorage.getItem(OWNER_USER_ID_STORAGE_KEY);
  } catch {
    return true;
  }
  if (!ownerUserId) return true;
  const currentUserId = getCurrentUser()?.id ?? null;
  if (!currentUserId) return true;
  return ownerUserId === currentUserId;
}

async function readStoredKeypair(): Promise<DeviceKeypair | null> {
  try {
    const publicKey = localStorage.getItem(PUBLIC_KEY_STORAGE_KEY);
    const deviceId = localStorage.getItem(DEVICE_ID_STORAGE_KEY);
    // Read the (non-secret) public key/device id first and only reach for
    // the vault if both are actually present -- skips an async round trip
    // to secure storage on the common "nothing set up yet" path.
    if (!publicKey || !deviceId) return null;
    const privateKey = await secureStorage.getItem(PRIVATE_KEY_STORAGE_KEY);
    if (!privateKey) return null;
    if (!ownerMatchesCurrentUser()) return null;
    return { publicKey, privateKey, deviceId };
  } catch {
    // Treated as "nothing stored yet" here -- `ensureDeviceKeypair` always
    // runs `checkStorageAvailable()` before it would try to persist a new
    // key, so a genuinely broken store still surfaces as `DeviceSetupError`
    // rather than silently regenerating a key every call.
    return null;
  }
}

/** Which account's device this browser's local E2EE identity was last
 * generated or recovered for, if recorded -- null if there's no local
 * keypair yet, or it predates `OWNER_USER_ID_STORAGE_KEY`. Exported so
 * `recovery.ts` can detect, in ONE place, whether the account now logging
 * in differs from whoever this device identity actually belongs to --
 * see `ownerMatchesCurrentUser`'s doc comment. */
export function storedDeviceOwnerUserId(): string | null {
  try {
    return localStorage.getItem(OWNER_USER_ID_STORAGE_KEY);
  } catch {
    return null;
  }
}

/** Records which account this browser's local E2EE identity belongs to.
 * Called every time a keypair is persisted (freshly generated or
 * recovered from a backup) so a later login from a DIFFERENT account on
 * this same browser can be detected -- see `ownerMatchesCurrentUser`. A
 * failure here is best-effort, same as every other local write in this
 * module: at worst it just means this particular keypair is grandfathered
 * in (treated as ownerless, see `ownerMatchesCurrentUser`) rather than
 * tagged, not that anything breaks outright. */
function recordDeviceOwner(): void {
  const currentUserId = getCurrentUser()?.id;
  if (!currentUserId) return;
  try {
    localStorage.setItem(OWNER_USER_ID_STORAGE_KEY, currentUserId);
  } catch {
    /* best-effort */
  }
}

/** Wipes this browser's local E2EE identity (keypair + device id + owner
 * marker) outright, and resets the in-memory promise so the very next
 * `ensureDeviceKeypair()` call generates and registers a genuinely new
 * device rather than replaying a cached promise for an account that just
 * logged out. Called by `recovery.ts` specifically when it detects (via
 * `storedDeviceOwnerUserId`) that a different account has just logged in
 * on this browser than whoever this identity belongs to -- see
 * `ownerMatchesCurrentUser`'s doc comment for the full scenario this
 * guards against. Not the same thing as merely losing storage access,
 * which `readStoredKeypair`'s own error handling already treats as
 * "nothing stored" without actively deleting anything. */
export async function forgetLocalDeviceIdentity(): Promise<void> {
  keypairPromise = null;
  await secureStorage.removeItem(PRIVATE_KEY_STORAGE_KEY).catch(() => {
    /* best-effort, same as every other local write in this module */
  });
  try {
    localStorage.removeItem(PUBLIC_KEY_STORAGE_KEY);
    localStorage.removeItem(DEVICE_ID_STORAGE_KEY);
    localStorage.removeItem(OWNER_USER_ID_STORAGE_KEY);
  } catch {
    /* best-effort, same as every other local write in this module */
  }
}

// --- Cross-tab/window setup leadership (confidentiality-review followup
// cases 12-13: "device-identity-split during overlapping registration") ---
//
// `keypairPromise` above only dedupes overlapping `ensureDeviceKeypair()`
// calls WITHIN one already-running page: it's a plain module-level
// variable, reset to nothing every time this module is freshly loaded. Two
// browser tabs on the same origin -- or, before the Tauri single-instance
// guard added alongside this, two separate launches of the desktop app --
// are two entirely separate instances of this module, each with its OWN
// `keypairPromise`, sharing only the one `localStorage` backing store
// between them. If both reach `ensureDeviceKeypair()` before either has
// persisted a keypair (the common case: right after first login on a
// brand-new install, nothing saved yet), each one independently generates
// a keypair and registers it as a brand-new device with the server --
// splitting what the user thinks of as one install into two separate
// device registrations. Only one of the two ever ends up referenced by
// `localStorage` afterwards (whichever written last); the other is an
// orphaned registration nobody holds the private key for, and anyone who
// starts an encrypted session with it can never be decrypted by.
//
// The guard below is a simple claim-and-settle mutex built entirely out of
// `localStorage`, since that's the one thing guaranteed to be shared and
// available everywhere this runs (unlike, say, the Web Locks API, whose
// support varies across the different native webviews Tauri uses per
// platform). It does NOT need to be clever about who "wins" -- only that
// every tab racing for it agrees on the SAME single winner, which a
// write-then-settle-then-reread step gives for free: after the settle
// window, every racing tab reads the exact same final value from the one
// shared store, even though none of them individually knows whose write
// happened last.
const SETUP_CLAIM_STORAGE_KEY = 'svalinn_e2ee_setup_claim';
/** How long to wait after writing our own claim before checking whether
 * it's still ours -- just long enough for another tab's near-simultaneous
 * write (if any) to land in the same shared store first. */
const SETUP_CLAIM_SETTLE_MS = 75;
/** A claim older than this is treated as abandoned (the tab that made it
 * crashed, was closed, or got stuck) rather than still in progress.
 * Comfortably longer than `ready()`'s and `registerDevice`'s own timeouts
 * combined (8s + 10s), so a claim never goes stale while its owner is
 * still legitimately working. */
const SETUP_CLAIM_STALE_MS = 30_000;
/** How long a tab that lost the claim will wait for the winning tab's
 * keypair to actually show up in `localStorage` before giving up and
 * trying to claim leadership itself. Matches `SETUP_CLAIM_STALE_MS`: no
 * point waiting longer than it takes for an abandoned claim to expire. */
const SETUP_CLAIM_WAIT_TIMEOUT_MS = 30_000;
const SETUP_CLAIM_POLL_MS = 100;
/** Bounds how many times a tab will retry claiming leadership after a wait
 * times out, so a doubly-stuck pair of tabs eventually gives up and
 * proceeds (worst case: today's pre-existing behavior, a second device
 * registration) rather than one of them hanging forever. */
const SETUP_CLAIM_MAX_ATTEMPTS = 2;

interface SetupClaim {
  token: string;
  claimedAt: number;
}

function readSetupClaim(): SetupClaim | null {
  try {
    const raw = localStorage.getItem(SETUP_CLAIM_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (typeof parsed?.token !== 'string' || typeof parsed?.claimedAt !== 'number') return null;
    return parsed;
  } catch {
    return null;
  }
}

function randomSetupToken(): string {
  // Just needs to be distinguishable from another tab's token, not
  // cryptographically unpredictable -- no reason to wait on sodium.ready()
  // here before either tab even has a keypair yet.
  return typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`;
}

/** Attempts to become the one tab responsible for generating and
 * registering a brand-new device keypair. Returns a claim token if this
 * call won (the caller must pass it to `clearSetupClaim` once setup
 * finishes, success or failure), or null if another tab's claim is
 * active. See the block comment above for why the write-then-settle step
 * is needed instead of a plain check-then-write. */
async function claimSetupLeadership(): Promise<string | null> {
  const existing = readSetupClaim();
  if (existing && Date.now() - existing.claimedAt < SETUP_CLAIM_STALE_MS) {
    return null;
  }
  const token = randomSetupToken();
  try {
    localStorage.setItem(SETUP_CLAIM_STORAGE_KEY, JSON.stringify({ token, claimedAt: Date.now() }));
  } catch {
    return null; // storage is broken; `checkStorageAvailable()` will have already caught this
  }
  await new Promise((resolve) => setTimeout(resolve, SETUP_CLAIM_SETTLE_MS));
  const settled = readSetupClaim();
  return settled?.token === token ? token : null;
}

function clearSetupClaim(token: string): void {
  try {
    // Only clear if it's still ours -- if our claim went stale and another
    // tab has since taken over, clearing it out from under that tab would
    // reopen the exact race this exists to close.
    if (readSetupClaim()?.token === token) localStorage.removeItem(SETUP_CLAIM_STORAGE_KEY);
  } catch {
    /* best-effort; a leftover claim just expires on its own via SETUP_CLAIM_STALE_MS */
  }
}

/** Waits for whichever tab currently holds setup leadership to finish and
 * persist a keypair, so this tab can adopt the SAME one instead of
 * generating its own. Returns null (not an error) if nothing showed up
 * within the timeout -- the caller falls back to trying for leadership
 * itself, treating the other tab as stuck or gone rather than waiting on
 * it forever. */
async function waitForKeypairFromAnotherTab(): Promise<DeviceKeypair | null> {
  const deadline = Date.now() + SETUP_CLAIM_WAIT_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const found = await readStoredKeypair();
    if (found) return found;
    await new Promise((resolve) => setTimeout(resolve, SETUP_CLAIM_POLL_MS));
  }
  return null;
}

/**
 * True if this device already has a local keypair (whether generated here
 * or restored via `lib/recovery.ts`). Callers decide *before* calling
 * `ensureDeviceKeypair()` whether they need to offer passphrase recovery
 * first -- see `App.svelte`'s `setupDeviceEncryption()`, which checks this
 * before ever generating a fresh key. Async since the private half now
 * lives behind `secure-storage.ts`'s (possibly out-of-process) vault
 * rather than being a plain synchronous `localStorage` read -- every call
 * site already awaits this from within an async function.
 */
export async function hasLocalKeypair(): Promise<boolean> {
  return (await readStoredKeypair()) !== null;
}

/** A reasonable default label for a newly-registered device. The user can
 * rename it later from the devices settings UI. */
function defaultDeviceLabel(): string {
  const platform = (typeof navigator !== 'undefined' && navigator.platform) || 'Device';
  return `${platform} - ${new Date().toLocaleDateString()}`;
}

/**
 * Returns this device's own X25519 keypair and device id (base64-encoded
 * keys), generating a keypair and registering a new device with the
 * server on first use. The private key is stored only in `secure-storage.ts`'s
 * vault (an encrypted-at-rest Stronghold snapshot under Tauri; `localStorage`
 * as a fallback on the web build -- see that module's header comment) and
 * is never sent anywhere -- only the public half is ever part of a request
 * body.
 *
 * Per-device model: calling this again on the same device just returns
 * the existing keypair/device id without registering again. A different
 * device (different browser profile, different install, cleared
 * localStorage, ...) always gets its own independent keypair and its own
 * `device_id` -- there is no shared "the user's key", only "this device's
 * key".
 *
 * Guards against two TABS of the same browser (and, before Tauri's
 * single-instance plugin, two LAUNCHES of the desktop app) racing to do
 * this at once and each registering their own separate device for what's
 * really one install -- see the "Cross-tab/window setup leadership" block
 * comment above `claimSetupLeadership` for the full scenario
 * (confidentiality-review followup cases 12-13).
 */
export function ensureDeviceKeypair(): Promise<DeviceKeypair> {
  if (!keypairPromise) {
    keypairPromise = (async () => {
      const existing = await readStoredKeypair();
      if (existing) return existing;

      // Fail fast and clearly if this device simply can't persist a key at
      // all, rather than generating one, registering it with the server,
      // and only THEN discovering `localStorage.setItem` throws -- that
      // would leave an orphaned registration server-side for no benefit.
      checkStorageAvailable();

      let claimToken: string | null = null;
      for (let attempt = 0; attempt < SETUP_CLAIM_MAX_ATTEMPTS && !claimToken; attempt++) {
        claimToken = await claimSetupLeadership();
        if (!claimToken) {
          const theirs = await waitForKeypairFromAnotherTab();
          if (theirs) return theirs;
          // Timed out waiting -- the other tab's claim is now stale (see
          // SETUP_CLAIM_STALE_MS/SETUP_CLAIM_WAIT_TIMEOUT_MS), so loop
          // around and try to claim leadership ourselves instead of
          // proceeding unprotected.
        }
      }
      // Still no claim after retrying: both attempts found an apparently-
      // live claim that never produced a keypair. Rather than hang this
      // tab forever, fall through and attempt setup ourselves -- worst
      // case this reproduces today's pre-fix behavior (a second device
      // registration), which is strictly better than leaving the user
      // stuck on a setup screen indefinitely.

      try {
        await ready();
        const generated = sodium.crypto_box_keypair();
        const publicKey = sodium.to_base64(generated.publicKey, sodium.base64_variants.ORIGINAL);
        const privateKey = sodium.to_base64(generated.privateKey, sodium.base64_variants.ORIGINAL);

        // Register before persisting locally: if registration fails, nothing
        // is written to localStorage, so the next call starts over instead of
        // treating this device as "set up" with a key/id the server never saw.
        let deviceId: string;
        try {
          deviceId = await registerDevice(publicKey, defaultDeviceLabel());
        } catch (err) {
          throw new DeviceSetupError(
            err instanceof Error ? `Failed to register this device: ${err.message}` : 'Failed to register this device.'
          );
        }

        try {
          // Private key first: if the vault write fails, nothing below
          // leaves a public key/device id pointing at a key this device
          // can no longer prove it holds.
          await secureStorage.setItem(PRIVATE_KEY_STORAGE_KEY, privateKey);
          localStorage.setItem(PUBLIC_KEY_STORAGE_KEY, publicKey);
          localStorage.setItem(DEVICE_ID_STORAGE_KEY, deviceId);
        } catch {
          throw new DeviceSetupError(
            'This device cannot store an encryption key (local storage is unavailable, full, or disabled).'
          );
        }
        recordDeviceOwner();

        return { publicKey, privateKey, deviceId };
      } finally {
        if (claimToken) clearSetupClaim(claimToken);
      }
    })().catch((err) => {
      // Don't leave future callers stuck on a permanently rejected promise --
      // let the next call retry from scratch.
      keypairPromise = null;
      throw err;
    });
  }
  return keypairPromise;
}

/**
 * Adopts a keypair recovered from a passphrase backup (see
 * `lib/recovery.ts`) as THIS device's keypair: persists it (the private
 * half via `secure-storage.ts`, same as a freshly-generated one) and
 * primes the in-memory promise so any later `ensureDeviceKeypair()` call
 * just returns it instead of generating a new key.
 *
 * Callers choose `deviceId` themselves (see `lib/recovery.ts`'s
 * `restoreFromBackup`): either the ORIGINAL device id the backup was made
 * under (if that device is still registered server-side -- the common
 * case), or a freshly re-registered one (if the original registration was
 * since removed). Either way, by the time this is called the device id
 * passed in is already valid server-side -- this function only ever
 * writes local storage, it never talks to the network itself.
 */
export async function adoptRecoveredKeypair(keypair: DeviceKeypair): Promise<void> {
  await secureStorage.setItem(PRIVATE_KEY_STORAGE_KEY, keypair.privateKey);
  localStorage.setItem(PUBLIC_KEY_STORAGE_KEY, keypair.publicKey);
  localStorage.setItem(DEVICE_ID_STORAGE_KEY, keypair.deviceId);
  recordDeviceOwner();
  keypairPromise = Promise.resolve(keypair);
}

/**
 * This device's own id, if `ensureDeviceKeypair` has already resolved at
 * least once (and localStorage hasn't been cleared since). Synchronous, for
 * call sites that just need to filter/tag by device id and can't await --
 * e.g. the WebSocket message handler picking this device's entry out of a
 * fan-out broadcast. Returns `null` if the device isn't set up yet; callers
 * should treat that the same as "no matching entry", never as "use some
 * other device's".
 */
export function getMyDeviceId(): string | null {
  try {
    return localStorage.getItem(DEVICE_ID_STORAGE_KEY);
  } catch {
    return null;
  }
}

/**
 * Encrypts `plaintext` for `recipientPublicKeyBase64` using this device's
 * private key, with a fresh random nonce. Never reuse a nonce across calls
 * -- `crypto_box_easy`'s security depends on each nonce being used at most
 * once for a given key pair, which is why a new one is generated here every
 * time rather than being passed in.
 */
export function encryptForRecipient(
  plaintext: string,
  recipientPublicKeyBase64: string,
  myPrivateKeyBase64: string
): { ciphertext: string; nonce: string } {
  const recipientPublicKey = sodium.from_base64(recipientPublicKeyBase64, sodium.base64_variants.ORIGINAL);
  const myPrivateKey = sodium.from_base64(myPrivateKeyBase64, sodium.base64_variants.ORIGINAL);
  const nonceBytes = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);

  const ciphertextBytes = sodium.crypto_box_easy(
    sodium.from_string(plaintext),
    nonceBytes,
    recipientPublicKey,
    myPrivateKey
  );

  return {
    ciphertext: sodium.to_base64(ciphertextBytes, sodium.base64_variants.ORIGINAL),
    nonce: sodium.to_base64(nonceBytes, sodium.base64_variants.ORIGINAL),
  };
}

/**
 * Decrypts a message encrypted with `encryptForRecipient`. Returns `null`
 * (rather than throwing) if decryption fails -- wrong key, tampered
 * ciphertext, or wrong nonce -- so a bad message never crashes the UI.
 *
 * X25519 key agreement is symmetric: `shared_secret(my_private, their_public)
 * == shared_secret(their_private, my_public)`. That means the sender of a
 * message can decrypt their own sent ciphertext using the very same
 * (recipient_public_key, my_private_key) pair used to encrypt it. So for
 * every message in a 1-on-1 conversation -- whether sent by you or
 * received from the other person -- decrypt it with (the OTHER
 * participant's public key, MY OWN private key). There's no need to track
 * "whose key to use" per message.
 */
export function decryptFromSender(
  ciphertextBase64: string,
  nonceBase64: string,
  otherPartyPublicKeyBase64: string,
  myPrivateKeyBase64: string
): string | null {
  // Two genuinely different failure points, kept in separate try/catches
  // purely so the console log can say which one actually happened --
  // decoding four base64 strings should essentially never fail unless a
  // `message_recipients` row (or this device's own stored key) is corrupt,
  // whereas `crypto_box_open_easy` rejecting is the ordinary, expected
  // "wrong key/tampered ciphertext" case. Both still resolve to the exact
  // same `null` return (there's no safe way to show "corrupt" vs "wrong
  // key" differently in a message bubble without leaking more than we
  // should), so this changes nothing about behavior -- only about what
  // shows up in the console when diagnosing a real bug.
  let ciphertext: Uint8Array, nonce: Uint8Array, otherPartyPublicKey: Uint8Array, myPrivateKey: Uint8Array;
  try {
    ciphertext = sodium.from_base64(ciphertextBase64, sodium.base64_variants.ORIGINAL);
    nonce = sodium.from_base64(nonceBase64, sodium.base64_variants.ORIGINAL);
    otherPartyPublicKey = sodium.from_base64(otherPartyPublicKeyBase64, sodium.base64_variants.ORIGINAL);
    myPrivateKey = sodium.from_base64(myPrivateKeyBase64, sodium.base64_variants.ORIGINAL);
  } catch (err) {
    console.warn('Could not decode a DM for decryption (malformed base64 -- likely a corrupt row):', err);
    return null;
  }

  try {
    const plaintextBytes = sodium.crypto_box_open_easy(ciphertext, nonce, otherPartyPublicKey, myPrivateKey);
    return sodium.to_string(plaintextBytes);
  } catch {
    // Expected, ordinary failure: wrong key, tampered ciphertext, or wrong
    // nonce. Not logged as an error -- this happens routinely for anyone's
    // own non-matching history and isn't a sign of a bug.
    return null;
  }
}

// --- File attachment encryption -------------------------------------------
//
// Re-encrypting a whole file once per recipient device (the way
// `encryptForRecipient` handles short message text above) would mean
// uploading/storing N copies of a potentially large file. Instead this uses
// hybrid encryption, same idea TLS/PGP/age all use: generate ONE random
// symmetric key, encrypt the file bytes with it ONCE (`crypto_secretbox_easy`
// -- XSalsa20-Poly1305 under a shared secret key, as opposed to `crypto_box`'s
// X25519-derived shared secret), then "wrap" (encrypt) that small 32-byte key
// once per recipient device with the EXISTING per-device `crypto_box_easy`
// mechanism above. Only the small wrapped key is duplicated per device, not
// the file itself -- the encrypted file blob is uploaded/stored exactly once,
// same as an unencrypted attachment is today.

/** A file's bytes, encrypted once under a fresh random symmetric key. Upload
 * `ciphertext` as the attachment blob (it replaces the plaintext file bytes
 * byte-for-byte in the upload); `nonce` goes on the message itself
 * (`attachment_nonce`, shared across every recipient since the blob is
 * shared); `fileKey` never leaves this function's caller -- it's only ever
 * used locally to call `wrapFileKey` once per recipient device, and must
 * never be sent to the server in this raw form. */
export interface EncryptedFile {
  ciphertext: Uint8Array;
  nonce: string;
  fileKey: Uint8Array;
}

/** Encrypts `fileBytes` with a freshly generated random key -- never reused
 * across files, including a resend of the exact same file, same spirit as
 * `encryptForRecipient`'s fresh nonce per call. */
export function encryptFileForFanout(fileBytes: Uint8Array): EncryptedFile {
  const fileKey = sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
  const nonceBytes = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const ciphertext = sodium.crypto_secretbox_easy(fileBytes, nonceBytes, fileKey);
  return {
    ciphertext,
    nonce: sodium.to_base64(nonceBytes, sodium.base64_variants.ORIGINAL),
    fileKey,
  };
}

/** Wraps (encrypts) a file's symmetric key for one recipient device, using
 * the exact same per-device mechanism as `encryptForRecipient` -- this is
 * just that function applied to 32 key bytes instead of a text string. One
 * call per recipient device (see `get_participant_devices`/
 * `ParticipantDevice`), same fan-out list the message ciphertext itself goes
 * to. */
export function wrapFileKey(
  fileKey: Uint8Array,
  recipientPublicKeyBase64: string,
  myPrivateKeyBase64: string
): { ciphertext: string; nonce: string } {
  const recipientPublicKey = sodium.from_base64(recipientPublicKeyBase64, sodium.base64_variants.ORIGINAL);
  const myPrivateKey = sodium.from_base64(myPrivateKeyBase64, sodium.base64_variants.ORIGINAL);
  const nonceBytes = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);

  const wrappedBytes = sodium.crypto_box_easy(fileKey, nonceBytes, recipientPublicKey, myPrivateKey);

  return {
    ciphertext: sodium.to_base64(wrappedBytes, sodium.base64_variants.ORIGINAL),
    nonce: sodium.to_base64(nonceBytes, sodium.base64_variants.ORIGINAL),
  };
}

/** Unwraps this device's own copy of a file's symmetric key (from
 * `message_recipients.attachment_key_ciphertext`/`attachment_key_nonce`),
 * using the sending device's public key -- same (sender_public_key, my own
 * private key) pairing `decryptFromSender` uses for message text, and for
 * the same reason (X25519 key agreement is symmetric). Returns `null`
 * rather than throwing on any failure, same contract as
 * `decryptFromSender`. */
export function unwrapFileKey(
  wrappedKeyCiphertextBase64: string,
  wrappedKeyNonceBase64: string,
  senderPublicKeyBase64: string,
  myPrivateKeyBase64: string
): Uint8Array | null {
  let wrapped: Uint8Array, nonce: Uint8Array, senderPublicKey: Uint8Array, myPrivateKey: Uint8Array;
  try {
    wrapped = sodium.from_base64(wrappedKeyCiphertextBase64, sodium.base64_variants.ORIGINAL);
    nonce = sodium.from_base64(wrappedKeyNonceBase64, sodium.base64_variants.ORIGINAL);
    senderPublicKey = sodium.from_base64(senderPublicKeyBase64, sodium.base64_variants.ORIGINAL);
    myPrivateKey = sodium.from_base64(myPrivateKeyBase64, sodium.base64_variants.ORIGINAL);
  } catch (err) {
    console.warn('Could not decode a wrapped attachment key (malformed base64 -- likely a corrupt row):', err);
    return null;
  }

  try {
    return sodium.crypto_box_open_easy(wrapped, nonce, senderPublicKey, myPrivateKey);
  } catch {
    // Expected, ordinary failure: wrong key, tampered ciphertext, or wrong
    // nonce -- not logged as an error, same as `decryptFromSender`.
    return null;
  }
}

/** Decrypts an attachment blob's bytes with its (already unwrapped)
 * symmetric file key. Returns `null` rather than throwing on any failure --
 * wrong key, truncated/tampered download, or wrong nonce -- so a bad
 * attachment degrades to a placeholder instead of crashing the message
 * list. */
export function decryptFileBytes(ciphertextBytes: Uint8Array, nonceBase64: string, fileKey: Uint8Array): Uint8Array | null {
  let nonce: Uint8Array;
  try {
    nonce = sodium.from_base64(nonceBase64, sodium.base64_variants.ORIGINAL);
  } catch (err) {
    console.warn('Could not decode an attachment nonce (malformed base64 -- likely a corrupt row):', err);
    return null;
  }

  try {
    return sodium.crypto_secretbox_open_easy(ciphertextBytes, nonce, fileKey);
  } catch {
    // Expected, ordinary failure: wrong key or a corrupted/tampered
    // download -- not logged as an error.
    return null;
  }
}
