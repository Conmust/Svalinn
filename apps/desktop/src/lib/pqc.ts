// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Post-quantum key encapsulation (ML-KEM-768, NIST FIPS 203), per
// `docs/post-quantum-crypto-plan.md`'s Stage A. This module is a SPIKE:
// it proves out the chosen library (`@noble/post-quantum`) in this
// Tauri/Svelte build and exposes keygen/encapsulate/decapsulate as a
// thin, `ratchet.ts`-style wrapper, matching the base64 convention
// (`b64`/`fromB64` in `ratchet.ts`) that the rest of this app's wire
// formats use.
//
// Deliberately NOT wired into anything yet -- `ratchet.ts`'s X3DH-style
// handshake (`deriveX3DHSharedKey`) and `devices.ts`'s prekey-bundle
// fetch/upload are untouched. Stage B is where an ML-KEM public
// key/ciphertext pair becomes a 5th, additive input to that HKDF
// alongside the existing X25519 DH outputs (a hybrid construction, the
// same pattern as Signal's PQXDH and Apple's PQ3) -- see
// `HybridPrekeyMaterial`/`HybridHandshakeMaterial` below for the wire
// shapes that handshake will need, defined now so Stage B's diff is
// small, but not yet referenced by `PrekeyBundle`/`PrekeyUpload` in
// `devices.ts`.
//
// Library choice: `@noble/post-quantum` over a `liboqs`-via-WASM
// binding, because it's pure TypeScript (no WASM build step, no
// platform-specific binary to ship across desktop + the Android/iOS
// targets this Tauri app also builds for) and it's audited. The
// `pqc.bench.test.ts` benchmark alongside this file exists to confirm
// that trade-off is actually fine on real hardware rather than assumed.
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { b64, fromB64 } from './ratchet';

export { b64, fromB64 };

/** ML-KEM-768's three public byte lengths (FIPS 203 Table 3): a public
 * key, the secret key `keygen` also returns, and an encapsulation
 * ciphertext. Exposed so callers (and tests) don't hardcode magic
 * numbers that would silently go stale on a parameter-set change. */
export const ML_KEM_768_LENGTHS = {
  publicKey: ml_kem768.lengths.publicKey,
  secretKey: ml_kem768.lengths.secretKey,
  cipherText: ml_kem768.lengths.cipherText,
  /** Not exposed by `@noble/post-quantum`'s `lengths` (its `KEM` type
   * only publishes `cipherText`/`msg`/`msgRand`), but fixed at 32 bytes
   * for every ML-KEM parameter set per FIPS 203 Table 3. */
  sharedSecret: 32,
} as const;

export interface MlKemKeypair {
  publicKey: string;
  secretKey: string;
}

/** Generates a fresh ML-KEM-768 keypair. No seed is passed through to
 * `ml_kem768.keygen`, so it draws its own randomness internally (the
 * library's documented default), the same trust boundary as libsodium's
 * `crypto_box_keypair()` elsewhere in this codebase. */
export function generateMlKemKeypair(): MlKemKeypair {
  const { publicKey, secretKey } = ml_kem768.keygen();
  return { publicKey: b64(publicKey), secretKey: b64(secretKey) };
}

export interface MlKemEncapsulation {
  /** The ciphertext to send to the key's owner. */
  cipherText: string;
  /** The 32-byte shared secret this side now holds. Never put this on
   * the wire -- it's the whole point of the ciphertext. */
  sharedSecret: Uint8Array;
}

/** Encapsulates a fresh shared secret under a peer's ML-KEM-768 public
 * key (base64, as returned by `generateMlKemKeypair`/carried in a
 * `HybridPrekeyMaterial`). Analogous to the DH step in X3DH, but
 * asymmetric in shape: the initiator encapsulates against the
 * responder's long-lived public key, and only the responder can
 * decapsulate (there is no equivalent "the responder also encapsulates
 * against the initiator's key" step in a KEM-based handshake). */
export function encapsulate(peerPublicKeyB64: string): MlKemEncapsulation {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromB64(peerPublicKeyB64));
  return { cipherText: b64(cipherText), sharedSecret };
}

/** Recovers the shared secret `encapsulate` produced, from this
 * device's own ML-KEM-768 secret key and the ciphertext the peer sent.
 * Throws if the ciphertext doesn't match the key pair (implicit
 * rejection per FIPS 203 is handled inside `@noble/post-quantum`, which
 * returns a deterministic-but-wrong secret rather than throwing on a
 * tampered ciphertext -- callers must still authenticate the overall
 * handshake, exactly as the existing X3DH code already must for its DH
 * outputs). */
export function decapsulate(cipherTextB64: string, secretKeyB64: string): Uint8Array {
  return ml_kem768.decapsulate(fromB64(cipherTextB64), fromB64(secretKeyB64));
}

// --- Stage B wire-format sketch (not yet used) -----------------------------
//
// These two shapes are what a hybrid `PrekeyBundle`/handshake-message
// would need to add to the existing X25519 fields in `devices.ts` and
// `ratchet.ts` respectively. They're defined here, now, purely so
// Stage B's diff is additive rather than a redesign -- nothing in this
// repo constructs or consumes these types yet.

/** What a responder's published prekey bundle would additionally carry,
 * alongside its existing `signedPrekeyPublicKey`/`signedPrekeySignature`
 * (see `PrekeyBundle` in `devices.ts`). Like the classical signed
 * prekey, this would be signed by the device's Ed25519 identity-signing
 * key and rotated on the same cadence -- an ML-KEM keypair is cheap to
 * regenerate, there's no reason to make it longer-lived than the
 * classical signed prekey it travels with. */
export interface HybridPrekeyMaterial {
  mlKemPublicKey: string;
  /** Signature over `mlKemPublicKey` by the device's Ed25519 identity
   * signing key, verified the same way `verifySignedPrekey` in
   * `ratchet.ts` verifies the classical signed prekey today. */
  mlKemPublicKeySignature: string;
}

/** What an X3DH-style initiator's handshake message would additionally
 * carry, alongside its existing `dh1`/`dh2`/`dh3`/`dh4`-derived fields
 * (see the INITIATOR's handshake-fields type in `ratchet.ts`). The
 * responder decapsulates with the ML-KEM secret key matching whichever
 * `HybridPrekeyMaterial` the initiator encapsulated against -- the same
 * "which signed prekey" versioning problem `ratchet.ts` already has to
 * solve for its classical signed prekey applies here too. */
export interface HybridHandshakeMaterial {
  mlKemCipherText: string;
}
