# Post-quantum key agreement: scoping

Context: Svalinn's Double Ratchet (`apps/desktop/src/lib/ratchet.ts`) and
core device identity (`lib/crypto.ts`) both derive their shared secrets
from X25519 ECDH, and the ratchet's signing identity is Ed25519
(`crypto_sign_keypair`/`crypto_sign_detached` in `ratchet.ts`). Both are
elliptic-curve schemes a sufficiently large quantum computer could break
via Shor's algorithm. This document scopes what a post-quantum migration
would actually touch, in what order -- no code changes in this pass.

## Why this matters now even though the threat doesn't exist yet

"Harvest now, decrypt later" is the relevant attack, not "someone runs
Shor's algorithm against a live session tomorrow." Every X3DH handshake's
ciphertext (`message_recipients` rows, per migration 0030) is already
sitting on the server and in every client's local cache
(`message-history.ts`'s IndexedDB store, `message-cache.ts`'s SQLite
cache) today. An adversary who can record traffic or exfiltrate a
database snapshot now and decrypt it once a capable quantum computer
exists doesn't need Svalinn to still be using X25519 at that future
date -- they need the ciphertext captured today to have been protected by
something quantum-resistant *at the time it was encrypted*. That makes
this a "the earlier the better" migration, not a "wait until it's
urgent" one, independent of how far off that threat actually is.

## What would change

- **X3DH key agreement** (`bootstrapSessionAsInitiator`/
  `establishSessionAsResponder` in `ratchet.ts`, `dh()`'s four DH
  computations): X25519 ECDH would be replaced or (more realistically,
  see below) supplemented by a PQC KEM -- **ML-KEM** (the NIST-standardized
  descendant of Kyber) is the obvious choice; it's the one PQC KEM with
  broad library support and real-world deployment (Signal's PQXDH, Apple's
  iMessage PQ3, Chrome/BoringSSL's TLS hybrid key exchange).
- **The ratchet's signing identity** (`ensureSigningIdentity` in
  `ratchet.ts`, the `SIGNING_PRIVATE_KEY_STORAGE_KEY` keypair used to sign
  signed-prekeys via `crypto_sign_detached`): Ed25519 would be replaced or
  supplemented by **ML-DSA** (the NIST-standardized descendant of
  Dilithium) or **SLH-DSA** (stateless, hash-based, more conservative but
  much larger signatures).
- **What would NOT change**: the symmetric primitives -- `XChaCha20-
  Poly1305` (message encryption, `ratchet.ts`'s `encryptMessage`/
  `decryptMessage`), `HMAC-SHA256`/HKDF (the KDF chain, `hkdfExpand`),
  and `crypto_box`'s XSalsa20-Poly1305 (the one remaining non-ratchet
  per-device encryption path in `crypto.ts`). Grover's algorithm only
  halves a symmetric cipher's *effective* key-search space, not its full
  strength the way Shor's algorithm breaks ECC outright -- 256-bit keys
  (already what's in use throughout) stay comfortably sized against a
  quantum adversary with no changes needed.

## Hybrid, not a straight swap

Every real-world deployment of this (Signal's PQXDH, Apple's PQ3, the
TLS 1.3 hybrid key-exchange groups shipping in Chrome/BoringSSL) runs the
classical and post-quantum primitives **in parallel** and combines both
outputs into the final shared secret, rather than replacing X25519/Ed25519
outright. Two reasons that applies here too:
- **Defense in depth against an implementation flaw, not just a
  cryptanalytic break.** ML-KEM is new relative to X25519's decade-plus of
  scrutiny; a hybrid construction stays secure if *either* primitive holds,
  which is a meaningfully different (and currently better-understood)
  security property than "trust the new one outright."
- **It's a strictly additive change to the DH chain.** `deriveX3DHSharedKey`
  already HKDFs four DH outputs (`dh1`-`dh4`, one of them optional) into one
  32-byte key. Adding a fifth input -- the ML-KEM encapsulated shared
  secret -- to that same HKDF is a small, auditable diff to one function,
  versus re-deriving the whole X3DH construction around an unfamiliar
  primitive.

Concretely: `bootstrapSessionAsInitiator` would also encapsulate against the
responder's published ML-KEM public key (carried on `PrekeyBundle` alongside
the existing `signedPrekeyPublicKey`/`oneTimePrekeyPublicKey`), and
`establishSessionAsResponder` would decapsulate using a locally-held ML-KEM
private key with the same local-storage lifecycle `SIGNED_PREKEY_PRIVATE_KEY_STORAGE_KEY`
already has (rotated, retired-but-kept-for-a-few-generations, same
reasoning `SIGNED_PREKEY_RETIRED_STORAGE_KEY`'s doc comment gives). The
resulting shared secret becomes a fifth input to `deriveX3DHSharedKey`'s
HKDF, alongside `dh1`-`dh4`.

## What this costs

- **Library.** `libsodium-wrappers-sumo` (the only crypto library in
  `apps/desktop` today) does not implement ML-KEM or ML-DSA. The leading
  JS options are `@noble/post-quantum` (pure JS/TS, audited, no WASM/native
  build step -- fits this codebase's existing all-JS crypto stack most
  naturally) or bindings to `liboqs` (C, via WASM -- more battle-tested
  reference implementation, but adds a second build toolchain this project
  doesn't otherwise need). Given the desktop client already ships a
  libsodium WASM blob without issue, either is viable; `@noble/post-quantum`
  is the lower-friction starting point. **Decided, after Stage A's spike
  (see below): `@noble/post-quantum`.** It built and ran with no changes
  to this project's Vite/Tauri toolchain, `tsc --noEmit` and `svelte-check`
  both stayed clean, and the measured ML-KEM-768 cost (next bullet) left
  no reason to pay for a second (WASM) build pipeline just to use `liboqs`
  instead.
- **Key/ciphertext size.** ML-KEM-768 (NIST's recommended default
  security level) has a 1184-byte public key and a 1088-byte ciphertext,
  versus X25519's 32 bytes each. `PrekeyBundle`/`InitialHandshakeFields`
  (sent over the wire and stored in `device_prekeys`) grow accordingly --
  not a problem for a prekey bundle fetched once per new conversation, but
  worth sizing into `routes::devices`' prekey-count limits
  (`MAX_UNCONSUMED_ONE_TIME_PREKEYS`) if one-time PQC prekeys are added
  too (see "open questions" below). ML-DSA-65 signatures are ~3.3 KB
  versus Ed25519's 64 bytes -- noticeable but still negligible against a
  typical message payload.
- **Wire/storage compatibility.** `InitialHandshakeFields`,
  `PrekeyBundle`, and the `device_prekeys` table all need a new field
  (an ML-KEM ciphertext/public key) that's optional/nullable during
  rollout -- see "staged plan" below for why this can't be a flag-day
  cutover.
- **Performance.** ML-KEM encapsulation/decapsulation is fast (sub-
  millisecond even in pure JS) -- X3DH only runs once per new conversation
  bootstrap, not per message, so this isn't a hot-path concern the way it
  would be for, say, per-message signing. **Measured, via `pqc.test.ts`'s
  benchmark in this repo (not estimated):** on this build, `@noble/
  post-quantum`'s ML-KEM-768 ran keygen at ~0.4ms/op, encapsulate at
  ~0.5ms/op and decapsulate at ~0.6ms/op (200-iteration average, Node 22,
  this container's CPU -- real device numbers, especially on mobile, will
  differ, but the order of magnitude is the relevant finding). That's
  roughly 2,000-3,000x cheaper per operation than the ~1.3s-per-write cost
  the storage-fix work measured for an IOTA Stronghold snapshot commit, so
  unlike that migration, there's no argument here for deferring any part
  of the ML-KEM work to a later stage on performance grounds alone --
  Stage B's hybrid handshake can run this on every new session without a
  perceptible delay, mobile included.
- **Bundle size.** The modules `ml-kem.js` actually pulls in from
  `@noble/post-quantum` (`ml-kem.js` + its `_crystals.js`/`utils.js`
  dependencies; the package's ML-DSA/SLH-DSA/Falcon/hybrid/webcrypto
  modules are separate entry points and are not imported) total ~59 KB
  minified, ~19.5 KB gzipped. Small enough not to be a meaningful factor
  in a Tauri desktop/mobile bundle.

## Staged plan

**Stage A -- library spike + wire format. Done; see `apps/desktop/src/
lib/pqc.ts` and `pqc.test.ts`.** Confirmed `@noble/post-quantum` works
in this build with no toolchain changes, measured real keygen/
encapsulate/decapsulate costs (see "what this costs" above), and
sketched the wire-format additions (`HybridPrekeyMaterial`,
`HybridHandshakeMaterial` in `pqc.ts`) that Stage B will need to add to
`PrekeyBundle`/`InitialHandshakeFields`. Deliberately stopped there:
`pqc.ts` is a standalone wrapper, not yet called from
`ensureSigningIdentity`/`ensureSignedPrekey`'s lifecycle, `devices.ts`'s
actual `PrekeyBundle`/`PrekeyUpload` types, or `ratchet.ts`'s handshake
code -- no server-side `device_prekeys` schema change, no wire format
actually shipped. Ships nothing user-visible -- Stage B is where this
plumbing gets connected to the real handshake.

**Stage B -- hybrid X3DH. Done (added 2026-12-11).** Every ratchet-ready
device now generates, rotates, and publishes an ML-KEM-768 prekey
(`ensureMlKemPrekey` in `ratchet.ts`, same lifecycle as the X25519 signed
prekey, migration 0062's `device_prekeys` schema change, and the
`ml_kem_public_key`/`ml_kem_public_key_signature` fields on
`PrekeyBundle`). `bootstrapSessionAsInitiator` encapsulates against the
peer's published ML-KEM key (when present) and `establishSessionAsResponder`
decapsulates with the matching local key, and the resulting shared secret
is mixed in as a fifth, additive `deriveX3DHSharedKey` input -- gated on
both sides' prekey bundle actually carrying an ML-KEM public key (an old
client's bundle simply omits it, and the handshake falls back to the
classical 4-DH construction -- no flag day, no forced simultaneous
upgrade, same spirit as `usedOneTimePrekeyPublicKey`'s existing
optional-field backward compatibility). This is the user-visible
migration: new conversations bootstrapped after both participants have
upgraded get PQC-hybrid protection; everything else keeps working
exactly as today.

**Stage C -- signing identity.** Add an ML-DSA-65 signing keypair
alongside the Ed25519 one. Lower urgency than Stage B, since a forged
signature compromises future-handshake authenticity rather than
retroactively exposing already-recorded ciphertext, so it doesn't carry
Stage B's "harvest now" time pressure. In three parts:

1. **Remembered keys and safety numbers. Done** (`contact-keys.ts`).
   Signing keys are handed out by the server, so a stronger signature adds
   nothing if the server can swap the key it's checked against. Clients now
   remember each DM contact's device keys, warn when they change, and show a
   safety number to compare. A new session is refused if the prekey bundle
   carries different keys than the device list. Not covered: channels check
   the identity key against the member list, but don't remember keys or warn.
2. **Server storage.** Optional columns for the ML-DSA public key and
   signatures, and a larger size cap for signatures (3309 bytes, about 4400
   base64 characters, against today's cap of 128).
3. **Client signing and verification.** Generate and publish the key, keep it
   in secure storage, and include it in the recovery backup. Sign the
   device's X25519 identity key together with its prekeys; today that key
   isn't signed at all. Add the new key to the safety number and to the
   remembered keys.

Once a device has an ML-DSA key, **both** signatures are required. Accepting
either one, as this plan first proposed, would add no protection: an attacker
who can forge Ed25519 would present only that signature. For the same reason,
a device remembered as having an ML-DSA key must not be accepted without one.

## Open questions, not yet decided

- **One-time PQC prekeys**, mirroring `ratchet.ts`'s existing one-time
  X25519 prekey stash (`maintainOneTimePrekeys`): worth the storage/wire
  cost for the extra forward-secrecy margin, or is the per-conversation
  signed-prekey-level ML-KEM key enough? Signal's PQXDH ships without a
  one-time PQC prekey tier for exactly this cost/benefit reason; worth
  revisiting their public rationale before deciding here.
- **`crypto.ts`'s core identity keypair** (the `crypto_box` one used for
  the legacy, non-ratchet per-device path -- see `ratchet.ts`'s own
  `RatchetNotSupportedError` fallback) is lower priority: it's already
  the path being phased out in favor of the Double Ratchet everywhere, so
  a PQC upgrade there would be effort spent on a path this codebase is
  already moving away from.
- ~~**Library choice** (`@noble/post-quantum` vs. a `liboqs` WASM
  binding) should get its own short spike before Stage A locks it
  in~~ -- resolved by Stage A's spike; see "what this costs" above.

## Recommended next step

Stage C part 2, then part 3. The server has to be updated before clients start
publishing the new key.
