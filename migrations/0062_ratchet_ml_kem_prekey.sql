-- Extends device_prekeys to accept an ML-KEM-768 prekey alongside the
-- existing 'signed' (X25519) and 'one_time' key types -- see
-- docs/post-quantum-crypto-plan.md's Stage A and ratchet.ts's "Post-quantum
-- key agreement" section. An 'ml_kem' row behaves exactly like a 'signed'
-- row, not a 'one_time' one: one active, reusable row per device, signed
-- by the device's identity signing key, replaced outright (not
-- accumulated) on each rotation. It is never consumed -- a Stage B
-- initiator reads it to encapsulate against, the same public key every
-- time, until the device rotates it.
--
-- Purely additive: nothing about an existing 'signed'/'one_time' row
-- changes, and a device that never publishes an 'ml_kem' row behaves
-- exactly as it does today (routes::ratchet::fetch_prekey_bundle's new
-- `ml_kem_public_key`/`ml_kem_public_key_signature` fields are
-- Option<String> and simply come back null).
ALTER TABLE device_prekeys DROP CONSTRAINT device_prekeys_key_type_check;
ALTER TABLE device_prekeys ADD CONSTRAINT device_prekeys_key_type_check
    CHECK (key_type IN ('signed', 'ml_kem', 'one_time'));

-- Generalizes the original "a signed prekey requires a signature" rule to
-- "a signed OR ml_kem prekey requires a signature" -- 'one_time' is the
-- only key type that's still allowed to go unsigned.
ALTER TABLE device_prekeys DROP CONSTRAINT device_prekeys_check;
ALTER TABLE device_prekeys ADD CONSTRAINT device_prekeys_check
    CHECK (key_type = 'one_time' OR signature IS NOT NULL);
