// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Correctness + a timing spike for `pqc.ts`'s ML-KEM-768 wrapper, per
// `docs/post-quantum-crypto-plan.md`'s Stage A. The timing numbers this
// prints are what Stage A exists to produce -- unlike the Stronghold
// writes the storage-fix work measured (which cost ~1.3s each and
// therefore had to be scoped to a rarely-written key), ML-KEM is
// expected to be cheap; this test's job is to confirm that rather than
// assume it, on the actual library this build would ship.
import { describe, expect, it } from 'vitest';
import { ML_KEM_768_LENGTHS, decapsulate, encapsulate, generateMlKemKeypair } from './pqc';
import { fromB64 } from './ratchet';

describe('pqc (ML-KEM-768 wrapper)', () => {
  it('round-trips a shared secret through encapsulate/decapsulate', () => {
    const { publicKey, secretKey } = generateMlKemKeypair();
    const { cipherText, sharedSecret } = encapsulate(publicKey);
    const recovered = decapsulate(cipherText, secretKey);
    expect(recovered).toEqual(sharedSecret);
  });

  it('produces independent shared secrets across repeated encapsulations against the same key', () => {
    // Confirms `encapsulate` draws fresh randomness each call rather than
    // being accidentally deterministic -- a hybrid X3DH handshake relies
    // on every session getting its own secret.
    const { publicKey, secretKey } = generateMlKemKeypair();
    const first = encapsulate(publicKey);
    const second = encapsulate(publicKey);
    expect(first.cipherText).not.toEqual(second.cipherText);
    expect(first.sharedSecret).not.toEqual(second.sharedSecret);
    expect(decapsulate(first.cipherText, secretKey)).toEqual(first.sharedSecret);
    expect(decapsulate(second.cipherText, secretKey)).toEqual(second.sharedSecret);
  });

  it('rejects a ciphertext that was tampered with (implicit rejection, not a throw)', () => {
    // FIPS 203's implicit rejection means a tampered ciphertext
    // decapsulates to a DIFFERENT (deterministic, but wrong) secret
    // rather than throwing -- exactly like the existing X3DH code,
    // whatever uses this must still authenticate the handshake as a
    // whole rather than trust decapsulation success/failure alone.
    const { publicKey, secretKey } = generateMlKemKeypair();
    const { cipherText, sharedSecret } = encapsulate(publicKey);
    const tampered = fromB64(cipherText);
    tampered[0] ^= 0xff;
    const recoveredFromTampered = decapsulate(Buffer.from(tampered).toString('base64'), secretKey);
    expect(recoveredFromTampered).not.toEqual(sharedSecret);
  });

  it('matches FIPS 203 Table 3\'s published ML-KEM-768 byte lengths', () => {
    const { publicKey, secretKey } = generateMlKemKeypair();
    expect(fromB64(publicKey).length).toBe(1184);
    expect(fromB64(secretKey).length).toBe(2400);
    expect(ML_KEM_768_LENGTHS.publicKey).toBe(1184);
    expect(ML_KEM_768_LENGTHS.secretKey).toBe(2400);
    expect(ML_KEM_768_LENGTHS.cipherText).toBe(1088);
    expect(ML_KEM_768_LENGTHS.sharedSecret).toBe(32);

    const { cipherText } = encapsulate(publicKey);
    expect(fromB64(cipherText).length).toBe(1088);
  });

  it('benchmark: keygen/encapsulate/decapsulate timing on this build', () => {
    // Not a pass/fail assertion -- a recorded measurement, the same
    // role the standalone `/tmp/vend` timing binary played for the
    // Stronghold storage fix. Run with `pnpm vitest run pqc.test.ts` and
    // read the printed numbers; they're what justifies (or doesn't)
    // Stage B's hybrid-handshake design actually being cheap enough to
    // run on every new session, including on mobile.
    const ITERATIONS = 200;

    const keygenStart = performance.now();
    const keypairs: ReturnType<typeof generateMlKemKeypair>[] = [];
    for (let i = 0; i < ITERATIONS; i++) {
      keypairs.push(generateMlKemKeypair());
    }
    const keygenMs = performance.now() - keygenStart;

    const encapStart = performance.now();
    const encapsulations: ReturnType<typeof encapsulate>[] = [];
    for (const { publicKey } of keypairs) {
      encapsulations.push(encapsulate(publicKey));
    }
    const encapMs = performance.now() - encapStart;

    const decapStart = performance.now();
    for (let i = 0; i < ITERATIONS; i++) {
      const recovered = decapsulate(encapsulations[i].cipherText, keypairs[i].secretKey);
      expect(recovered).toEqual(encapsulations[i].sharedSecret);
    }
    const decapMs = performance.now() - decapStart;

    // eslint-disable-next-line no-console
    console.log(
      `[pqc Stage A benchmark] ML-KEM-768 over ${ITERATIONS} iterations: ` +
        `keygen ${(keygenMs / ITERATIONS).toFixed(3)}ms/op, ` +
        `encapsulate ${(encapMs / ITERATIONS).toFixed(3)}ms/op, ` +
        `decapsulate ${(decapMs / ITERATIONS).toFixed(3)}ms/op ` +
        `(totals: keygen ${keygenMs.toFixed(1)}ms, encapsulate ${encapMs.toFixed(1)}ms, decapsulate ${decapMs.toFixed(1)}ms)`
    );

    expect(keypairs).toHaveLength(ITERATIONS);
  });
});
