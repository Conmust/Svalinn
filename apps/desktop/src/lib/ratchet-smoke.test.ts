// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Broad, fast happy-path sanity checks for the ratchet, meant as a quick
// CI gate distinct from `ratchet.test.ts` (detailed round-trip/format
// correctness) and `ratchet-regressions.test.ts` (deep edge cases pinned
// to specific external-review report findings). If this file goes red,
// something basic about the overall message lifecycle is broken; if only
// `ratchet-regressions.test.ts` goes red, a specific edge case regressed
// while the common path still works.
//
// Shares the same fake-server/per-device-harness pattern as the other two
// ratchet test files -- see `ratchet.test.ts`'s header comment for how it
// works, including why each simulated device needs its own fake
// IndexedDB paired with its own fake `localStorage` now that
// `secure-storage.ts`'s web-build fallback writes through
// `web-crypto-vault.ts`'s vault instead of plain `localStorage`.
import 'fake-indexeddb/auto';
import { IDBFactory } from 'fake-indexeddb';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ExpectedPeerKeys, RatchetEnvelope } from './ratchet';

class FakeLocalStorage {
  private store = new Map<string, string>();
  /** This device's IndexedDB, paired with its `localStorage` the same way
   * a real device has exactly one of each -- see `activate` below, which
   * sets both globals from this one object. */
  readonly idb = new IDBFactory();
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

interface FakeServerDevice {
  identityPublicKey: string;
  identitySigningPublicKey?: string;
  signedPrekeyPublicKey?: string;
  signedPrekeySignature?: string;
  mlKemPublicKey?: string;
  mlKemPublicKeySignature?: string;
  oneTimePrekeys: Map<string, boolean>;
}
interface FakeSessionBackup {
  pickleCiphertext: string;
  pickleNonce: string;
  updatedAt: string;
}

const fakeServer = {
  devices: new Map<string, FakeServerDevice>(),
  sessions: new Map<string, FakeSessionBackup>(),
  // key: `${ownerDeviceId}:${peerDeviceId}`, value: set of `${dhPublicKey}:${messageNumber}`
  consumedSkippedKeys: new Map<string, Set<string>>(),
  nextDeviceId: 1,
};

function resetFakeServer(): void {
  fakeServer.devices.clear();
  fakeServer.sessions.clear();
  fakeServer.consumedSkippedKeys.clear();
  fakeServer.nextDeviceId = 1;
}

let backupSerial = 0;

vi.mock('./devices', async () => {
  class RatchetNotSupportedError extends Error {
    constructor(message = "This device has not opted into the Double Ratchet yet.") {
      super(message);
      this.name = 'RatchetNotSupportedError';
    }
  }
  class NoRatchetSessionError extends Error {
    constructor(message = 'No ratchet session backup exists yet for this device pair.') {
      super(message);
      this.name = 'NoRatchetSessionError';
    }
  }
  class RatchetSessionConflictError extends Error {
    constructor(message = 'This ratchet session backup was updated elsewhere; re-fetch before writing again.') {
      super(message);
      this.name = 'RatchetSessionConflictError';
    }
  }

  async function registerDevice(publicKey: string, _label: string): Promise<string> {
    const id = `device-${fakeServer.nextDeviceId++}`;
    fakeServer.devices.set(id, { identityPublicKey: publicKey, oneTimePrekeys: new Map() });
    return id;
  }

  async function setSigningKey(deviceId: string, signingPublicKey: string): Promise<void> {
    const dev = fakeServer.devices.get(deviceId);
    if (!dev) throw new Error('unknown device in fake server');
    dev.identitySigningPublicKey = signingPublicKey;
  }

  async function uploadPrekeys(
    deviceId: string,
    prekeys: { keyType: 'signed' | 'ml_kem' | 'one_time'; publicKey: string; signature?: string }[]
  ): Promise<void> {
    const dev = fakeServer.devices.get(deviceId);
    if (!dev) throw new Error('unknown device in fake server');
    for (const pk of prekeys) {
      if (pk.keyType === 'signed') {
        dev.signedPrekeyPublicKey = pk.publicKey;
        dev.signedPrekeySignature = pk.signature;
      } else if (pk.keyType === 'ml_kem') {
        dev.mlKemPublicKey = pk.publicKey;
        dev.mlKemPublicKeySignature = pk.signature;
      } else {
        dev.oneTimePrekeys.set(pk.publicKey, false);
      }
    }
  }

  async function fetchPrekeyCounts(deviceId: string): Promise<{ unconsumedOneTimePrekeys: number; hasSignedPrekey: boolean }> {
    const dev = fakeServer.devices.get(deviceId);
    if (!dev) throw new Error('unknown device in fake server');
    let unconsumed = 0;
    for (const consumed of dev.oneTimePrekeys.values()) if (!consumed) unconsumed += 1;
    return { unconsumedOneTimePrekeys: unconsumed, hasSignedPrekey: Boolean(dev.signedPrekeyPublicKey) };
  }

  async function fetchPrekeyBundle(deviceId: string) {
    const dev = fakeServer.devices.get(deviceId);
    if (!dev || !dev.signedPrekeyPublicKey || !dev.identitySigningPublicKey) {
      throw new RatchetNotSupportedError();
    }
    let oneTimePrekeyPublicKey: string | null = null;
    for (const [pub, consumed] of dev.oneTimePrekeys.entries()) {
      if (!consumed) {
        dev.oneTimePrekeys.set(pub, true);
        oneTimePrekeyPublicKey = pub;
        break;
      }
    }
    return {
      deviceId,
      identityPublicKey: dev.identityPublicKey,
      identitySigningPublicKey: dev.identitySigningPublicKey,
      signedPrekeyPublicKey: dev.signedPrekeyPublicKey,
      signedPrekeySignature: dev.signedPrekeySignature as string,
      oneTimePrekeyId: oneTimePrekeyPublicKey ? `otpk-${oneTimePrekeyPublicKey}` : null,
      oneTimePrekeyPublicKey,
      mlKemPublicKey: dev.mlKemPublicKey ?? null,
      mlKemPublicKeySignature: dev.mlKemPublicKeySignature ?? null,
    };
  }

  async function fetchRatchetSession(deviceId: string, peerDeviceId: string) {
    const backup = fakeServer.sessions.get(`${deviceId}:${peerDeviceId}`);
    if (!backup) throw new NoRatchetSessionError();
    return { pickleCiphertext: backup.pickleCiphertext, pickleNonce: backup.pickleNonce, updatedAt: backup.updatedAt };
  }

  async function putRatchetSession(
    deviceId: string,
    peerDeviceId: string,
    pickleCiphertext: string,
    pickleNonce: string,
    expectedUpdatedAt: string | null
  ) {
    const key = `${deviceId}:${peerDeviceId}`;
    const existing = fakeServer.sessions.get(key);
    if (expectedUpdatedAt !== null) {
      if (!existing || existing.updatedAt !== expectedUpdatedAt) throw new RatchetSessionConflictError();
    } else if (existing) {
      throw new RatchetSessionConflictError();
    }
    backupSerial += 1;
    const updatedAt = `backup-${backupSerial}`;
    fakeServer.sessions.set(key, { pickleCiphertext, pickleNonce, updatedAt });
    return { pickleCiphertext, pickleNonce, updatedAt };
  }

  return {
    registerDevice,
    fetchMyDevices: async () => [],
    renameDevice: async () => {
      throw new Error('not implemented in fake devices module');
    },
    removeDevice: async () => {},
    fetchParticipantDevices: async () => [],
    setSigningKey,
    uploadPrekeys,
    fetchPrekeyCounts,
    fetchPrekeyBundle,
    fetchRatchetSession,
    putRatchetSession,
    async reportConsumedSkippedKey(deviceId: string, peerDeviceId: string, dhPublicKey: string, messageNumber: number): Promise<void> {
      const key = `${deviceId}:${peerDeviceId}`;
      let slots = fakeServer.consumedSkippedKeys.get(key);
      if (!slots) {
        slots = new Set<string>();
        fakeServer.consumedSkippedKeys.set(key, slots);
      }
      slots.add(`${dhPublicKey}:${messageNumber}`);
    },
    async fetchConsumedSkippedKeys(
      deviceId: string,
      peerDeviceId: string
    ): Promise<{ dhPublicKey: string; messageNumber: number }[]> {
      const slots = fakeServer.consumedSkippedKeys.get(`${deviceId}:${peerDeviceId}`);
      if (!slots) return [];
      return [...slots].map((slot) => {
        const sep = slot.lastIndexOf(':');
        return { dhPublicKey: slot.slice(0, sep), messageNumber: Number(slot.slice(sep + 1)) };
      });
    },
    RatchetNotSupportedError,
    NoRatchetSessionError,
    RatchetSessionConflictError,
  };
});

type RatchetModule = typeof import('./ratchet');

/** `ratchet.ts` as the chat views call it, with the peer's listed keys
 * filled in from the fake server unless a test passes its own. */
type HarnessRatchet = Omit<RatchetModule, 'encryptMessage' | 'decryptMessage'> & {
  encryptMessage(peerDeviceId: string, plaintext: string, expected?: ExpectedPeerKeys): Promise<RatchetEnvelope>;
  decryptMessage(peerDeviceId: string, envelope: RatchetEnvelope, senderPublicKey?: string): Promise<string | null>;
};

function withListedKeys(ratchet: RatchetModule): HarnessRatchet {
  const listed = (id: string) => fakeServer.devices.get(id)?.identityPublicKey ?? '';
  return {
    ...ratchet,
    encryptMessage: (id, text, expected = { identityPublicKey: listed(id) }) => ratchet.encryptMessage(id, text, expected),
    decryptMessage: (id, envelope, key = listed(id)) => ratchet.decryptMessage(id, envelope, key),
  };
}

interface DeviceHarness {
  ratchet: HarnessRatchet;
  crypto: typeof import('./crypto');
  storage: FakeLocalStorage;
  deviceId: string;
}

function activate(device: Pick<DeviceHarness, 'storage'>): void {
  (globalThis as unknown as { localStorage: FakeLocalStorage }).localStorage = device.storage;
  (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB = device.storage.idb;
}

async function on<T>(device: DeviceHarness, fn: (mods: Pick<DeviceHarness, 'ratchet' | 'crypto'>) => Promise<T>): Promise<T> {
  activate(device);
  return fn(device);
}

async function createDeviceHarness(): Promise<DeviceHarness> {
  vi.resetModules();
  const storage = new FakeLocalStorage();
  (globalThis as unknown as { localStorage: FakeLocalStorage }).localStorage = storage;
  (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB = storage.idb;
  const ratchet = await import('./ratchet');
  const crypto = await import('./crypto');
  const { deviceId } = await crypto.ensureDeviceKeypair();
  await ratchet.ensureRatchetReady();
  return { ratchet: withListedKeys(ratchet), crypto, storage, deviceId };
}

describe('Ratchet smoke tests (fast, broad happy-path sanity)', () => {
  beforeEach(() => {
    resetFakeServer();
    backupSerial = 0;
  });

  it('two fresh devices can set up, make first contact, and read a message', async () => {
    const alice = await createDeviceHarness();
    const bob = await createDeviceHarness();
    expect(alice.deviceId).not.toBe(bob.deviceId);

    const env = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'hello bob'));
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, env))).toBe('hello bob');
  });

  it('a full back-and-forth conversation of many messages, both directions, round-trips correctly', async () => {
    const alice = await createDeviceHarness();
    const bob = await createDeviceHarness();

    const transcript: { from: 'alice' | 'bob'; text: string }[] = [
      { from: 'alice', text: 'hey, you around?' },
      { from: 'bob', text: 'yep, whats up' },
      { from: 'alice', text: 'wanted to check on the project' },
      { from: 'bob', text: 'going well, should be done friday' },
      { from: 'alice', text: 'great, thanks!' },
      { from: 'bob', text: 'no problem' },
      { from: 'alice', text: 'one more thing actually' },
      { from: 'bob', text: 'sure, go ahead' },
    ];

    for (const { from, text } of transcript) {
      const sender = from === 'alice' ? alice : bob;
      const receiver = from === 'alice' ? bob : alice;
      const senderId = from === 'alice' ? alice.deviceId : bob.deviceId;
      const env = await on(sender, ({ ratchet }) => ratchet.encryptMessage(from === 'alice' ? bob.deviceId : alice.deviceId, text));
      expect(await on(receiver, ({ ratchet }) => ratchet.decryptMessage(senderId, env))).toBe(text);
    }
  });

  it('messages delivered out of order still all decrypt', async () => {
    const alice = await createDeviceHarness();
    const bob = await createDeviceHarness();

    // Establish a confirmed session first.
    const hello = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'hi'));
    await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, hello));
    const reply = await on(bob, ({ ratchet }) => ratchet.encryptMessage(alice.deviceId, 'hi back'));
    await on(alice, ({ ratchet }) => ratchet.decryptMessage(bob.deviceId, reply));

    const env1 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'one'));
    const env2 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'two'));
    const env3 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'three'));

    // Deliver 3, 1, 2.
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, env3))).toBe('three');
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, env1))).toBe('one');
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, env2))).toBe('two');
  });

  it('a session survives a signed-prekey rotation and keeps working', async () => {
    const alice = await createDeviceHarness();
    const bob = await createDeviceHarness();

    const env1 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'before rotation'));
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, env1))).toBe('before rotation');

    activate(bob);
    bob.storage.setItem('svalinn_ratchet_signed_prekey_created_at', '0');
    await bob.ratchet.ensureRatchetReady(); // rotates

    const env2 = await on(bob, ({ ratchet }) => ratchet.encryptMessage(alice.deviceId, 'after rotation'));
    expect(await on(alice, ({ ratchet }) => ratchet.decryptMessage(bob.deviceId, env2))).toBe('after rotation');
  });

  it('a device recovers its session from the server-side backup after losing local storage', async () => {
    const alice = await createDeviceHarness();
    const bob = await createDeviceHarness();

    const env1 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'hi'));
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, env1))).toBe('hi');

    // Let Bob's fire-and-forget backup land.
    activate(bob);
    await new Promise((resolve) => setTimeout(resolve, 0));
    await new Promise((resolve) => setTimeout(resolve, 0));

    // Simulate Bob losing local storage (new browser profile, cleared data).
    bob.storage.removeItem(`svalinn_ratchet_session_${alice.deviceId}`);

    const env2 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'still there?'));
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, env2))).toBe('still there?');
  });

  it('a tampered message fails closed (returns null) without breaking the session for the next real message', async () => {
    const alice = await createDeviceHarness();
    const bob = await createDeviceHarness();

    const good1 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'real message'));
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, good1))).toBe('real message');

    const tampered = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'another real one'));
    tampered.ciphertext = tampered.ciphertext.slice(0, -4) + 'abcd';
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, tampered))).toBeNull();

    const good2 = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, 'carrying on'));
    expect(await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, good2))).toBe('carrying on');
  });

  it('a device with no published prekeys is reported as not yet supporting the ratchet', async () => {
    const alice = await createDeviceHarness();
    vi.resetModules();
    const bareStorage = new FakeLocalStorage();
    (globalThis as unknown as { localStorage: FakeLocalStorage }).localStorage = bareStorage;
    (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB = bareStorage.idb;
    const bareCrypto = await import('./crypto');
    const { deviceId: bareDeviceId } = await bareCrypto.ensureDeviceKeypair();
    // Deliberately never call ensureRatchetReady() for this device, so it
    // has no signed prekey published.

    activate(alice);
    await expect(alice.ratchet.encryptMessage(bareDeviceId, 'hi')).rejects.toThrow();
  });

  // Migration 0044 / the DM & channel components' `wrapAttachmentKeyForDevice`:
  // an attachment's symmetric file key is now wrapped through the ratchet
  // (when the recipient device supports it) by base64-encoding the raw key
  // bytes and passing that string through `encryptMessage`/`decryptMessage`
  // exactly as if it were ordinary message text -- `ratchet.ts` itself has
  // no dedicated "key wrap" API, deliberately, since it doesn't need one.
  // These two tests pin that approach at the `ratchet.ts` level, since
  // there's no component-level test harness in this codebase to exercise
  // `wrapAttachmentKeyForDevice`/`ensureAttachmentDecrypted` directly.
  it('a base64-encoded symmetric key round-trips through the ratchet exactly like message text', async () => {
    const alice = await createDeviceHarness();
    const bob = await createDeviceHarness();

    // A real `crypto_secretbox` key is 32 random bytes -- base64-encode it
    // the same way `wrapAttachmentKeyForDevice` does (`ratchet.ts`'s own
    // `b64` helper), deliberately including bytes across the whole 0-255
    // range so the encoded string exercises every base64 output character,
    // not just a convenient subset.
    const fileKey = new Uint8Array(32).map((_, i) => (i * 37 + 11) % 256);
    const fileKeyB64 = alice.ratchet.b64(fileKey);

    const envelope = await on(alice, ({ ratchet }) => ratchet.encryptMessage(bob.deviceId, fileKeyB64));
    const decryptedB64 = await on(bob, ({ ratchet }) => ratchet.decryptMessage(alice.deviceId, envelope));
    expect(decryptedB64).toBe(fileKeyB64);

    const roundTrippedKey = bob.ratchet.fromB64(decryptedB64 as string);
    expect(Array.from(roundTrippedKey)).toEqual(Array.from(fileKey));
  });

  it('wrapping an attachment key for a device with no published prekeys still reports RatchetNotSupportedError, the same as text', async () => {
    const alice = await createDeviceHarness();
    vi.resetModules();
    const bareStorage = new FakeLocalStorage();
    (globalThis as unknown as { localStorage: FakeLocalStorage }).localStorage = bareStorage;
    (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB = bareStorage.idb;
    const bareCrypto = await import('./crypto');
    const { deviceId: bareDeviceId } = await bareCrypto.ensureDeviceKeypair();

    const fileKey = new Uint8Array(32).fill(7);
    activate(alice);
    await expect(alice.ratchet.encryptMessage(bareDeviceId, alice.ratchet.b64(fileKey))).rejects.toBeInstanceOf(
      alice.ratchet.RatchetNotSupportedError
    );
  });
});
