// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Remembers each contact's device keys, and derives the safety number two
// people compare to check they really hold each other's keys.
//
// Every public key this app encrypts to is handed over by the server, so
// without this a dishonest server could swap in its own and read along.
// Keys are remembered the first time they're seen, any later difference is
// reported, and comparing safety numbers over another channel covers that
// first time too.
import sodium from 'libsodium-wrappers-sumo';
import type { ParticipantDevice } from './devices';

interface DeviceKeys {
  identity: string;
  /** Null until the device publishes its signing key, shortly after it registers. */
  signing: string | null;
}

interface ContactRecord {
  devices: Record<string, DeviceKeys>;
  /** The exact device keys the user marked as verified, or null. */
  verified: Record<string, DeviceKeys> | null;
}

type KeyedDevice = Pick<ParticipantDevice, 'device_id' | 'public_key' | 'device_label' | 'signing_public_key'>;

export interface ContactKeyStatus {
  /** Labels of devices not seen before. */
  added: string[];
  /** Labels of known devices whose keys are now different. */
  changed: string[];
  /** Every current device is one the user verified. */
  verified: boolean;
  /** The user verified this contact, but the devices no longer match. */
  verificationOutdated: boolean;
}

const STORAGE_KEY = 'svalinn_contact_keys';

function loadAll(): Record<string, ContactRecord> {
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '{}');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, ContactRecord>) : {};
  } catch {
    return {};
  }
}

function save(userId: string, record: ContactRecord): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...loadAll(), [userId]: record }));
  } catch (err) {
    console.warn("Failed to remember a contact's device keys:", err);
  }
}

function keysOf(device: KeyedDevice): DeviceKeys {
  return { identity: device.public_key, signing: device.signing_public_key ?? null };
}

function sameKeys(a: DeviceKeys | undefined, b: DeviceKeys): boolean {
  return !!a && a.identity === b.identity && a.signing === b.signing;
}

function toRecord(devices: KeyedDevice[]): Record<string, DeviceKeys> {
  return Object.fromEntries(devices.map((d) => [d.device_id, keysOf(d)]));
}

/** Compares one user's current devices with the remembered ones. The first
 * devices ever seen for a user are remembered as they are. Later additions
 * and changes keep being reported until `acceptContactKeys`. */
export function checkContactKeys(userId: string, devices: KeyedDevice[]): ContactKeyStatus {
  const status: ContactKeyStatus = { added: [], changed: [], verified: false, verificationOutdated: false };
  if (devices.length === 0) return status;

  const record = loadAll()[userId];
  if (!record?.devices) {
    save(userId, { devices: toRecord(devices), verified: null });
    return status;
  }

  let signingKeyFilledIn = false;
  for (const device of devices) {
    const now = keysOf(device);
    const known = record.devices[device.device_id];
    if (!known) {
      status.added.push(device.device_label);
    } else if (known.identity === now.identity && known.signing === null && now.signing !== null) {
      // First publication of a signing key, not a replacement.
      record.devices[device.device_id] = now;
      signingKeyFilledIn = true;
    } else if (!sameKeys(known, now)) {
      status.changed.push(device.device_label);
    }
  }
  if (signingKeyFilledIn) save(userId, record);

  const verified = record.verified;
  if (verified) {
    status.verified = devices.every((d) => sameKeys(verified[d.device_id], keysOf(d)));
    status.verificationOutdated = !status.verified;
  }
  return status;
}

/** Whether sending has to wait until the user has looked at `status`. A new
 * device on its own is routine, so it only holds back sending to a contact
 * the user had verified. */
export function mustReviewBeforeSending(status: ContactKeyStatus): boolean {
  return status.changed.length > 0 || status.verificationOutdated;
}

/** Remembers `devices` as they are now, after the user has seen what
 * changed. A verification that no longer matches is dropped. Devices missing
 * from the list stay remembered, so one can't return with different keys. */
export function acceptContactKeys(userId: string, devices: KeyedDevice[]): void {
  const previous = loadAll()[userId];
  const stillVerified = checkContactKeys(userId, devices).verified;
  save(userId, {
    devices: { ...previous?.devices, ...toRecord(devices) },
    verified: stillVerified ? (previous?.verified ?? null) : null,
  });
}

/** Records that the user compared safety numbers for exactly `devices`. */
export function markContactVerified(userId: string, devices: KeyedDevice[]): void {
  const keys = toRecord(devices);
  save(userId, { devices: { ...loadAll()[userId]?.devices, ...keys }, verified: keys });
}

export function clearContactVerification(userId: string): void {
  const record = loadAll()[userId];
  if (record) save(userId, { ...record, verified: null });
}

/** Called with the rest of the local identity wipe when a different account
 * logs in on this browser. */
export function forgetContactKeys(): void {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* best-effort, same as the rest of that wipe */
  }
}

// Repeated hashing makes it slower to search for keys that produce a
// look-alike number. Same count as Signal's safety numbers.
const FINGERPRINT_ITERATIONS = 5200;
const FINGERPRINT_VERSION = 'SvalinnSafetyNumber1';

function fingerprint(userId: string, devices: KeyedDevice[]): string {
  const keys = devices.map((d) => `${d.public_key}|${d.signing_public_key}`).sort();
  const input = sodium.crypto_hash_sha512(sodium.from_string([FINGERPRINT_VERSION, userId, ...keys].join('\n')));
  const block = new Uint8Array(input.length * 2);
  block.set(input, input.length);
  let hash = input;
  for (let i = 0; i < FINGERPRINT_ITERATIONS; i++) {
    block.set(hash, 0);
    hash = sodium.crypto_hash_sha512(block);
  }
  let digits = '';
  for (let i = 0; i < 30; i += 5) {
    const chunk = hash.slice(i, i + 5).reduce((n, byte) => n * 256 + byte, 0);
    digits += String(chunk % 100_000).padStart(5, '0');
  }
  return digits;
}

export interface SafetyNumberParty {
  userId: string;
  devices: KeyedDevice[];
}

/** The 60-digit number both people see for the same pair of accounts, as
 * twelve groups of five. It covers every device's identity and signing key,
 * so it changes when either person adds, removes or replaces a device. Null
 * while a device hasn't published its signing key yet, since the number would
 * change again moments later. */
export async function safetyNumber(a: SafetyNumberParty, b: SafetyNumberParty): Promise<string[] | null> {
  const devices = [...a.devices, ...b.devices];
  if (a.devices.length === 0 || b.devices.length === 0 || devices.some((d) => !d.signing_public_key)) return null;
  await sodium.ready;
  const digits = [fingerprint(a.userId, a.devices), fingerprint(b.userId, b.devices)].sort().join('');
  return digits.match(/\d{5}/g);
}
