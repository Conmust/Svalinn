// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  acceptContactKeys,
  checkContactKeys,
  clearContactVerification,
  forgetContactKeys,
  markContactVerified,
  mustReviewBeforeSending,
  safetyNumber,
} from './contact-keys';

function device(id: string, identity = `${id}-identity`, signing: string | null = `${id}-signing`) {
  return { device_id: id, device_label: `${id} label`, public_key: identity, signing_public_key: signing };
}

const phone = device('phone');
const laptop = device('laptop');
const unchanged = { added: [], changed: [], verified: false, verificationOutdated: false };

beforeEach(() => {
  const store = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  });
});

describe('remembered keys', () => {
  it('accepts the first devices seen, then reports nothing while they stay the same', () => {
    expect(checkContactKeys('bob', [phone])).toEqual(unchanged);
    expect(checkContactKeys('bob', [phone])).toEqual(unchanged);
  });

  it('keeps reporting a new device until accepted, without holding back sending', () => {
    checkContactKeys('bob', [phone]);
    for (let i = 0; i < 2; i++) {
      const status = checkContactKeys('bob', [phone, laptop]);
      expect(status.added).toEqual(['laptop label']);
      expect(mustReviewBeforeSending(status)).toBe(false);
    }
    acceptContactKeys('bob', [phone, laptop]);
    expect(checkContactKeys('bob', [phone, laptop])).toEqual(unchanged);
  });

  it.each([
    ['identity key', device('phone', 'swapped')],
    ['signing key', device('phone', phone.public_key, 'swapped')],
    ['missing signing key', device('phone', phone.public_key, null)],
  ])('holds back sending when a known device has a different %s', (_what, swapped) => {
    checkContactKeys('bob', [phone]);
    const status = checkContactKeys('bob', [swapped]);
    expect(status.changed).toEqual(['phone label']);
    expect(mustReviewBeforeSending(status)).toBe(true);
    acceptContactKeys('bob', [swapped]);
    expect(checkContactKeys('bob', [swapped])).toEqual(unchanged);
  });

  it('takes the first signing key a device publishes as setup, and then holds it to that', () => {
    checkContactKeys('bob', [device('phone', phone.public_key, null)]);
    expect(checkContactKeys('bob', [phone])).toEqual(unchanged);
    expect(checkContactKeys('bob', [device('phone', phone.public_key, 'swapped')]).changed).toEqual(['phone label']);
  });

  it('remembers a removed device, so it cannot come back with other keys', () => {
    checkContactKeys('bob', [phone, laptop]);
    acceptContactKeys('bob', [phone]);
    expect(checkContactKeys('bob', [phone, device('laptop', 'swapped')]).changed).toEqual(['laptop label']);
  });

  it('keeps contacts apart, and forgets them all with the local identity', () => {
    checkContactKeys('bob', [phone]);
    expect(checkContactKeys('carol', [laptop])).toEqual(unchanged);
    forgetContactKeys();
    expect(checkContactKeys('bob', [device('phone', 'swapped')])).toEqual(unchanged);
  });

  it('does not remember an empty device list as the contact having no devices', () => {
    checkContactKeys('bob', []);
    expect(checkContactKeys('bob', [phone])).toEqual(unchanged);
  });
});

describe('verification', () => {
  it('stays valid when a device is removed, and is outdated by a new one', () => {
    markContactVerified('bob', [phone, laptop]);
    expect(checkContactKeys('bob', [phone, laptop]).verified).toBe(true);
    expect(checkContactKeys('bob', [phone]).verified).toBe(true);

    const status = checkContactKeys('bob', [phone, device('tablet')]);
    expect(status).toMatchObject({ added: ['tablet label'], verified: false, verificationOutdated: true });
    expect(mustReviewBeforeSending(status)).toBe(true);
  });

  it('is dropped by continuing without verifying, and can be removed', () => {
    markContactVerified('bob', [phone]);
    acceptContactKeys('bob', [phone]);
    expect(checkContactKeys('bob', [phone]).verified).toBe(true);
    acceptContactKeys('bob', [phone, laptop]);
    expect(checkContactKeys('bob', [phone, laptop])).toEqual(unchanged);

    markContactVerified('bob', [phone]);
    clearContactVerification('bob');
    expect(checkContactKeys('bob', [phone])).toEqual(unchanged);
  });
});

describe('safety number', () => {
  const alice = { userId: 'alice', devices: [laptop] };
  const bob = { userId: 'bob', devices: [phone, device('tablet')] };

  it('is the same 60 digits for both people, whatever order the devices come in', async () => {
    const seenByAlice = await safetyNumber(alice, bob);
    expect(seenByAlice).toHaveLength(12);
    expect(seenByAlice?.join('')).toMatch(/^\d{60}$/);
    expect(await safetyNumber({ ...bob, devices: [...bob.devices].reverse() }, alice)).toEqual(seenByAlice);
  });

  it('changes with any key, device or account', async () => {
    const numbers = await Promise.all(
      [
        bob,
        { ...bob, devices: [phone] },
        { ...bob, devices: [phone, device('tablet', 'swapped')] },
        { ...bob, devices: [phone, device('tablet', 'tablet-identity', 'swapped')] },
        { ...bob, userId: 'mallory' },
      ].map(async (party) => (await safetyNumber(alice, party))?.join(''))
    );
    expect(new Set(numbers).size).toBe(numbers.length);
  });

  it('is unavailable until every device has published its signing key', async () => {
    expect(await safetyNumber(alice, { ...bob, devices: [phone, device('tablet', 'x', null)] })).toBeNull();
    expect(await safetyNumber(alice, { ...bob, devices: [] })).toBeNull();
  });
});
