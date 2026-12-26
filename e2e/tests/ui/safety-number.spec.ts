// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Remembered device keys: the safety number two people compare, and the
// warnings shown when a contact's or the user's own devices change.
import { test, expect, type Browser, type Page } from '@playwright/test';
import { call, register, sql, type User } from '../../support/api';
import { openAs, pageErrors, sendMessage } from '../../support/ui';

const composer = (page: Page) => page.getByPlaceholder('Type a message...');
const warning = (page: Page) => page.getByRole('alert');

/** Waits until all of `user`'s devices, `count` in total, have published their prekeys. */
async function devicesSetUp(user: User, count = 1) {
  await expect
    .poll(async () => (await sql(
      `SELECT DISTINCT d.id FROM device_keys d JOIN device_prekeys p ON p.device_id = d.id
       WHERE d.user_id = $1 AND d.signing_public_key IS NOT NULL AND p.key_type = 'ml_kem'`,
      [user.user.id],
    )).length, { timeout: 15_000 })
    .toBe(count);
}

async function openDm(page: Page, other: User) {
  await page.getByTitle('Direct Messages').click();
  await page.getByText(other.user.username).first().click();
  await expect(composer(page)).toBeEnabled({ timeout: 15_000 });
}

async function reopenDm(page: Page, other: User) {
  await page.reload();
  await page.getByTitle('Direct Messages').click();
  await page.getByText(other.user.username).first().click();
}

/** Two users with a direct message open between them. */
async function conversation(browser: Browser) {
  const alice = await register('sna');
  const bob = await register('snb');
  expect((await call(alice, 'POST', '/conversations', { participant_id: bob.user.id })).status).toBe(200);
  const alicePage = await openAs(browser, alice);
  const bobPage = await openAs(browser, bob);
  await devicesSetUp(alice);
  await devicesSetUp(bob);
  await openDm(alicePage, bob);
  await openDm(bobPage, alice);
  return { alice, bob, alicePage, bobPage };
}

async function readSafetyNumber(page: Page): Promise<string> {
  await page.getByRole('button', { name: 'Safety number', exact: true }).click();
  return (await page.getByTestId('safety-number').innerText()).replace(/\s/g, '');
}

async function verify(page: Page) {
  await page.getByRole('button', { name: 'Safety number', exact: true }).click();
  await page.getByRole('button', { name: /mark as verified/ }).click();
  await page.getByRole('button', { name: 'Close' }).click();
}

test('both people see the same safety number, and verifying is remembered', async ({ browser }) => {
  const { bob, alicePage, bobPage } = await conversation(browser);
  const number = await readSafetyNumber(alicePage);
  expect(number).toMatch(/^\d{60}$/);
  expect(await readSafetyNumber(bobPage)).toBe(number);

  await alicePage.getByRole('button', { name: /mark as verified/ }).click();
  await expect(alicePage.getByText(`You verified ${bob.user.username}`)).toBeVisible();
  await reopenDm(alicePage, bob);
  await expect(alicePage.getByTitle('Safety number (verified)')).toBeVisible();
  await expect(composer(alicePage)).toBeEnabled({ timeout: 15_000 });
  await expect(warning(alicePage)).toHaveCount(0);
  expect(pageErrors(alicePage)).toEqual([]);
});

test('a new device is announced to both people without stopping messages', async ({ browser }) => {
  const { alice, bob, alicePage, bobPage } = await conversation(browser);
  await openAs(browser, bob);
  await devicesSetUp(bob, 2);

  await reopenDm(alicePage, bob);
  await expect(warning(alicePage)).toContainText(`${bob.user.username} added a new device`);
  await sendMessage(alicePage, 'still works');
  await reopenDm(bobPage, alice);
  await expect(warning(bobPage)).toContainText('A new device was added on your account');
  await expect(bobPage.getByText('still works')).toBeVisible();

  await alicePage.getByRole('button', { name: 'OK', exact: true }).click();
  await expect(warning(alicePage)).toHaveCount(0);
  await bobPage.getByRole('button', { name: 'This was me' }).click();
  await expect(warning(bobPage)).toHaveCount(0);
  expect(pageErrors(alicePage)).toEqual([]);
});

test('a new device holds back a message to a verified contact, even in an open chat', async ({ browser }) => {
  const { alice, bob, alicePage } = await conversation(browser);
  await verify(alicePage);
  await openAs(browser, bob);
  await devicesSetUp(bob, 2);

  // The open chat only learns about the device when the server refuses the
  // stale list, and must not go on to encrypt to it by itself.
  const alerted = alicePage.waitForEvent('dialog');
  await sendMessage(alicePage, 'not yet');
  expect((await alerted).message()).toContain('Not sent');
  await expect(warning(alicePage)).toContainText('Compare safety numbers with them before you send anything');
  await expect(alicePage.getByPlaceholder('Encrypted messaging unavailable')).toHaveValue('not yet');
  expect(await sql('SELECT 1 FROM messages WHERE user_id = $1', [alice.user.id])).toEqual([]);

  await alicePage.getByRole('button', { name: 'Continue without verifying' }).click();
  await expect(warning(alicePage)).toHaveCount(0);
  await alicePage.getByRole('button', { name: 'Send' }).click();
  await expect(alicePage.locator('.messages-container').getByText('not yet')).toBeVisible();
});

test('a swapped key stops sending and changes the safety number', async ({ browser }) => {
  const { bob, alicePage, bobPage } = await conversation(browser);
  const number = await readSafetyNumber(bobPage);

  // A dishonest server: tells Alice that Bob's device has another key.
  await alicePage.route(/\/participant-devices$/, async (route) => {
    const response = await route.fetch();
    const devices = await response.json();
    for (const d of devices) if (d.user_id === bob.user.id) d.public_key = Buffer.alloc(32, 7).toString('base64');
    await route.fulfill({ response, json: devices });
  });
  await reopenDm(alicePage, bob);
  await expect(warning(alicePage)).toContainText('someone is intercepting your messages');
  await expect(alicePage.getByPlaceholder('Encrypted messaging unavailable')).toBeDisabled();
  expect(await readSafetyNumber(alicePage)).not.toBe(number);
});
