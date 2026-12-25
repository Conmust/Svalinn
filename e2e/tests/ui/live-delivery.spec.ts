// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Messages that a live event alone would miss: sent while the reader's
// connection was down, or while their history was still loading.
import { test, expect, type Page } from '@playwright/test';
import { call, createServer, join, register, sql } from '../../support/api';
import { openAs, openChannel, pageErrors, sendMessage } from '../../support/ui';

/** Waits until `userId`'s first device is registered and has published its
 * prekeys. Reloading before then makes the app wait out its 30 s setup claim. */
async function deviceSetUp(userId: string) {
  await expect
    .poll(async () => (await sql(
      `SELECT 1 FROM device_prekeys p JOIN device_keys d ON d.id = p.device_id
       WHERE d.user_id = $1 AND p.key_type = 'signed' LIMIT 1`,
      [userId],
    )).length)
    .toBe(1);
}

/** Reloads `page` with its live connection under the test's control. */
async function reloadWithSwitchableConnection(page: Page) {
  let down = false;
  let opened = 0;
  let cut = () => {};
  await page.routeWebSocket(/\/api\/v1\/ws/, (ws) => {
    if (down) {
      void ws.close({ code: 1001 });
      return;
    }
    opened++;
    const upstream = ws.connectToServer();
    cut = () => {
      void ws.close({ code: 1001 });
      void upstream.close();
    };
  });
  await page.reload();
  await page.getByTitle('Account settings').waitFor();
  await expect.poll(() => opened).toBe(1);
  return {
    disconnect: () => { down = true; cut(); },
    allowReconnect: () => { down = false; },
  };
}

test('channel messages sent while disconnected appear after reconnecting, in order', async ({ browser }) => {
  const owner = await register('own');
  const member = await register('mem');
  const { server } = await createServer(owner);
  await join(owner, server.id, member);
  const ownerPage = await openAs(browser, owner);
  const memberPage = await openAs(browser, member);
  await deviceSetUp(owner.user.id);
  await deviceSetUp(member.user.id);
  const connection = await reloadWithSwitchableConnection(memberPage);
  await openChannel(ownerPage, server.name);
  await openChannel(memberPage, server.name);
  await sendMessage(ownerPage, 'missed? before');
  await expect(memberPage.getByText('missed? before')).toBeVisible();

  connection.disconnect();
  for (const text of ['missed? one', 'missed? two']) {
    await sendMessage(ownerPage, text);
    await expect(ownerPage.getByText(text)).toBeVisible();
  }
  await expect(memberPage.getByText('missed? one')).toHaveCount(0);
  connection.allowReconnect();

  await expect(memberPage.getByText(/^missed\? /)).toHaveText(
    ['missed? before', 'missed? one', 'missed? two'], { timeout: 20_000 });
  expect(pageErrors(memberPage)).toEqual([]);
});

test('direct messages sent while disconnected appear after reconnecting', async ({ browser }) => {
  const a = await register('lda');
  const b = await register('ldb');
  expect((await call(a, 'POST', '/conversations', { participant_id: b.user.id })).status).toBe(200);
  const aPage = await openAs(browser, a);
  const bPage = await openAs(browser, b);
  await deviceSetUp(a.user.id);
  await deviceSetUp(b.user.id);
  const connection = await reloadWithSwitchableConnection(bPage);
  for (const [page, other] of [[aPage, b], [bPage, a]] as const) {
    await page.getByTitle('Direct Messages').click();
    await page.getByText(other.user.username).first().click();
    await expect(page.getByPlaceholder('Type a message...')).toBeEnabled({ timeout: 15_000 });
  }

  connection.disconnect();
  await sendMessage(aPage, 'dm while away');
  await expect(aPage.getByText('dm while away')).toBeVisible();
  await expect(bPage.getByText('dm while away')).toHaveCount(0);
  connection.allowReconnect();

  await expect(bPage.getByText('dm while away')).toHaveCount(1, { timeout: 20_000 });
  expect(pageErrors(bPage)).toEqual([]);
});

test('a message that arrives while history is loading is kept', async ({ browser }) => {
  const owner = await register('own');
  const member = await register('mem');
  const { server } = await createServer(owner);
  await join(owner, server.id, member);
  const ownerPage = await openAs(browser, owner);
  const memberPage = await openAs(browser, member);
  await deviceSetUp(owner.user.id);
  await deviceSetUp(member.user.id);
  await openChannel(ownerPage, server.name);

  // Takes the member's first page of history now, but hands it over only
  // once a newer message has already arrived live.
  let release = () => {};
  const released = new Promise<void>((resolve) => { release = resolve; });
  let taken = 0;
  await memberPage.route(/\/channels\/[^/]+\/messages(\?|$)/, async (route) => {
    if (route.request().method() !== 'GET' || taken > 0) return route.continue();
    const response = await route.fetch();
    taken++;
    await released;
    await route.fulfill({ response });
  });
  const live = new Promise<void>((resolve) => {
    memberPage.on('websocket', (ws) => ws.on('framereceived', (f) => {
      if (String(f.payload).includes('"new_message"')) resolve();
    }));
  });
  await memberPage.reload();
  await openChannel(memberPage, server.name);
  await expect.poll(() => taken).toBe(1);
  await sendMessage(ownerPage, 'arrived mid-load');
  await live;
  await memberPage.waitForTimeout(200);
  release();

  await expect(memberPage.getByText('arrived mid-load')).toBeVisible();
  await memberPage.waitForTimeout(500);
  await expect(memberPage.getByText('arrived mid-load')).toHaveCount(1);
  expect(pageErrors(memberPage)).toEqual([]);
});

test('a message that history shows before its live event arrives still notifies, once', async ({ browser }) => {
  const owner = await register('own');
  const member = await register('mem');
  const { server } = await createServer(owner);
  await join(owner, server.id, member);
  const ownerPage = await openAs(browser, owner);
  const memberPage = await openAs(browser, member);
  await deviceSetUp(owner.user.id);
  await deviceSetUp(member.user.id);
  await openChannel(ownerPage, server.name);

  // Record notifications, as if the window were in the background.
  await memberPage.addInitScript(() => {
    (window as any).__notifications = [];
    (window as any).Notification = class {
      static permission = 'granted';
      static requestPermission = async () => 'granted';
      constructor(_title: string, options?: { body?: string }) {
        (window as any).__notifications.push(options?.body);
      }
    };
    Object.defineProperty(document, 'hidden', { get: () => true, configurable: true });
    document.hasFocus = () => false;
  });
  // Hold back the live event, and history until the message has been sent.
  let deliver: (() => void) | null = null;
  await memberPage.routeWebSocket(/\/api\/v1\/ws/, (ws) => {
    const upstream = ws.connectToServer();
    upstream.onMessage((frame) => {
      if (String(frame).includes('"new_message"')) deliver = () => ws.send(frame);
      else ws.send(frame);
    });
  });
  let release = () => {};
  const released = new Promise<void>((resolve) => { release = resolve; });
  await memberPage.route(/\/channels\/[^/]+\/messages(\?|$)/, async (route) => {
    if (route.request().method() === 'GET') await released;
    await route.continue();
  });
  await memberPage.reload();
  await openChannel(memberPage, server.name);
  await sendMessage(ownerPage, 'shown before its event');
  await expect.poll(() => deliver !== null).toBe(true);
  release();
  await expect(memberPage.getByText('shown before its event')).toBeVisible();
  await memberPage.waitForTimeout(300);
  deliver!();

  const notifications = () => memberPage.evaluate(() => (window as any).__notifications);
  await expect.poll(notifications).toEqual(['shown before its event']);
  await memberPage.waitForTimeout(300);
  expect(await notifications()).toEqual(['shown before its event']);
  await expect(memberPage.getByText('shown before its event')).toHaveCount(1);
  expect(pageErrors(memberPage)).toEqual([]);
});
