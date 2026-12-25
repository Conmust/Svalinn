// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

import { test, expect } from '@playwright/test';
import pg from 'pg';
import { createServer, ensureDevice, join, openSocket, postMessage, register, sleep } from '../../support/api';
import { DATABASE_URL } from '../../support/config';

test('a message sent while the server is still setting up a new connection is delivered', async () => {
  const owner = await register('own');
  const member = await register('mem');
  const { server, channel } = await createServer(owner);
  await join(owner, server.id, member);
  await ensureDevice(owner);
  await ensureDevice(member);

  // Holds up the presence update the server makes for a new connection, as
  // a slow database would. (This lock mode doesn't block the message insert.)
  const db = new pg.Client({ connectionString: DATABASE_URL });
  await db.connect();
  try {
    await db.query('BEGIN');
    await db.query('SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE', [member.user.id]);

    const ws = await openSocket(member);
    const sent = await postMessage(owner, channel.id, 'sent during setup');
    expect(sent.status).toBe(200);
    await sleep(100);
    await db.query('COMMIT');

    await ws.waitFor((e) => e.type === 'new_message' && e.payload.id === sent.body.id);
    ws.close();
  } finally {
    await db.end();
  }
});
