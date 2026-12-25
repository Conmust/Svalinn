// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

import { describe, expect, it } from 'vitest';
import { mergeLatestPage } from './latest-messages';

const msg = (n: number, text = '') => ({
  id: `m${n}`,
  created_at: new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString(),
  text,
});
const range = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => msg(from + i));
const ids = (list: { id: string }[]) => list.map((m) => m.id);
const none = new Set<string>();

describe('mergeLatestPage', () => {
  it('adds missed messages in order and keeps older ones', () => {
    const { messages, olderDropped } = mergeLatestPage(range(1, 6), range(5, 9), true, none);
    expect(ids(messages)).toEqual(ids(range(1, 9)));
    expect(olderDropped).toBe(false);
  });

  it('keeps a message that arrived live after the page was put together', () => {
    const { messages } = mergeLatestPage([msg(1), msg(2), msg(4)], range(1, 3), false, new Set(['m4']));
    expect(ids(messages)).toEqual(['m1', 'm2', 'm3', 'm4']);
  });

  it('does not repeat a live message the page already has', () => {
    const { messages } = mergeLatestPage([msg(1), msg(2)], range(1, 2), false, new Set(['m2']));
    expect(ids(messages)).toEqual(['m1', 'm2']);
  });

  it('takes the server copy and removes messages deleted meanwhile', () => {
    const page = [msg(3), msg(5, 'edited'), msg(6)];
    const { messages } = mergeLatestPage([msg(2), msg(3), msg(4), msg(5, 'old')], page, true, none);
    expect(ids(messages)).toEqual(['m2', 'm3', 'm5', 'm6']);
    expect(messages[2].text).toBe('edited');
  });

  it('drops older messages rather than leaving a gap when a whole page was missed', () => {
    const { messages, olderDropped } = mergeLatestPage([...range(1, 3), msg(30)], range(20, 24), true, new Set(['m30']));
    expect(ids(messages)).toEqual(['m20', 'm21', 'm22', 'm23', 'm24', 'm30']);
    expect(olderDropped).toBe(true);
  });

  it('empties the list when everything was deleted', () => {
    expect(mergeLatestPage(range(1, 3), [], false, none).messages).toEqual([]);
  });
});
