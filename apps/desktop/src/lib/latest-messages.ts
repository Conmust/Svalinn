// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

interface Listed {
  id: string;
  created_at: string;
}

/**
 * Merges the latest page from the server into the messages on screen, both
 * oldest first. The server's copy wins for the stretch the page covers, so
 * missed messages appear, and ones deleted meanwhile go.
 *
 * `arrivedIds` are messages that came in live while the page was being
 * fetched; the page may not have them yet, so they always stay.
 *
 * If a full page doesn't reach back to anything on screen, there may be a
 * gap in between. Older messages are then dropped (`olderDropped`) so
 * scrolling up loads them again without a hole.
 */
export function mergeLatestPage<T extends Listed>(
  shown: T[],
  page: T[],
  isFullPage: boolean,
  arrivedIds: ReadonlySet<string>
): { messages: T[]; olderDropped: boolean } {
  const inPage = new Set(page.map((m) => m.id));
  const arrived = shown.filter((m) => arrivedIds.has(m.id) && !inPage.has(m.id));
  const before = shown.filter((m) => !arrivedIds.has(m.id));

  // A short page is the whole history, so nothing older exists.
  const overlaps = before.some((m) => inPage.has(m.id));
  const pageStart = page.length > 0 ? Date.parse(page[0].created_at) : NaN;
  const older =
    isFullPage && overlaps
      ? before.filter((m) => !inPage.has(m.id) && Date.parse(m.created_at) <= pageStart)
      : [];

  return {
    messages: [...older, ...page, ...arrived],
    olderDropped: isFullPage && !overlaps && before.length > 0,
  };
}
