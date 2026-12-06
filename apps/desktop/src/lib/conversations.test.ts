// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Tests for `reportDmMessage` -- the client side of routes::dm_reports.
// No real network: `./api` is mocked so these exercise exactly one thing,
// the request this function builds and how it turns a non-OK response
// into a thrown error, matching the pattern `sendDirectMessage` already
// establishes for this same module.
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api', () => ({
  apiBase: () => 'https://api.test.invalid',
  getAuthHeaders: () => ({ Authorization: 'Bearer test-token' }),
  apiFetch: vi.fn(),
}));

import { apiFetch } from './api';
import { reportDmMessage, DM_REPORT_CATEGORIES } from './conversations';
import type { ReportContextMessage } from './conversations';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('reportDmMessage', () => {
  afterEach(() => {
    vi.mocked(apiFetch).mockReset();
  });

  it('posts to the report endpoint with the category, details, and decrypted content', async () => {
    vi.mocked(apiFetch).mockResolvedValue(jsonResponse(200, { id: 'report-1', status: 'open' }));

    const result = await reportDmMessage('conv-1', 'msg-1', {
      category: 'harassment',
      details: 'kept messaging after I asked them to stop',
      reportedContent: 'hey there',
    });

    expect(result).toEqual({ id: 'report-1', status: 'open' });
    expect(apiFetch).toHaveBeenCalledTimes(1);
    const [url, init] = vi.mocked(apiFetch).mock.calls[0];
    expect(url).toBe('https://api.test.invalid/api/v1/conversations/conv-1/messages/msg-1/report');
    expect(init?.method).toBe('POST');
    expect(JSON.parse(init?.body as string)).toEqual({
      category: 'harassment',
      details: 'kept messaging after I asked them to stop',
      reported_content: 'hey there',
      context_messages: null,
    });
  });

  it('sends null for omitted details, reported content, and context messages, never undefined', async () => {
    vi.mocked(apiFetch).mockResolvedValue(jsonResponse(200, { id: 'report-2', status: 'open' }));

    await reportDmMessage('conv-1', 'msg-2', { category: 'spam' });

    const [, init] = vi.mocked(apiFetch).mock.calls[0];
    expect(JSON.parse(init?.body as string)).toEqual({
      category: 'spam',
      details: null,
      reported_content: null,
      context_messages: null,
    });
  });

  it('sends context messages mapped to the server field names, in the order given', async () => {
    vi.mocked(apiFetch).mockResolvedValue(jsonResponse(200, { id: 'report-5', status: 'open' }));

    const contextMessages: ReportContextMessage[] = [
      { from: 'reporter', content: 'can we talk about yesterday?', sentAt: '2026-12-01T10:00:00Z' },
      { from: 'reported', content: 'no, leave me alone' },
    ];

    await reportDmMessage('conv-1', 'msg-5', {
      category: 'harassment',
      reportedContent: "you're pathetic",
      contextMessages,
    });

    const [, init] = vi.mocked(apiFetch).mock.calls[0];
    expect(JSON.parse(init?.body as string)).toEqual({
      category: 'harassment',
      details: null,
      reported_content: "you're pathetic",
      context_messages: [
        { from: 'reporter', content: 'can we talk about yesterday?', sent_at: '2026-12-01T10:00:00Z' },
        { from: 'reported', content: 'no, leave me alone', sent_at: null },
      ],
    });
  });

  it('sends null, not an empty array, when there are no context messages to attach', async () => {
    vi.mocked(apiFetch).mockResolvedValue(jsonResponse(200, { id: 'report-6', status: 'open' }));

    await reportDmMessage('conv-1', 'msg-6', { category: 'spam', contextMessages: [] });

    const [, init] = vi.mocked(apiFetch).mock.calls[0];
    expect(JSON.parse(init?.body as string).context_messages).toBeNull();
  });

  it('throws with the server-provided error message on a non-OK response', async () => {
    vi.mocked(apiFetch).mockResolvedValue(jsonResponse(400, { error: "You can't report your own message" }));

    await expect(reportDmMessage('conv-1', 'msg-3', { category: 'other' })).rejects.toThrow(
      "You can't report your own message",
    );
  });

  it('falls back to a generic message when the error response has no body', async () => {
    vi.mocked(apiFetch).mockResolvedValue(new Response(null, { status: 500 }));

    await expect(reportDmMessage('conv-1', 'msg-4', { category: 'other' })).rejects.toThrow(
      'Failed to report this message',
    );
  });

  it('lists every category the server accepts, none blank', () => {
    expect(DM_REPORT_CATEGORIES.length).toBeGreaterThan(0);
    for (const cat of DM_REPORT_CATEGORIES) {
      expect(cat.value.length).toBeGreaterThan(0);
      expect(cat.label.length).toBeGreaterThan(0);
    }
  });
});
