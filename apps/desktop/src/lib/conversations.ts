// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

import { getAuthHeaders, apiFetch, apiBase } from './api';
import { type UploadedFile } from './messages';
import { withTimeout } from './timeout';

// Bounds how long a conversation-messages fetch or send is willing to wait,
// consistent with the other E2EE-adjacent network calls in `devices.ts`/
// `recovery.ts` (which use 10s for comparably-sized device/participant-
// device lookups) -- nothing in this subsystem should be able to hang the
// UI indefinitely (see `DMChatArea.svelte`'s "Loading messages..."/sending
// states, which otherwise had no bound at all). Message history pages can
// carry up to `PAGE_SIZE` full message bodies (plus attachment metadata)
// rather than the small, fixed-shape JSON a device lookup returns, so this
// uses a somewhat longer bound than that 10s to leave headroom for a
// slower connection to still succeed instead of being timed out for simply
// fetching more data.
const CONVERSATION_NETWORK_TIMEOUT_MS = 15_000;


export interface Conversation {
  id: string;
  created_at: string;
  participant_id: string;
  participant_username: string;
  participant_is_online: boolean;
  participant_status: string;
  participant_patron_tier: string;
  /** Base64-encoded X25519 public key for the other participant's device,
   * if they've set one up. Missing/null means they haven't -- sending must
   * be blocked client-side rather than falling back to plaintext. */
  participant_public_key?: string | null;
  participant_avatar_url?: string | null;
  participant_badge_emblem?: string | null;
  participant_is_site_owner: boolean;
  participant_has_beta_badge: boolean;
  has_unread: boolean;
  /** `null`/missing = no disappearing-messages timer (every message kept
   * indefinitely, the default). Otherwise one of `DISAPPEARING_PRESETS`'
   * `seconds` values -- see `routes::conversations::set_disappearing_timer`. */
  disappearing_seconds?: number | null;
}

/** The fixed set of disappearing-messages durations the server accepts
 * (`ALLOWED_DISAPPEARING_SECONDS` in `routes::conversations`), plus the
 * "off" option. Kept here, not invented ad hoc in the UI, so the dropdown
 * can never offer a value the server would reject. */
export const DISAPPEARING_PRESETS: Array<{ label: string; seconds: number | null }> = [
  { label: 'Off', seconds: null },
  { label: '30 seconds', seconds: 30 },
  { label: '5 minutes', seconds: 5 * 60 },
  { label: '1 hour', seconds: 60 * 60 },
  { label: '1 day', seconds: 24 * 60 * 60 },
  { label: '1 week', seconds: 7 * 24 * 60 * 60 },
  { label: '4 weeks', seconds: 4 * 7 * 24 * 60 * 60 },
];

export async function setDisappearingTimer(
  conversationId: string,
  disappearingSeconds: number | null
): Promise<{ disappearing_seconds: number | null }> {
  const response = await apiFetch(`${apiBase()}/api/v1/conversations/${conversationId}/disappearing-timer`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify({ disappearing_seconds: disappearingSeconds }),
  });

  if (!response.ok) {
    throw new Error('Failed to update the disappearing-messages timer');
  }

  return response.json();
}

export async function fetchUserConversations(): Promise<Conversation[]> {
  const response = await apiFetch(`${apiBase()}/api/v1/conversations`, {
    headers: getAuthHeaders(),
  });

  if (!response.ok) {
    throw new Error('Failed to fetch conversations');
  }

  return response.json();
}

export async function createConversation(participantId: string): Promise<Conversation> {
  const response = await apiFetch(`${apiBase()}/api/v1/conversations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...getAuthHeaders(),
    },
    body: JSON.stringify({ participant_id: participantId }),
  });

  if (!response.ok) {
    throw new Error('Failed to create conversation');
  }

  return response.json();
}

/** One recipient device's ciphertext within a fan-out (new multi-device
 * model) message -- a `message_recipients` row. `sender_public_key` is the
 * SENDING device's public key (not this device's), which is what
 * `decryptFromSender` needs alongside this device's own private key. */
export interface MessageRecipientEntry {
  device_id: string;
  ciphertext: string;
  nonce: string;
  sender_public_key: string;
  /** This device's own wrapped copy of the message's attachment symmetric
   * key (see `lib/crypto.ts`'s `wrapFileKey`/`unwrapFileKey`), when the
   * message has an encrypted attachment. `null`/absent otherwise. */
  attachment_key_ciphertext?: string | null;
  attachment_key_nonce?: string | null;
  /** This entry's Double Ratchet envelope metadata (`ratchet.ts`'s
   * `RatchetEnvelope`, minus `ciphertext`/`nonce`, as a JSON string), when
   * it was encrypted via `ratchet.ts` rather than the legacy stateless
   * per-device path (`crypto.ts`). `null`/absent for a legacy entry. */
  ratchet_header_json?: string | null;
  /** Same idea as `ratchet_header_json` above, but for the ATTACHMENT key:
   * when present, `attachment_key_ciphertext`/`attachment_key_nonce` hold
   * the ratchet's own envelope fields (the file key, base64-encoded,
   * passed through `ratchet.ts`'s `encryptMessage` like ordinary message
   * text) rather than the legacy static `crypto_box_easy` wrap. See
   * migration 0044. */
  attachment_key_ratchet_header_json?: string | null;
}

/** A direct message, as returned by the conversation message endpoints. */
export interface ConversationMessage {
  id: string;
  conversation_id: string;
  user_id: string;
  username: string;
  /** Plaintext, or legacy (single-device-era) ciphertext. `null` for a
   * message sent through the new per-device fan-out model -- its
   * ciphertext is in `recipients` instead. This is the discriminator: a
   * message with `is_encrypted` true and `content` null is a fan-out
   * message; `is_encrypted` true with `content` set is a legacy message. */
  content: string | null;
  attachment_url?: string | null;
  attachment_filename?: string | null;
  attachment_size?: number | null;
  attachment_mime_type?: string | null;
  /** Base64 `crypto_secretbox` nonce for the encrypted attachment blob at
   * `attachment_url`. `null`/absent when there's no attachment, or it's
   * plaintext/legacy. */
  attachment_nonce?: string | null;
  is_edited: boolean;
  /** Whether this message is encrypted, either the legacy single-device
   * way or the new fan-out way. False for all pre-E2EE history. */
  is_encrypted: boolean;
  /** Base64-encoded nonce for the legacy `content` ciphertext. Only
   * present for a legacy single-device-era encrypted message. */
  nonce?: string | null;
  /** Per-device ciphertext for a fan-out message. From the history-fetch
   * endpoint, at most one entry -- this device's own, if any ("sent before
   * this device was added" when empty). From a WebSocket
   * `new_direct_message` event, every recipient device's entry for both
   * participants -- pick out the one matching this device's own id. */
  recipients?: MessageRecipientEntry[];
  created_at: string;
}

export interface GetConversationMessagesOptions {
  limit?: number;
  before?: string;
  /** This device's own id (from `ensureDeviceKeypair`/`getMyDeviceId`).
   * Required to get back any fan-out message's ciphertext at all --
   * omitting it is indistinguishable, server-side, from an unrecognized
   * device id, so every such message comes back with no ciphertext. */
  deviceId?: string | null;
}

export async function fetchConversationMessages(
  conversationId: string,
  options: GetConversationMessagesOptions = {}
): Promise<ConversationMessage[]> {
  const params = new URLSearchParams();
  if (options.limit) params.append('limit', options.limit.toString());
  if (options.before) params.append('before', options.before);
  if (options.deviceId) params.append('device_id', options.deviceId);

  const response = await withTimeout(
    apiFetch(`${apiBase()}/api/v1/conversations/${conversationId}/messages?${params}`, {
      headers: getAuthHeaders(),
    }),
    CONVERSATION_NETWORK_TIMEOUT_MS,
    'Timed out loading messages.'
  );

  if (!response.ok) {
    throw new Error('Failed to fetch messages');
  }

  return response.json();
}

/** The known report categories, in the order the UI should offer them.
 * Must match `routes::dm_reports`' `VALID_CATEGORIES` on the server --
 * there's no discovery endpoint, this list is just kept in sync by hand,
 * same as `DISAPPEARING_PRESETS` above. */
export const DM_REPORT_CATEGORIES: Array<{ value: string; label: string }> = [
  { value: 'harassment', label: 'Harassment or bullying' },
  { value: 'threats_or_violence', label: 'Threats or violence' },
  { value: 'child_safety', label: 'Child safety' },
  { value: 'spam', label: 'Spam or scam' },
  { value: 'other', label: 'Something else' },
];

/** One message of surrounding context attached to a report, relative to
 * the report rather than an absolute identity -- 'reporter' or
 * 'reported', matching `routes::dm_reports::ContextMessageInput::from` on
 * the server, which validates it against exactly those two values. */
export interface ReportContextMessage {
  from: 'reporter' | 'reported';
  content: string;
  /** This client's own timestamp formatting -- display-only, never parsed
   * server-side, so it's fine to pass through whatever `created_at` the
   * message already carries. */
  sentAt?: string | null;
}

export interface ReportDmMessageOptions {
  category: string;
  details?: string;
  /** The decrypted message text, exactly as this client displayed it.
   * Omit for an attachment-only message with no text. The server never
   * sees the ciphertext or decrypts anything -- this is the one and only
   * source for what ends up in the report, by design (see
   * `routes::dm_reports`'s module doc comment). */
  reportedContent?: string | null;
  /** Up to the server's `MAX_CONTEXT_MESSAGES` messages immediately
   * preceding the reported one, oldest first -- protects the reported
   * user from a report that's technically accurate about one line but
   * misleading without what came before it. The server keeps only the
   * entries closest to the reported message if more than its limit are
   * sent, so it's fine to just pass everything available up to a
   * reasonable count rather than getting the trim exactly right here. */
  contextMessages?: ReportContextMessage[];
}

/** Reports one DM message. Throws with the server's error message (e.g.
 * "You can't report your own message", or a rate-limit message) on
 * failure. */
export async function reportDmMessage(
  conversationId: string,
  messageId: string,
  options: ReportDmMessageOptions
): Promise<{ id: string; status: string }> {
  const response = await apiFetch(
    `${apiBase()}/api/v1/conversations/${conversationId}/messages/${messageId}/report`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
      body: JSON.stringify({
        category: options.category,
        details: options.details ?? null,
        reported_content: options.reportedContent ?? null,
        context_messages: options.contextMessages?.length
          ? options.contextMessages.map(m => ({
              from: m.from,
              content: m.content,
              sent_at: m.sentAt ?? null,
            }))
          : null,
      }),
    }
  );

  if (!response.ok) {
    throw new Error(await errorFrom(response, 'Failed to report this message'));
  }
  return response.json();
}

async function errorFrom(res: Response, fallback: string): Promise<string> {
  const err = await res.json().catch(() => ({}));
  return err.error || fallback;
}

export interface SendDirectMessageOptions {
  /** Legacy single-device path: set when `content` is base64 ciphertext
   * rather than plaintext. Ignored (and should not be set) when
   * `encryptedFor` is used instead. */
  isEncrypted?: boolean;
  /** Legacy single-device path: base64-encoded nonce; required when
   * `isEncrypted` is true. */
  nonce?: string;
  /** New per-device fan-out path: one ciphertext per recipient device.
   * When set (and non-empty), this takes over the whole send -- `content`
   * is ignored and the message is stored with no shared ciphertext at all,
   * only these per-device entries. */
  encryptedFor?: Array<{
    deviceId: string;
    ciphertext: string;
    nonce: string;
    /** This recipient device's wrapped copy of the attachment's symmetric
     * key (see `lib/crypto.ts`'s `wrapFileKey`). Required for every entry
     * when `attachmentNonce` is set; must be omitted otherwise. */
    attachmentKeyCiphertext?: string;
    attachmentKeyNonce?: string;
    /** This entry's Double Ratchet envelope metadata, when it was
     * encrypted via `ratchet.ts`'s `encryptMessage` rather than
     * `crypto.ts`'s `encryptForRecipient` -- see `MessageRecipientEntry`. */
    ratchetHeaderJson?: string;
    /** Same idea as `ratchetHeaderJson` above, but for the attachment key
     * -- set when `attachmentKeyCiphertext`/`attachmentKeyNonce` are the
     * ratchet's own envelope fields rather than the legacy static wrap.
     * See `MessageRecipientEntry`. */
    attachmentKeyRatchetHeaderJson?: string;
  }>;
  /** Required alongside `encryptedFor`: the id of THIS device (the one
   * that did the encrypting), so the server can resolve and record its
   * public key on every `message_recipients` row -- recipients need the
   * sender's public key to decrypt, not their own. */
  senderDeviceId?: string;
  /** Base64 `crypto_secretbox` nonce for the encrypted attachment blob
   * passed as `attachment` below. Only meaningful (and only sent)
   * alongside `encryptedFor` -- the legacy single-device path has no way
   * to carry a per-device wrapped key, so it never supports encrypted
   * attachments. */
  attachmentNonce?: string;
}

/** Thrown by `sendDirectMessage` on a non-OK response. Carries the HTTP
 * status and the server's own `{ "error": ... }` message (when the body
 * parses as that) so callers can tell a stale-device-list rejection (400,
 * naming a bad `device_id` -- see `send_fanout_message`'s validation in
 * `conversations.rs`) apart from any other failure, instead of only ever
 * seeing a generic "network error". */
export class SendDirectMessageError extends Error {
  status: number;
  serverMessage: string | null;
  constructor(status: number, serverMessage: string | null) {
    super(serverMessage ?? 'Failed to send direct message');
    this.name = 'SendDirectMessageError';
    this.status = status;
    this.serverMessage = serverMessage;
  }
}

export async function sendDirectMessage(
  conversationId: string,
  content: string | null,
  attachment?: UploadedFile | null,
  options: SendDirectMessageOptions = {}
): Promise<ConversationMessage> {
  const usingFanout = !!options.encryptedFor && options.encryptedFor.length > 0;

  const response = await withTimeout(
    apiFetch(`${apiBase()}/api/v1/conversations/${conversationId}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
      body: JSON.stringify({
        conversation_id: conversationId,
        content: usingFanout ? null : content,
        attachment_url: attachment?.url || null,
        attachment_filename: attachment?.filename || null,
        attachment_size: attachment?.size || null,
        attachment_mime_type: attachment?.mime_type || null,
        attachment_nonce: usingFanout ? options.attachmentNonce ?? null : null,
        is_encrypted: usingFanout ? false : (options.isEncrypted ?? false),
        nonce: usingFanout ? null : (options.nonce ?? null),
        encrypted_for: usingFanout
          ? options.encryptedFor!.map((r) => ({
              device_id: r.deviceId,
              ciphertext: r.ciphertext,
              nonce: r.nonce,
              attachment_key_ciphertext: r.attachmentKeyCiphertext ?? null,
              attachment_key_nonce: r.attachmentKeyNonce ?? null,
              ratchet_header_json: r.ratchetHeaderJson ?? null,
              attachment_key_ratchet_header_json: r.attachmentKeyRatchetHeaderJson ?? null,
            }))
          : null,
        sender_device_id: usingFanout ? options.senderDeviceId ?? null : null,
      }),
    }),
    CONVERSATION_NETWORK_TIMEOUT_MS,
    'Timed out sending message.'
  );

  if (!response.ok) {
    let serverMessage: string | null = null;
    try {
      const body = await response.json();
      if (body && typeof body.error === 'string') serverMessage = body.error;
    } catch {
      // Body wasn't JSON (or was empty) -- fall back to no server message.
    }
    throw new SendDirectMessageError(response.status, serverMessage);
  }
  return response.json();
}