// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

import { getAuthHeaders, apiFetch, apiBase } from './api';

export interface Friend {
  id: string;
  username: string;
  is_online: boolean;
  status: string;
  patron_tier: string;
  avatar_url?: string | null;
  badge_emblem?: string | null;
  is_site_owner?: boolean;
  has_beta_badge?: boolean;
  friends_since: string;
}

export interface FriendRequest {
  id: string;
  sender_id: string;
  sender_username: string;
  sender_avatar_url?: string | null;
  recipient_id: string;
  recipient_username: string;
  recipient_avatar_url?: string | null;
  created_at: string;
}

export interface FriendRequests {
  incoming: FriendRequest[];
  outgoing: FriendRequest[];
}

async function errorFrom(response: Response, fallback: string): Promise<string> {
  const err = await response.json().catch(() => ({}));
  return err.error || fallback;
}

export async function fetchFriends(): Promise<Friend[]> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends`, {
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to fetch friends'));
  return response.json();
}

export async function fetchFriendRequests(): Promise<FriendRequests> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/requests`, {
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to fetch friend requests'));
  return response.json();
}

/**
 * Sends a friend request to `username`. If that person had already sent
 * *us* one, the server accepts theirs instead of creating a new pending
 * request -- `null` comes back in that case (they're already a friend by
 * the time this resolves); a pending request comes back otherwise.
 */
export async function sendFriendRequest(username: string): Promise<FriendRequest | null> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/requests`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
    body: JSON.stringify({ username }),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to send friend request'));
  return response.json();
}

export async function acceptFriendRequest(requestId: string): Promise<void> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/requests/${requestId}/accept`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to accept friend request'));
}

/** Declines (as recipient) or cancels (as sender) a pending request. */
export async function deleteFriendRequest(requestId: string): Promise<void> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/requests/${requestId}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to remove friend request'));
}

export async function removeFriend(friendId: string): Promise<void> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/${friendId}`, {
    method: 'DELETE',
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to remove friend'));
}

export interface InviteCodePreview {
  id: string;
  username: string;
  avatar_url?: string | null;
  badge_emblem?: string | null;
  is_site_owner?: boolean;
  has_beta_badge?: boolean;
}

/**
 * The caller's personal "add me" code -- a privacy-preserving alternative
 * to username search: whoever has this code (shared as a link or QR, not
 * looked up by guessing a username) can find and friend-request the
 * caller, and nobody else can. Created lazily on first call.
 */
export async function fetchMyInviteCode(): Promise<string> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/invite-code`, {
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to fetch invite code'));
  return (await response.json()).code;
}

/** Replaces the caller's invite code with a new one; the old one stops working immediately. */
export async function regenerateMyInviteCode(): Promise<string> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/invite-code`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to regenerate invite code'));
  return (await response.json()).code;
}

/** Who an invite code belongs to, so the UI can show "Add <username>?" before redeeming it. */
export async function previewInviteCode(code: string): Promise<InviteCodePreview> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/invite-code/${encodeURIComponent(code)}`, {
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'That invite code is invalid'));
  return response.json();
}

/** Redeems an invite code: sends (or, if mutual, completes) a friend request. */
export async function redeemInviteCode(code: string): Promise<FriendRequest | null> {
  const response = await apiFetch(`${apiBase()}/api/v1/friends/invite-code/${encodeURIComponent(code)}`, {
    method: 'POST',
    headers: getAuthHeaders(),
  });
  if (!response.ok) throw new Error(await errorFrom(response, 'Failed to redeem invite code'));
  return response.json();
}
