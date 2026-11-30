// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

// Real (card, auto-renewing) subscriptions via Stripe Checkout + the
// Billing Portal. See crate::stripe and crate::routes::billing (server)
// for the full design. This is deliberately separate from
// lib/blind-tokens.ts's anonymous one-time-receipt flow: a card
// subscription always identifies who's paying to Stripe (unlike a blind
// token), in exchange for actually renewing and lapsing on its own instead
// of needing a new receipt minted by hand every month.
import { apiFetch, apiBase } from './api';
import { withTimeout } from './timeout';

const NETWORK_TIMEOUT_MS = 15_000;

export class BillingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BillingError';
  }
}

async function extractErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const body = await res.json();
    if (typeof body?.error === 'string') return body.error;
  } catch {
    // body wasn't JSON (or was empty) -- fall through to the generic message
  }
  return fallback;
}

/** Self-serve tiers only -- enterprise is "Custom" pricing and stays on
 * the manual blind-token-receipt flow (see account settings' "Mint a
 * blind-token receipt" section, site-owner only). */
export type SelfServeTier = 'patron' | 'guild';

/** Starts a Checkout session for `tier` and returns the URL to send the
 * user to (opened in a new tab/window by the caller -- card entry happens
 * on Stripe's own page, never inside this app). */
export async function startCheckout(tier: SelfServeTier): Promise<string> {
  const res = await withTimeout(
    apiFetch(`${apiBase()}/api/v1/billing/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tier }),
    }),
    NETWORK_TIMEOUT_MS,
    'Timed out starting checkout'
  );
  if (!res.ok) {
    throw new BillingError(await extractErrorMessage(res, `Couldn't start checkout (${res.status})`));
  }
  const body: { checkout_url: string } = await res.json();
  return body.checkout_url;
}

/** Opens a Billing Portal session so an existing subscriber can update
 * their card, switch tiers, or cancel -- without emailing the site owner.
 * Throws if the account has no Stripe customer yet (i.e. never subscribed). */
export async function openBillingPortalUrl(): Promise<string> {
  const res = await withTimeout(
    apiFetch(`${apiBase()}/api/v1/billing/portal`, { method: 'POST' }),
    NETWORK_TIMEOUT_MS,
    'Timed out opening the billing portal'
  );
  if (!res.ok) {
    throw new BillingError(await extractErrorMessage(res, `Couldn't open the billing portal (${res.status})`));
  }
  const body: { portal_url: string } = await res.json();
  return body.portal_url;
}
