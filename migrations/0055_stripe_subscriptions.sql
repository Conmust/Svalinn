-- Turns patron_tier into a real, auto-renewing/auto-expiring subscription
-- instead of a one-time hand grant.
--
-- patron_tier_expires_at is the single source of truth for "is this grant
-- still good" -- shared by BOTH grant paths:
--   * a Stripe subscription renewal sets it to the new current_period_end
--     each time an invoice is paid (routes/billing.rs webhook handler)
--   * a redeemed blind-token receipt sets it to now() + 30 days
--     (routes/blind_tokens.rs redeem), same as a Stripe period
-- A background sweep (billing_sweep.rs) periodically downgrades any row
-- whose patron_tier_expires_at has passed back to 'free' -- this is the
-- real enforcement, independent of whether a Stripe webhook ever arrives
-- (delivery failures, server downtime during the event, etc.).
--
-- NULL means "not time-boxed": the free tier, or a site-owner-set tier
-- that predates this migration. A site-owner's own account is exempt from
-- the sweep regardless (see billing_sweep.rs), so it never needs this set.
ALTER TABLE users ADD COLUMN IF NOT EXISTS patron_tier_expires_at TIMESTAMPTZ;

-- Needed by the Stripe webhook to map a subscription/customer event back to
-- the account it belongs to, and by the checkout/portal endpoints to reuse
-- an existing Stripe Customer instead of creating a new one every time.
ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT UNIQUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_subscription_id TEXT UNIQUE;

CREATE INDEX IF NOT EXISTS idx_users_patron_tier_expires_at ON users(patron_tier_expires_at)
    WHERE patron_tier_expires_at IS NOT NULL;
