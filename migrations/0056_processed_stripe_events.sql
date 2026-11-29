-- Stripe doesn't guarantee webhook events are delivered exactly once --
-- the same event (e.g. invoice.paid) can genuinely be redelivered.
-- `apply_subscription_update`/`apply_subscription_cancellation` set an
-- absolute state each time, so a retry is a harmless no-op, but
-- `apply_invoice_payment` extends `patron_tier_expires_at` additively --
-- without this table, a redelivered event would double-grant the paid
-- period. `routes::billing::webhook` records every event's id here before
-- dispatching it, and skips (acknowledging with 200 so Stripe stops
-- retrying) anything it's already recorded.
CREATE TABLE IF NOT EXISTS processed_stripe_events (
    event_id TEXT PRIMARY KEY,
    processed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
