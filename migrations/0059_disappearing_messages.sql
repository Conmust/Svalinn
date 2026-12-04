-- Per-conversation disappearing-messages timer -- Stage A of
-- docs/metadata-minimization-plan.md. `conversation_participants` and
-- every `messages` row's `created_at` persist indefinitely today (see
-- retention.rs's own doc comment: "DMs are untouched"); this gives a
-- conversation an opt-in TTL and a parallel sweep (dm_retention.rs)
-- actually deletes the row -- not just hides it client-side -- once a
-- message is older than that TTL.
--
-- NULL (the default) means no timer: completely unchanged behavior, same
-- as every conversation before this migration. A non-NULL value is a TTL
-- in seconds, enforced by age (`created_at`), not by "sent after the timer
-- was turned on" -- this deliberately does not try to grandfather in
-- older messages. See routes::conversations::set_disappearing_timer for
-- the allowed values and dm_retention.rs for the sweep itself.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS disappearing_seconds INTEGER
    CONSTRAINT disappearing_seconds_positive CHECK (disappearing_seconds IS NULL OR disappearing_seconds > 0);

-- Lets the sweep find "every conversation with a timer set" without a seq
-- scan over every conversation row -- mirrors idx_messages_pinned_channel's
-- partial-index pattern from migration 0051 for the same reason (the
-- common case, timer off, costs nothing to check).
CREATE INDEX IF NOT EXISTS idx_conversations_disappearing ON conversations(id) WHERE disappearing_seconds IS NOT NULL;
