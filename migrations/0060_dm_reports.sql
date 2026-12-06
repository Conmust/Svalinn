-- The client-side half of Stage C's prerequisite: a way to report a DM
-- message at all. See docs/metadata-minimization-plan.md's "moderation/
-- abuse reports" open question -- before the server can stop seeing
-- `messages.user_id` at send time (sealed-sender delivery), there has to be
-- a *different* way to action a harassing DM, since today's only path is a
-- human looking up `user_id` directly in the database after an out-of-band
-- complaint (there's no in-app report flow at all yet). This is that flow,
-- built the way it'll still work once Stage C ships: the reporting
-- client -- which already decrypted the message to display it -- bundles
-- the plaintext and the sender's identity into the report itself, instead
-- of the server reading either off the `messages` row. That also means a
-- report has to survive the reported message disappearing (Stage A's
-- per-conversation TTL sweep, or the sender deleting it), which is why
-- `message_id` below is NOT a foreign key -- see its column comment.
CREATE TABLE dm_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- SET NULL rather than CASCADE, same reasoning as
    -- moderation_audit_log's actor/target columns: a conversation (or
    -- participant) disappearing later shouldn't erase the historical
    -- record that a report was filed.
    conversation_id UUID REFERENCES conversations(id) ON DELETE SET NULL,

    -- Deliberately not `REFERENCES messages(id)`: the reported message may
    -- already be gone by the time anyone reviews this (disappearing-
    -- message TTL, or the sender deleting it after the fact), and the
    -- whole point of this table is that the report still has everything
    -- it needs -- `reported_content` below -- without the original row.
    message_id UUID NOT NULL,

    reporter_id UUID REFERENCES users(id) ON DELETE SET NULL,
    -- Who the reporting client says sent the message. Submitted by the
    -- client, not looked up server-side from `messages.user_id` -- this is
    -- the "recipient discloses sender identity at report time" trade
    -- described in the scoping doc, and it's also what keeps this table
    -- useful after Stage C, when the server may no longer be able to
    -- resolve a sender from the message row itself.
    reported_user_id UUID REFERENCES users(id) ON DELETE SET NULL,

    -- One of ReportCategory's constants (routes::dm_reports) -- harassment,
    -- spam, threats_or_violence, child_safety, other. Enforced in the
    -- handler, not a DB CHECK constraint, so adding a category never needs
    -- a migration.
    category TEXT NOT NULL,
    -- Optional free-text elaboration from the reporter. Length-capped in
    -- the handler.
    details TEXT,
    -- The decrypted message content, exactly as the reporting client saw
    -- it. NULL for an attachment-only message with no text. This is the
    -- "client bundles the plaintext into the report" piece -- the server
    -- never decrypts anything itself.
    reported_content TEXT,

    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'actioned', 'dismissed')),
    reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The review queue is read almost exclusively as "open reports, oldest
-- first" (oldest first, not newest -- a report sitting unreviewed longest
-- is the one that most needs attention).
CREATE INDEX idx_dm_reports_status_created ON dm_reports (status, created_at) WHERE status = 'open';

-- Lets a reviewer pull every report against one account without a seq scan,
-- e.g. to spot a repeat offender across several reports.
CREATE INDEX idx_dm_reports_reported_user ON dm_reports (reported_user_id) WHERE reported_user_id IS NOT NULL;
