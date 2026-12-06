-- Adds surrounding-conversation context to a DM report, so a site owner
-- reviewing it isn't judging a single line with nothing around it. See
-- `routes::dm_reports` -- same reasoning as `reported_content` in
-- 0060_dm_reports.sql: the server never decrypts a fan-out message, so this
-- is client-supplied, the client's own decrypted view of the handful of
-- messages immediately before the reported one. Nullable and additive --
-- existing reports (and a client that hasn't updated yet) simply have no
-- context attached.
ALTER TABLE dm_reports ADD COLUMN context_messages JSONB;
