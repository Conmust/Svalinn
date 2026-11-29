-- 0010_add_dummy_users.sql seeds 5 fake test accounts (alice_hacker,
-- bob_coder, charlie_dev, diana_sys, eve_admin -- the last with admin role
-- on the first server) into *every* database it runs against, with no
-- guard for production. None of them can actually be logged into (their
-- password_hash, '$argon2id$v=19$m=16,t=2,p=1$dummy123', is a placeholder,
-- not a real derived hash) but they should never have existed in a real
-- deploy's users table in the first place.
--
-- We can't edit 0010 itself: sqlx tracks already-applied migrations by
-- checksum, and changing its content would break every environment that
-- has already run it (a checksum mismatch blocks all further migrations
-- until manually resolved). Instead, this later migration removes exactly
-- those rows, matched by both username AND the known dummy hash -- so a
-- real account that happens to reuse one of these usernames (and so has a
-- different, real password_hash) is left untouched. Safe to run on every
-- boot, like 0010 itself: on an existing database this cleans up what 0010
-- already seeded; on a brand new install, 0010 seeds them and this
-- migration deletes them moments later in the same migration run, so a
-- fresh production deploy never ends up with dummy accounts at all.

DELETE FROM server_members
WHERE user_id IN (
    SELECT id FROM users
    WHERE username IN ('alice_hacker', 'bob_coder', 'charlie_dev', 'diana_sys', 'eve_admin')
      AND password_hash = '$argon2id$v=19$m=16,t=2,p=1$dummy123'
);

DELETE FROM users
WHERE username IN ('alice_hacker', 'bob_coder', 'charlie_dev', 'diana_sys', 'eve_admin')
  AND password_hash = '$argon2id$v=19$m=16,t=2,p=1$dummy123';
