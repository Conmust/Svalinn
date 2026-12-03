-- Friend requests: a pending ask from sender to recipient. Accepting one
-- (see routes::friends::accept_friend_request) deletes it and inserts the
-- symmetric pair of rows into `friendships` below; declining or cancelling
-- just deletes it with no trace kept.
CREATE TABLE IF NOT EXISTS friend_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sender_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT friend_requests_not_self CHECK (sender_id != recipient_id),
    -- At most one pending request per ordered pair. A reverse request
    -- (recipient_id, sender_id) is a separate row -- routes::friends
    -- checks for that case itself and auto-accepts instead of erroring.
    UNIQUE (sender_id, recipient_id)
);

CREATE INDEX IF NOT EXISTS idx_friend_requests_recipient ON friend_requests(recipient_id);
CREATE INDEX IF NOT EXISTS idx_friend_requests_sender ON friend_requests(sender_id);

-- Accepted friendships, stored symmetrically (one row per direction) so a
-- plain `WHERE user_id = $1` lists a user's friends with no OR/UNION --
-- the same pattern `conversation_participants` uses for a conversation's
-- two sides.
CREATE TABLE IF NOT EXISTS friendships (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    friend_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, friend_id),
    CONSTRAINT friendships_not_self CHECK (user_id != friend_id)
);

CREATE INDEX IF NOT EXISTS idx_friendships_friend ON friendships(friend_id);
