// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::FromRow;
use uuid::Uuid;

/// A friend request as seen by one side of it -- `direction` says which.
/// `routes::friends::list_friend_requests` returns both the caller's
/// incoming and outgoing requests using this same shape.
#[derive(Debug, Serialize, FromRow)]
pub struct FriendRequestView {
    pub id: Uuid,
    pub sender_id: Uuid,
    pub sender_username: String,
    pub sender_avatar_url: Option<String>,
    pub recipient_id: Uuid,
    pub recipient_username: String,
    pub recipient_avatar_url: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// One row of the caller's friends list: the friend's public profile
/// fields (mirrors `PublicUser`, minus `public_key`/`bio`, which the
/// friends list has no use for) plus when the friendship was formed.
#[derive(Debug, Serialize, FromRow)]
pub struct FriendView {
    pub id: Uuid,
    pub username: String,
    pub is_online: bool,
    pub status: String,
    pub patron_tier: String,
    pub avatar_url: Option<String>,
    pub badge_emblem: Option<String>,
    pub is_site_owner: bool,
    pub has_beta_badge: bool,
    pub friends_since: DateTime<Utc>,
}

/// What `GET /api/v1/friends/invite-code/:code` shows before someone
/// redeems it -- enough to recognize the person (same profile fields as
/// `FriendView`, minus the friendship-specific ones) without having to
/// know their username up front.
#[derive(Debug, Serialize, FromRow)]
pub struct InviteCodePreview {
    pub id: Uuid,
    pub username: String,
    pub avatar_url: Option<String>,
    pub badge_emblem: Option<String>,
    pub is_site_owner: bool,
    pub has_beta_badge: bool,
}

/// What the *public*, no-login-required invite-code landing page shows --
/// just enough for someone who scanned a QR code or opened a shared link
/// to recognize who they'd be adding before they bother opening the app.
/// Deliberately much thinner than `InviteCodePreview`: no avatar (signing
/// one needs a session, which an anonymous caller doesn't have), no id,
/// no badges -- a username is already everything this page needs to say.
#[derive(Debug, Serialize, FromRow)]
pub struct PublicInviteCodePreview {
    pub username: String,
}
