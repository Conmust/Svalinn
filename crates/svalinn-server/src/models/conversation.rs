// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Conversation {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct DisappearingTimer {
    /// `None` means off -- the conversation keeps every message
    /// indefinitely, same as before Stage A existed.
    pub disappearing_seconds: Option<i32>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ConversationWithParticipant {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub participant_id: Uuid,
    pub participant_username: String,
    pub participant_is_online: bool,
    pub participant_status: String,
    pub participant_patron_tier: String,
    /// Base64-encoded X25519 public key for the *other* participant's
    /// device, if they've set one up. The client needs this to encrypt
    /// messages to them; a missing key means sending must be blocked
    /// client-side rather than falling back to plaintext.
    pub participant_public_key: Option<String>,
    pub participant_avatar_url: Option<String>,
    pub participant_badge_emblem: Option<String>,
    pub participant_has_beta_badge: bool,
    pub participant_is_site_owner: bool,
    pub has_unread: bool,
    /// `None` = no disappearing-messages timer set (the default; every
    /// message is kept indefinitely, same as before Stage A). See
    /// `routes::conversations::set_disappearing_timer` and
    /// `dm_retention.rs`.
    pub disappearing_seconds: Option<i32>,
}