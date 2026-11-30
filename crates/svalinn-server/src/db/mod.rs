// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::broadcast;

#[derive(Clone)]
pub struct Database {
    pub pool: PgPool,
    pub message_tx: broadcast::Sender<crate::models::message::BroadcastMessage>,
    pub presence: Arc<crate::presence::Presence>,
    pub connections: Arc<crate::sessions::Connections>,
    pub limits: Arc<crate::rate_limit::RateLimiter>,
    pub voice: Arc<crate::voice::VoiceChannels>,
}

impl Database {
    pub async fn new(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPool::connect(database_url).await?;

        // Create a broadcast channel with a capacity of 1000 messages
        let (message_tx, _) = broadcast::channel(1000);

        Ok(Self {
            pool,
            message_tx,
            presence: Arc::default(),
            connections: Arc::default(),
            limits: Arc::default(),
            voice: Arc::default(),
        })
    }
}