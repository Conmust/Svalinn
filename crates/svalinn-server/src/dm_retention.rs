// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

//! Per-conversation disappearing-messages sweep -- Stage A of
//! `docs/metadata-minimization-plan.md`.
//!
//! Parallel to `retention.rs`'s server-channel sweep, but keyed off
//! `conversations.disappearing_seconds` (see migration 0059) instead of a
//! fixed per-server cap: a conversation with no timer set (the default)
//! is completely untouched, exactly as every conversation was before this
//! existed. Where it fires, it deletes the `messages` row outright --
//! `message_recipients` ciphertext rows cascade with it (`ON DELETE
//! CASCADE`, migration 0030) and any `channel_reads` pointer to it is set
//! NULL (migration 0019) -- not just hidden client-side, so the standing
//! record of who-said-what-when actually stops existing once the timer
//! elapses, which is the whole point (see the plan doc's "what the server
//! can still see today" section).
//!
//! Deliberately age-based (`messages.created_at`), not "only messages
//! sent after the timer was turned on": a conversation's timer bounds how
//! long *any* message in it survives, retroactively. Simpler than
//! per-message expiry tracking, and more aggressive in the metadata
//! minimization direction this is meant to serve.

use std::time::Duration;

use uuid::Uuid;

use crate::db::Database;
use crate::models::message::BroadcastMessage;

/// How often the sweep runs. Deliberately much tighter than
/// `retention::SWEEP_INTERVAL`'s hourly cadence: the whole feature is
/// "this message should be gone roughly N seconds after it was sent," and
/// the shortest allowed TTL is 30 seconds (see
/// `routes::conversations::ALLOWED_DISAPPEARING_SECONDS`) -- an hourly
/// sweep would make that setting nearly meaningless.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Starts the periodic sweep. Fire-and-forget, same pattern as
/// `retention::spawn_sweeper`: a failure here should never take the
/// server down, it just means a disappearing message lingers a bit past
/// its timer.
pub fn spawn_sweeper(db: Database) {
    tokio::spawn(run(db));
}

async fn run(db: Database) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        if let Err(e) = sweep_once(&db).await {
            eprintln!("⚠️  Disappearing-message sweep failed: {e}");
        }
    }
}

/// Runs one pass across every conversation that has a timer set and
/// returns how many messages it deleted. Exposed (not just the spawned
/// loop) so tests and an eventual admin "run cleanup now" endpoint can
/// call it directly, same reasoning as `retention::sweep_once`.
pub async fn sweep_once(db: &Database) -> Result<usize, sqlx::Error> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        r#"
        SELECT m.id, m.conversation_id
        FROM messages m
        JOIN conversations c ON c.id = m.conversation_id
        WHERE c.disappearing_seconds IS NOT NULL
          AND m.created_at < NOW() - make_interval(secs => c.disappearing_seconds)
        "#,
    )
    .fetch_all(&db.pool)
    .await?;

    let deleted = rows.len();
    for (message_id, conversation_id) in rows {
        // Best-effort, same reasoning as `retention::sweep_once`: a
        // message that's vanished since the SELECT above (the user
        // deleted it themselves in the meantime, say) is fine to skip.
        let _ = delete_dm_message_now(db, message_id, conversation_id).await;
    }

    Ok(deleted)
}

/// Deletes one DM message row outright (its `message_recipients` rows
/// cascade; see this module's doc comment) and broadcasts
/// `message_deleted` to the conversation's participants. `pub(crate)`
/// rather than private so a future user-initiated "delete this DM for
/// everyone" endpoint can share it, the same way
/// `routes::messages::delete_message_now` is shared between the channel
/// DELETE endpoint and `retention::sweep_once`.
pub(crate) async fn delete_dm_message_now(db: &Database, message_id: Uuid, conversation_id: Uuid) -> Result<(), sqlx::Error> {
    let attachment_url: Option<String> =
        sqlx::query_scalar("DELETE FROM messages WHERE id = $1 RETURNING attachment_url")
            .bind(message_id)
            .fetch_one(&db.pool)
            .await?;

    if let Some(url) = attachment_url {
        let _ = tokio::fs::remove_file(url.trim_start_matches('/')).await; // already gone is fine
    }

    let participants: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM conversation_participants WHERE conversation_id = $1")
            .bind(conversation_id)
            .fetch_all(&db.pool)
            .await?;

    // Ignore the send error: it only means nobody is connected.
    let _ = db.message_tx.send(BroadcastMessage::to_users(
        "message_deleted",
        serde_json::json!({ "message_id": message_id, "conversation_id": conversation_id }),
        participants,
    ));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::conversation::DisappearingTimer;

    async fn test_db() -> Database {
        dotenvy::dotenv().ok();
        let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL is required for tests");
        Database::new(&database_url).await.expect("failed to connect to test database")
    }

    async fn create_test_user(db: &Database) -> Uuid {
        let unique = Uuid::new_v4();
        sqlx::query_scalar(
            "INSERT INTO users (username, email, password_hash, display_name) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(format!("test_{unique}"))
        .bind(format!("test_{unique}@example.invalid"))
        .bind("not-a-real-hash")
        .bind(format!("Test User {unique}"))
        .fetch_one(&db.pool)
        .await
        .expect("failed to insert test user")
    }

    async fn cleanup_test_user(db: &Database, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&db.pool).await;
    }

    /// Creates a conversation between `a` and `b`, optionally with a
    /// disappearing-messages timer already set.
    async fn create_test_conversation(db: &Database, a: Uuid, b: Uuid, disappearing_seconds: Option<i32>) -> Uuid {
        let conversation_id: Uuid =
            sqlx::query_scalar("INSERT INTO conversations (disappearing_seconds) VALUES ($1) RETURNING id")
                .bind(disappearing_seconds)
                .fetch_one(&db.pool)
                .await
                .expect("failed to create a test conversation");
        for user in [a, b] {
            sqlx::query("INSERT INTO conversation_participants (conversation_id, user_id) VALUES ($1, $2)")
                .bind(conversation_id)
                .bind(user)
                .execute(&db.pool)
                .await
                .expect("failed to add a conversation participant");
        }
        conversation_id
    }

    async fn cleanup_test_conversation(db: &Database, conversation_id: Uuid) {
        let _ = sqlx::query("DELETE FROM conversations WHERE id = $1").bind(conversation_id).execute(&db.pool).await;
    }

    /// Inserts one DM message with a backdated `created_at`.
    async fn insert_message_at(db: &Database, conversation_id: Uuid, user_id: Uuid, age: chrono::Duration) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO messages (conversation_id, user_id, content, created_at) VALUES ($1, $2, 'dm', $3) RETURNING id",
        )
        .bind(conversation_id)
        .bind(user_id)
        .bind(chrono::Utc::now() - age)
        .fetch_one(&db.pool)
        .await
        .expect("failed to insert a test DM message")
    }

    async fn message_exists(db: &Database, message_id: Uuid) -> bool {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE id = $1)")
            .bind(message_id)
            .fetch_one(&db.pool)
            .await
            .expect("failed to check message survival")
    }

    #[tokio::test]
    async fn sweep_leaves_a_conversation_with_no_timer_set_untouched() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let conversation = create_test_conversation(&db, a, b, None).await;

        let old_message = insert_message_at(&db, conversation, a, chrono::Duration::days(365)).await;

        sweep_once(&db).await.expect("sweep should succeed");

        assert!(
            message_exists(&db, old_message).await,
            "a conversation with disappearing_seconds unset must never have messages swept, regardless of age"
        );

        cleanup_test_conversation(&db, conversation).await;
        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn sweep_deletes_a_message_once_it_is_older_than_the_timer() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        // 30s is the shortest allowed preset (ALLOWED_DISAPPEARING_SECONDS).
        let conversation = create_test_conversation(&db, a, b, Some(30)).await;

        let expired = insert_message_at(&db, conversation, a, chrono::Duration::seconds(60)).await;
        let fresh = insert_message_at(&db, conversation, a, chrono::Duration::seconds(5)).await;

        // Not asserting on the returned count here: `sweep_once` sweeps
        // every conversation in the database, not just this test's own
        // (that's the feature -- same as `retention::sweep_once` sweeps
        // every server), and `cargo test` runs tests concurrently against
        // one shared Postgres instance by default. Another test's own
        // expired message can land in the same pass and inflate the total.
        // What this test actually needs to prove -- that ITS OWN expired
        // message is gone and its fresh one survives -- is exactly what
        // the two assertions below check, scoped to this test's own ids.
        sweep_once(&db).await.expect("sweep should succeed");

        assert!(!message_exists(&db, expired).await, "a message older than the timer must be deleted");
        assert!(message_exists(&db, fresh).await, "a message still within the timer must survive");

        cleanup_test_conversation(&db, conversation).await;
        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn sweep_cascade_deletes_fanout_ciphertext_rows_with_the_message() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let conversation = create_test_conversation(&db, a, b, Some(30)).await;

        let message_id: Uuid = sqlx::query_scalar(
            "INSERT INTO messages (conversation_id, user_id, content, created_at) VALUES ($1, $2, NULL, $3) RETURNING id",
        )
        .bind(conversation)
        .bind(a)
        .bind(chrono::Utc::now() - chrono::Duration::seconds(60))
        .fetch_one(&db.pool)
        .await
        .expect("failed to insert a test fan-out message");

        let device_id: Uuid = sqlx::query_scalar(
            "INSERT INTO device_keys (user_id, public_key, device_label) VALUES ($1, 'fake-pubkey', 'test device') RETURNING id",
        )
        .bind(b)
        .fetch_one(&db.pool)
        .await
        .expect("failed to insert a test device");

        sqlx::query(
            "INSERT INTO message_recipients (message_id, device_id, ciphertext, nonce, sender_public_key) \
             VALUES ($1, $2, 'ct', 'nonce', 'sender-pubkey')",
        )
        .bind(message_id)
        .bind(device_id)
        .execute(&db.pool)
        .await
        .expect("failed to insert a test message_recipients row");

        sweep_once(&db).await.expect("sweep should succeed");

        let recipient_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM message_recipients WHERE message_id = $1")
            .bind(message_id)
            .fetch_one(&db.pool)
            .await
            .expect("failed to count message_recipients rows");
        assert_eq!(recipient_rows, 0, "deleting the swept message must cascade-delete its message_recipients ciphertext");

        cleanup_test_conversation(&db, conversation).await;
        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn setting_the_timer_via_sql_is_what_the_route_itself_stores() {
        // Not a route-level test (that lives in routes::conversations::tests
        // if/when added) -- just confirms the model's FromRow mapping
        // actually matches what the migration created, so a mismatch here
        // (rather than only surfacing as a runtime decode panic from a real
        // route call) fails this test specifically.
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let conversation = create_test_conversation(&db, a, b, None).await;

        let updated: DisappearingTimer = sqlx::query_as(
            "UPDATE conversations SET disappearing_seconds = $1 WHERE id = $2 RETURNING disappearing_seconds",
        )
        .bind(86400)
        .bind(conversation)
        .fetch_one(&db.pool)
        .await
        .expect("failed to update the timer");

        assert_eq!(updated.disappearing_seconds, Some(86400));

        cleanup_test_conversation(&db, conversation).await;
        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }
}
