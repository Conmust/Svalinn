// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::db::Database;
use crate::errors::AppError;
use crate::extractors::auth::CurrentSession;
use crate::files::sign_opt;
use crate::models::friend::{FriendRequestView, FriendView};
use crate::models::message::BroadcastMessage;

const FRIEND_REQUEST_COLUMNS: &str = r#"
    fr.id, fr.sender_id, su.username AS sender_username, su.avatar_url AS sender_avatar_url,
    fr.recipient_id, ru.username AS recipient_username, ru.avatar_url AS recipient_avatar_url,
    fr.created_at
"#;

const FRIEND_REQUEST_JOIN: &str = r#"
    FROM friend_requests fr
    JOIN users su ON su.id = fr.sender_id
    JOIN users ru ON ru.id = fr.recipient_id
"#;

async fn fetch_request(db: &Database, id: Uuid) -> Result<FriendRequestView, AppError> {
    sqlx::query_as(&format!("SELECT {FRIEND_REQUEST_COLUMNS} {FRIEND_REQUEST_JOIN} WHERE fr.id = $1"))
        .bind(id)
        .fetch_optional(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("Friend request not found".into()))
}

/// Creates the symmetric pair of `friendships` rows and tells both sides.
/// Used by `accept_friend_request` and by `send_friend_request` when the
/// other person had already sent a request the other way (see there).
async fn become_friends(db: &Database, a: Uuid, b: Uuid) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO friendships (user_id, friend_id) VALUES ($1, $2), ($2, $1) ON CONFLICT DO NOTHING",
    )
    .bind(a)
    .bind(b)
    .execute(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let _ = db.message_tx.send(BroadcastMessage::to_user(
        "friend_request_accepted",
        serde_json::json!({ "friend_id": b }),
        a,
    ));
    let _ = db.message_tx.send(BroadcastMessage::to_user(
        "friend_request_accepted",
        serde_json::json!({ "friend_id": a }),
        b,
    ));
    Ok(())
}

#[derive(Deserialize)]
pub struct SendFriendRequestPayload {
    pub username: String,
}

/// POST /api/v1/friends/requests — ask `username` to be friends.
///
/// If they'd already sent *us* a request, this just accepts theirs instead
/// of leaving two one-directional requests sitting in each other's way --
/// matching what a person doing this by hand would expect ("oh, we're
/// already both trying").
pub async fn send_friend_request(
    State(db): State<Database>,
    CurrentSession { user_id, session_id }: CurrentSession,
    Json(payload): Json<SendFriendRequestPayload>,
) -> Result<Json<Option<FriendRequestView>>, AppError> {
    let username = payload.username.trim();
    if username.is_empty() {
        return Err(AppError::BadRequest("Username is required".into()));
    }

    let recipient_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE username = $1 AND banned_at IS NULL")
        .bind(username)
        .fetch_optional(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    let recipient_id = recipient_id.ok_or_else(|| AppError::NotFound("No user with that username".into()))?;

    if recipient_id == user_id {
        return Err(AppError::BadRequest("You can't friend yourself".into()));
    }

    let already_friends: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM friendships WHERE user_id = $1 AND friend_id = $2)",
    )
    .bind(user_id)
    .bind(recipient_id)
    .fetch_one(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if already_friends {
        return Err(AppError::BadRequest("You're already friends".into()));
    }

    // Did they already request *us*? Accept theirs instead of erroring or
    // creating a second, redundant request the other way.
    let reverse_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM friend_requests WHERE sender_id = $1 AND recipient_id = $2",
    )
    .bind(recipient_id)
    .bind(user_id)
    .fetch_optional(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if let Some(reverse_id) = reverse_id {
        sqlx::query("DELETE FROM friend_requests WHERE id = $1")
            .bind(reverse_id)
            .execute(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        become_friends(&db, user_id, recipient_id).await?;
        return Ok(Json(None));
    }

    let already_pending: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM friend_requests WHERE sender_id = $1 AND recipient_id = $2)",
    )
    .bind(user_id)
    .bind(recipient_id)
    .fetch_one(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if already_pending {
        return Err(AppError::BadRequest("You already sent this user a friend request".into()));
    }

    let request_id: Uuid = sqlx::query_scalar(
        "INSERT INTO friend_requests (sender_id, recipient_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(user_id)
    .bind(recipient_id)
    .fetch_one(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let mut request = fetch_request(&db, request_id).await?;
    sign_opt(&mut request.sender_avatar_url, user_id, session_id);
    sign_opt(&mut request.recipient_avatar_url, user_id, session_id);

    // Deliberately no avatar_url in the pushed event -- like every other
    // WS event in this codebase, it carries just enough to identify what
    // changed; the recipient's client reacts by calling
    // `GET /api/v1/friends/requests`, which signs the avatar correctly
    // for *that* client's own session.
    let _ = db.message_tx.send(BroadcastMessage::to_user(
        "friend_request_received",
        serde_json::json!({ "request_id": request_id, "sender_id": user_id, "sender_username": request.sender_username }),
        recipient_id,
    ));

    Ok(Json(Some(request)))
}

/// GET /api/v1/friends/requests — the caller's pending requests, split
/// into the ones sent to them and the ones they sent.
#[derive(serde::Serialize)]
pub struct FriendRequestsResponse {
    pub incoming: Vec<FriendRequestView>,
    pub outgoing: Vec<FriendRequestView>,
}

pub async fn list_friend_requests(
    State(db): State<Database>,
    CurrentSession { user_id, session_id }: CurrentSession,
) -> Result<Json<FriendRequestsResponse>, AppError> {
    let mut incoming: Vec<FriendRequestView> = sqlx::query_as(&format!(
        "SELECT {FRIEND_REQUEST_COLUMNS} {FRIEND_REQUEST_JOIN} WHERE fr.recipient_id = $1 ORDER BY fr.created_at DESC"
    ))
    .bind(user_id)
    .fetch_all(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let mut outgoing: Vec<FriendRequestView> = sqlx::query_as(&format!(
        "SELECT {FRIEND_REQUEST_COLUMNS} {FRIEND_REQUEST_JOIN} WHERE fr.sender_id = $1 ORDER BY fr.created_at DESC"
    ))
    .bind(user_id)
    .fetch_all(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    for r in incoming.iter_mut().chain(outgoing.iter_mut()) {
        sign_opt(&mut r.sender_avatar_url, user_id, session_id);
        sign_opt(&mut r.recipient_avatar_url, user_id, session_id);
    }

    Ok(Json(FriendRequestsResponse { incoming, outgoing }))
}

/// POST /api/v1/friends/requests/:id/accept — only the recipient may accept.
pub async fn accept_friend_request(
    State(db): State<Database>,
    CurrentSession { user_id, session_id: _ }: CurrentSession,
    Path(request_id): Path<Uuid>,
) -> Result<Json<()>, AppError> {
    let row: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT sender_id, recipient_id FROM friend_requests WHERE id = $1")
            .bind(request_id)
            .fetch_optional(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    let (sender_id, recipient_id) = row.ok_or_else(|| AppError::NotFound("Friend request not found".into()))?;

    if recipient_id != user_id {
        return Err(AppError::Forbidden("Only the recipient can accept this request".into()));
    }

    sqlx::query("DELETE FROM friend_requests WHERE id = $1")
        .bind(request_id)
        .execute(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    become_friends(&db, sender_id, recipient_id).await?;
    Ok(Json(()))
}

/// DELETE /api/v1/friends/requests/:id — decline (as recipient) or cancel
/// (as sender) a pending request. Either side of it may delete it; which
/// one tells the other side via a different event, so the right UI update
/// happens (an incoming request disappearing vs. "they declined").
pub async fn delete_friend_request(
    State(db): State<Database>,
    CurrentSession { user_id, session_id: _ }: CurrentSession,
    Path(request_id): Path<Uuid>,
) -> Result<Json<()>, AppError> {
    let row: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT sender_id, recipient_id FROM friend_requests WHERE id = $1")
            .bind(request_id)
            .fetch_optional(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    let (sender_id, recipient_id) = row.ok_or_else(|| AppError::NotFound("Friend request not found".into()))?;

    if user_id != sender_id && user_id != recipient_id {
        return Err(AppError::Forbidden("Not your request".into()));
    }

    sqlx::query("DELETE FROM friend_requests WHERE id = $1")
        .bind(request_id)
        .execute(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let other = if user_id == sender_id { recipient_id } else { sender_id };
    let event = if user_id == sender_id { "friend_request_cancelled" } else { "friend_request_declined" };
    let _ = db.message_tx.send(BroadcastMessage::to_user(
        event,
        serde_json::json!({ "request_id": request_id }),
        other,
    ));

    Ok(Json(()))
}

/// GET /api/v1/friends — the caller's friends, most recently added first.
pub async fn list_friends(
    State(db): State<Database>,
    CurrentSession { user_id, session_id }: CurrentSession,
) -> Result<Json<Vec<FriendView>>, AppError> {
    let mut friends: Vec<FriendView> = sqlx::query_as(
        r#"
        SELECT u.id, u.username, u.is_online, u.status, u.patron_tier, u.avatar_url,
               u.badge_emblem, COALESCE(u.site_role = 'owner', false) AS is_site_owner,
               u.has_beta_badge, f.created_at AS friends_since
        FROM friendships f
        JOIN users u ON u.id = f.friend_id
        WHERE f.user_id = $1
        ORDER BY f.created_at DESC
        "#,
    )
    .bind(user_id)
    .fetch_all(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    for f in &mut friends {
        sign_opt(&mut f.avatar_url, user_id, session_id);
    }
    Ok(Json(friends))
}

/// DELETE /api/v1/friends/:user_id — remove a friend. Idempotent: removing
/// someone who isn't (or is no longer) a friend just does nothing rather
/// than erroring, since the end state the caller wants either way is "we
/// are not friends".
pub async fn remove_friend(
    State(db): State<Database>,
    CurrentSession { user_id, session_id: _ }: CurrentSession,
    Path(friend_id): Path<Uuid>,
) -> Result<Json<()>, AppError> {
    sqlx::query("DELETE FROM friendships WHERE (user_id = $1 AND friend_id = $2) OR (user_id = $2 AND friend_id = $1)")
        .bind(user_id)
        .bind(friend_id)
        .execute(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    let _ = db.message_tx.send(BroadcastMessage::to_user(
        "friend_removed",
        serde_json::json!({ "friend_id": user_id }),
        friend_id,
    ));

    Ok(Json(()))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    async fn username_of(db: &Database, user_id: Uuid) -> String {
        sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&db.pool)
            .await
            .expect("failed to fetch username")
    }

    /// Relies on `ON DELETE CASCADE` from `friend_requests`/`friendships`
    /// back to `users` to clean up everything the test created.
    async fn cleanup_test_user(db: &Database, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&db.pool).await;
    }

    fn fake_session(user_id: Uuid) -> CurrentSession {
        CurrentSession { user_id, session_id: Uuid::new_v4() }
    }

    #[tokio::test]
    async fn send_request_then_accept_makes_them_friends() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let b_username = username_of(&db, b).await;

        let sent = send_friend_request(
            State(db.clone()),
            fake_session(a),
            Json(SendFriendRequestPayload { username: b_username }),
        )
        .await
        .expect("send_friend_request failed")
        .0
        .expect("expected a new pending request, not an auto-accept");
        assert_eq!(sent.sender_id, a);
        assert_eq!(sent.recipient_id, b);

        let _ = accept_friend_request(State(db.clone()), fake_session(b), Path(sent.id))
            .await
            .expect("accept_friend_request failed");

        let a_friends = list_friends(State(db.clone()), fake_session(a)).await.expect("list_friends failed").0;
        assert!(a_friends.iter().any(|f| f.id == b), "b should be in a's friends list");
        let b_friends = list_friends(State(db.clone()), fake_session(b)).await.expect("list_friends failed").0;
        assert!(b_friends.iter().any(|f| f.id == a), "a should be in b's friends list");

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn mutual_requests_auto_accept_instead_of_erroring() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let a_username = username_of(&db, a).await;
        let b_username = username_of(&db, b).await;

        let _ = send_friend_request(State(db.clone()), fake_session(a), Json(SendFriendRequestPayload { username: b_username }))
            .await
            .expect("a's request failed");

        // b requesting a back should accept a's existing request rather
        // than creating a redundant second one.
        let result = send_friend_request(State(db.clone()), fake_session(b), Json(SendFriendRequestPayload { username: a_username }))
            .await
            .expect("b's request failed")
            .0;
        assert!(result.is_none(), "reverse request should auto-accept, not create a new pending request");

        let a_friends = list_friends(State(db.clone()), fake_session(a)).await.expect("list_friends failed").0;
        assert!(a_friends.iter().any(|f| f.id == b));

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn only_recipient_can_accept() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let b_username = username_of(&db, b).await;

        let sent = send_friend_request(State(db.clone()), fake_session(a), Json(SendFriendRequestPayload { username: b_username }))
            .await
            .expect("send failed")
            .0
            .expect("expected a pending request");

        let err = accept_friend_request(State(db.clone()), fake_session(a), Path(sent.id))
            .await
            .expect_err("sender should not be able to accept their own request");
        assert!(matches!(err, AppError::Forbidden(_)));

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn rejects_self_friend_request() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let a_username = username_of(&db, a).await;

        let err = send_friend_request(State(db.clone()), fake_session(a), Json(SendFriendRequestPayload { username: a_username }))
            .await
            .expect_err("should not be able to friend yourself");
        assert!(matches!(err, AppError::BadRequest(_)));

        cleanup_test_user(&db, a).await;
    }

    #[tokio::test]
    async fn remove_friend_is_symmetric_and_idempotent() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let b_username = username_of(&db, b).await;

        let sent = send_friend_request(State(db.clone()), fake_session(a), Json(SendFriendRequestPayload { username: b_username }))
            .await
            .expect("send failed")
            .0
            .expect("expected a pending request");
        let _ = accept_friend_request(State(db.clone()), fake_session(b), Path(sent.id)).await.expect("accept failed");

        let _ = remove_friend(State(db.clone()), fake_session(a), Path(b)).await.expect("remove_friend failed");

        let a_friends = list_friends(State(db.clone()), fake_session(a)).await.expect("list_friends failed").0;
        assert!(!a_friends.iter().any(|f| f.id == b));
        let b_friends = list_friends(State(db.clone()), fake_session(b)).await.expect("list_friends failed").0;
        assert!(!b_friends.iter().any(|f| f.id == a), "removal should be symmetric");

        // Removing again (already not friends) should be a no-op, not an error.
        let _ = remove_friend(State(db.clone()), fake_session(a), Path(b)).await.expect("second remove_friend should be a no-op, not an error");

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn decline_removes_request_without_creating_friendship() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let b_username = username_of(&db, b).await;

        let sent = send_friend_request(State(db.clone()), fake_session(a), Json(SendFriendRequestPayload { username: b_username }))
            .await
            .expect("send failed")
            .0
            .expect("expected a pending request");

        let _ = delete_friend_request(State(db.clone()), fake_session(b), Path(sent.id)).await.expect("decline failed");

        let a_friends = list_friends(State(db.clone()), fake_session(a)).await.expect("list_friends failed").0;
        assert!(!a_friends.iter().any(|f| f.id == b), "declining should not create a friendship");

        let requests = list_friend_requests(State(db.clone()), fake_session(a)).await.expect("list failed").0;
        assert!(requests.outgoing.is_empty(), "declined request should be gone");

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }
}
