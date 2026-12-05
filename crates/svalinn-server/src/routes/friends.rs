// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

use axum::{
    extract::{Path, State},
    http::header,
    response::{Html, IntoResponse},
    Json,
};
use rand::Rng;
use serde::Deserialize;
use uuid::Uuid;

use crate::db::Database;
use crate::errors::AppError;
use crate::extractors::auth::{CurrentSession, CurrentUser};
use crate::files::sign_opt;
use crate::models::friend::{FriendRequestView, FriendView, InviteCodePreview, PublicInviteCodePreview};
use crate::models::message::BroadcastMessage;
use crate::rate_limit::{ClientIp, FRIEND_CODE_PER_USER, FRIEND_CODE_PREVIEW_PER_IP};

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

/// Same alphabet/length as `routes::invites`' server-invite codes (no
/// 0/O/1/l/I, easy to read out and type), kept as its own copy here rather
/// than a shared helper -- the two code spaces are unrelated and have no
/// reason to be coupled.
const INVITE_CODE_LENGTH: usize = 10;
const INVITE_CODE_ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn new_invite_code() -> String {
    let mut rng = rand::thread_rng();
    (0..INVITE_CODE_LENGTH)
        .map(|_| INVITE_CODE_ALPHABET[rng.gen_range(0..INVITE_CODE_ALPHABET.len())] as char)
        .collect()
}

/// Accepts a bare code or anything ending in one, like a pasted link
/// ".../add/AbCd234xyz" -- same convention as `routes::invites::normalize_code`.
fn normalize_invite_code(input: &str) -> Option<String> {
    let code = input.trim().trim_end_matches('/').rsplit('/').next()?.trim();
    (code.len() == INVITE_CODE_LENGTH && code.bytes().all(|b| INVITE_CODE_ALPHABET.contains(&b)))
        .then(|| code.to_string())
}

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
    session: CurrentSession,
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

    request_or_accept(&db, session, recipient_id).await
}

/// The common tail of "ask `recipient_id` to be friends", shared by
/// `send_friend_request` (recipient found by username) and
/// `redeem_invite_code` (recipient found by their personal invite code).
/// Everything upstream of this -- resolving *which* user the caller means,
/// and under what rate limit -- is specific to how the request arrived.
async fn request_or_accept(
    db: &Database,
    CurrentSession { user_id, session_id }: CurrentSession,
    recipient_id: Uuid,
) -> Result<Json<Option<FriendRequestView>>, AppError> {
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
        become_friends(db, user_id, recipient_id).await?;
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

    let mut request = fetch_request(db, request_id).await?;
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

#[derive(serde::Serialize)]
pub struct InviteCodeResponse {
    pub code: String,
}

/// GET /api/v1/friends/invite-code — the caller's personal "add me" code,
/// generating one the first time it's asked for. Unlike server invites,
/// this never expires and isn't limited to a number of uses on its own --
/// it's meant to be posted in a bio or shared as a persistent link/QR, not
/// handed out one-time-use. `regenerate_invite_code` is how to invalidate
/// a leaked or no-longer-wanted one.
pub async fn get_or_create_invite_code(
    State(db): State<Database>,
    CurrentUser(user_id): CurrentUser,
) -> Result<Json<InviteCodeResponse>, AppError> {
    let existing: Option<String> = sqlx::query_scalar("SELECT friend_invite_code FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .flatten();
    if let Some(code) = existing {
        return Ok(Json(InviteCodeResponse { code }));
    }

    let code = assign_fresh_invite_code(&db, user_id).await?;
    Ok(Json(InviteCodeResponse { code }))
}

/// POST /api/v1/friends/invite-code — replace the caller's code with a new
/// one, e.g. after sharing it somewhere they regret. The old code stops
/// working immediately (it's just overwritten, not kept around).
pub async fn regenerate_invite_code(
    State(db): State<Database>,
    CurrentUser(user_id): CurrentUser,
) -> Result<Json<InviteCodeResponse>, AppError> {
    let code = assign_fresh_invite_code(&db, user_id).await?;
    Ok(Json(InviteCodeResponse { code }))
}

/// Generates a code, retrying on the (very unlikely) collision -- same
/// pattern as `routes::invites::create_invite`.
async fn assign_fresh_invite_code(db: &Database, user_id: Uuid) -> Result<String, AppError> {
    for _ in 0..5 {
        let code = new_invite_code();
        let updated = sqlx::query("UPDATE users SET friend_invite_code = $1 WHERE id = $2")
            .bind(&code)
            .bind(user_id)
            .execute(&db.pool)
            .await;
        match updated {
            Ok(_) => return Ok(code),
            // Unique violation on the code -- try another one.
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("23505") => continue,
            Err(e) => return Err(AppError::Database(e.to_string())),
        }
    }
    Err(AppError::Internal("Couldn't generate a unique invite code".into()))
}

fn invalid_invite_code() -> AppError {
    AppError::NotFound("This invite code is invalid".into())
}

/// GET /api/v1/friends/invite-code/:code — who the code belongs to, so the
/// redeemer can see who they'd be friending before they commit to it.
/// Doesn't require the two to already know each other's username.
pub async fn preview_invite_code(
    State(db): State<Database>,
    CurrentSession { user_id, session_id }: CurrentSession,
    Path(code): Path<String>,
) -> Result<Json<InviteCodePreview>, AppError> {
    db.limits.hit(&FRIEND_CODE_PER_USER, &user_id.to_string())?;
    let code = normalize_invite_code(&code).ok_or_else(invalid_invite_code)?;

    let mut preview: InviteCodePreview = sqlx::query_as(
        r#"
        SELECT id, username, avatar_url, badge_emblem,
               COALESCE(site_role = 'owner', false) AS is_site_owner, has_beta_badge
        FROM users
        WHERE friend_invite_code = $1 AND banned_at IS NULL
        "#,
    )
    .bind(&code)
    .fetch_optional(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(invalid_invite_code)?;

    sign_opt(&mut preview.avatar_url, user_id, session_id);
    Ok(Json(preview))
}

/// GET /api/v1/friends/invite-code/:code/public — the same lookup as
/// `preview_invite_code`, but reachable by anyone with no Svalinn account
/// or session at all. This is what the public `/invite/:code` landing page
/// calls: someone who scanned a QR code or opened a shared link off their
/// phone has no session to send, so the normal (authenticated) preview
/// endpoint isn't reachable for them. Kept as a separate, much thinner
/// response (`PublicInviteCodePreview` — username only) rather than
/// loosening `preview_invite_code` itself, so the one response shape that
/// actually goes out to anonymous callers is deliberately minimal.
pub async fn preview_invite_code_public(
    State(db): State<Database>,
    ClientIp(ip): ClientIp,
    Path(code): Path<String>,
) -> Result<Json<PublicInviteCodePreview>, AppError> {
    let ip = ip.to_string();
    db.limits.hit(&FRIEND_CODE_PREVIEW_PER_IP, &ip)?;
    let code = normalize_invite_code(&code).ok_or_else(invalid_invite_code)?;

    let preview: PublicInviteCodePreview =
        sqlx::query_as("SELECT username FROM users WHERE friend_invite_code = $1 AND banned_at IS NULL")
            .bind(&code)
            .fetch_optional(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or_else(invalid_invite_code)?;

    Ok(Json(preview))
}

/// POST /api/v1/friends/invite-code/:code — redeem it: send (or, if
/// they'd already requested the caller, accept) a friend request to
/// whoever the code belongs to.
pub async fn redeem_invite_code(
    State(db): State<Database>,
    session: CurrentSession,
    Path(code): Path<String>,
) -> Result<Json<Option<FriendRequestView>>, AppError> {
    db.limits.hit(&FRIEND_CODE_PER_USER, &session.user_id.to_string())?;
    let code = normalize_invite_code(&code).ok_or_else(invalid_invite_code)?;

    let recipient_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM users WHERE friend_invite_code = $1 AND banned_at IS NULL")
            .bind(&code)
            .fetch_optional(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    let recipient_id = recipient_id.ok_or_else(invalid_invite_code)?;

    request_or_accept(&db, session, recipient_id).await
}

/// GET /invite/:code — a static, server-rendered landing page for a shared
/// invite link or scanned QR code, same pattern as
/// `routes::auth::reset_password_page`: one fixed HTML string regardless
/// of the path, with the code read client-side from `location.pathname`
/// and never interpolated into the response, so there's no injection
/// surface for a crafted code to land in. It exists because the invite
/// code itself (`get_or_create_invite_code`) is meant to be shared as "a
/// persistent link/QR, not handed out one-time-use" -- a link someone
/// scans off a phone has no Svalinn session behind it, so it has to lead
/// somewhere that doesn't require one. This page doesn't redeem anything
/// by itself (that still needs the app and an account); it just confirms
/// whose code it is and tells the person what to do with it.
pub async fn invite_landing_page() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
            ),
        ],
        Html(INVITE_LANDING_PAGE_HTML),
    )
}

const INVITE_LANDING_PAGE_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Add me on Svalinn</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  body { font-family: ui-monospace, monospace; background: #0a0e0a; color: #00ff00; display: flex;
         align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  main { width: 100%; max-width: 360px; padding: 2rem; border: 2px solid #00ff00; box-sizing: border-box;
         text-align: center; }
  h1 { font-size: 1.1rem; text-transform: uppercase; letter-spacing: 0.1em; margin-top: 0; }
  #who { font-size: 0.85rem; color: #00aa00; min-height: 1.2em; }
  #code { font-size: 1.4rem; letter-spacing: 0.15em; font-weight: bold; margin: 1.25rem 0;
          padding: 0.75rem; border: 1px solid #00ff00; word-break: break-all; }
  button { width: 100%; padding: 0.6rem; background: #00ff00; color: black; border: none;
           font-weight: bold; text-transform: uppercase; letter-spacing: 0.05em; cursor: pointer; font: inherit; }
  p { font-size: 0.75rem; color: #00aa00; line-height: 1.4; }
  .error { color: #ff5555; }
</style>
</head>
<body>
<main>
  <h1>Add me on Svalinn</h1>
  <div id="who">Looking up this code&hellip;</div>
  <div id="code"></div>
  <button id="copy" type="button" disabled>Copy code</button>
  <p>Open Svalinn, go to Friends &rarr; Add by code, and paste this in. You'll need a Svalinn account first if you don't have one yet.</p>
</main>
<script>
(function () {
  var code = (location.pathname.split('/').pop() || '').trim();
  var who = document.getElementById('who');
  var codeEl = document.getElementById('code');
  var copyBtn = document.getElementById('copy');
  if (!code) {
    who.textContent = 'This link is missing its code.';
    who.className = 'error';
    return;
  }
  codeEl.textContent = code;
  fetch('/api/v1/friends/invite-code/' + encodeURIComponent(code) + '/public')
    .then(function (r) { if (!r.ok) throw new Error(); return r.json(); })
    .then(function (data) { who.textContent = data.username + ' wants to connect on Svalinn:'; })
    .catch(function () {
      who.textContent = 'This invite code is invalid or no longer active.';
      who.className = 'error';
    });
  copyBtn.disabled = false;
  copyBtn.addEventListener('click', function () {
    navigator.clipboard.writeText(code).then(function () {
      copyBtn.textContent = 'Copied!';
      setTimeout(function () { copyBtn.textContent = 'Copy code'; }, 1500);
    });
  });
})();
</script>
</body>
</html>
"#;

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

    #[tokio::test]
    async fn invite_code_is_created_lazily_and_stable() {
        let db = test_db().await;
        let a = create_test_user(&db).await;

        let first = get_or_create_invite_code(State(db.clone()), CurrentUser(a))
            .await
            .expect("first call should create a code")
            .0
            .code;
        assert_eq!(first.len(), INVITE_CODE_LENGTH);

        let second = get_or_create_invite_code(State(db.clone()), CurrentUser(a))
            .await
            .expect("second call should return the same code")
            .0
            .code;
        assert_eq!(first, second, "the code should be stable across calls, not regenerated every time");

        cleanup_test_user(&db, a).await;
    }

    #[tokio::test]
    async fn regenerating_invalidates_the_old_code() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;

        let old_code =
            get_or_create_invite_code(State(db.clone()), CurrentUser(a)).await.expect("create failed").0.code;
        let new_code =
            regenerate_invite_code(State(db.clone()), CurrentUser(a)).await.expect("regenerate failed").0.code;
        assert_ne!(old_code, new_code);

        let err = preview_invite_code(State(db.clone()), fake_session(b), Path(old_code))
            .await
            .expect_err("the old code should no longer resolve to anyone");
        assert!(matches!(err, AppError::NotFound(_)), "expected NotFound, got {err:?}");

        let preview = preview_invite_code(State(db.clone()), fake_session(b), Path(new_code))
            .await
            .expect("the new code should resolve")
            .0;
        assert_eq!(preview.id, a);

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    fn test_ip() -> ClientIp {
        ClientIp(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)))
    }

    #[tokio::test]
    async fn public_preview_resolves_a_code_with_no_session_at_all() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let a_username = username_of(&db, a).await;

        let code = get_or_create_invite_code(State(db.clone()), CurrentUser(a)).await.expect("create failed").0.code;

        let preview = preview_invite_code_public(State(db.clone()), test_ip(), Path(code))
            .await
            .expect("public preview should resolve a live code with no session")
            .0;
        assert_eq!(preview.username, a_username, "should report whoever the code belongs to");

        cleanup_test_user(&db, a).await;
    }

    #[tokio::test]
    async fn public_preview_rejects_an_invalidated_code() {
        let db = test_db().await;
        let a = create_test_user(&db).await;

        let old_code =
            get_or_create_invite_code(State(db.clone()), CurrentUser(a)).await.expect("create failed").0.code;
        let _ = regenerate_invite_code(State(db.clone()), CurrentUser(a)).await.expect("regenerate failed");

        let err = preview_invite_code_public(State(db.clone()), test_ip(), Path(old_code))
            .await
            .expect_err("a regenerated-away code should no longer resolve, even on the public endpoint");
        assert!(matches!(err, AppError::NotFound(_)), "expected NotFound, got {err:?}");

        cleanup_test_user(&db, a).await;
    }

    #[tokio::test]
    async fn redeeming_a_code_sends_a_friend_request_without_knowing_a_username() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;

        let a_code = get_or_create_invite_code(State(db.clone()), CurrentUser(a)).await.expect("create failed").0.code;

        let sent = redeem_invite_code(State(db.clone()), fake_session(b), Path(a_code))
            .await
            .expect("redeem failed")
            .0
            .expect("expected a new pending request, not an auto-accept");
        assert_eq!(sent.sender_id, b);
        assert_eq!(sent.recipient_id, a);

        let _ = accept_friend_request(State(db.clone()), fake_session(a), Path(sent.id)).await.expect("accept failed");
        let a_friends = list_friends(State(db.clone()), fake_session(a)).await.expect("list failed").0;
        assert!(a_friends.iter().any(|f| f.id == b));

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn redeeming_a_code_for_someone_who_already_requested_you_auto_accepts() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let a_username = username_of(&db, a).await;

        // b asks a (by username) first ...
        let _ = send_friend_request(State(db.clone()), fake_session(b), Json(SendFriendRequestPayload { username: a_username }))
            .await
            .expect("b's request failed");

        // ... then a redeems b's invite code, which should just complete
        // the existing mutual request rather than create a second one.
        let b_code = get_or_create_invite_code(State(db.clone()), CurrentUser(b)).await.expect("create failed").0.code;
        let result = redeem_invite_code(State(db.clone()), fake_session(a), Path(b_code))
            .await
            .expect("redeem failed")
            .0;
        assert!(result.is_none(), "should auto-accept b's existing request rather than create a new pending one");

        let a_friends = list_friends(State(db.clone()), fake_session(a)).await.expect("list failed").0;
        assert!(a_friends.iter().any(|f| f.id == b));

        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
    }

    #[tokio::test]
    async fn garbage_invite_code_is_not_found() {
        let db = test_db().await;
        let a = create_test_user(&db).await;

        let err = preview_invite_code(State(db.clone()), fake_session(a), Path("not-a-real-code".into()))
            .await
            .expect_err("a malformed code should be rejected");
        assert!(matches!(err, AppError::NotFound(_)));

        cleanup_test_user(&db, a).await;
    }
}
