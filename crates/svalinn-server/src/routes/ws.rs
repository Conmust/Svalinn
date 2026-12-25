// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

use axum::{
    extract::{Query, State, WebSocketUpgrade, ws::{CloseFrame, Message, WebSocket}},
    response::{Response, IntoResponse},
    http::StatusCode,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::db::Database;
use crate::models::message::BroadcastMessage;
use crate::sessions::{check_access, AccessDenied};

/// Client-to-server event types the WS forwards to another user, for call
/// signaling. Everything else a client sends is ignored (see
/// `handle_client_message`) -- this is deliberately an allow-list, not a
/// general relay, so the socket can't be used to message arbitrary payloads
/// to arbitrary users under other event names.
const RELAYABLE_EVENT_TYPES: &[&str] = &[
    "call-invite",
    "call-accept",
    "call-reject",
    "call-busy",
    "call-cancel",
    "call-hangup",
    "webrtc-offer",
    "webrtc-answer",
    "ice-candidate",
    // Screen sharing within an already-connected 1:1 call: the sharer tells
    // the peer explicitly, rather than the peer inferring it from the SDP,
    // so the two can't race/desync when the resulting renegotiation's
    // offer/answer is still in flight -- see `lib/calls.ts`'s header
    // comment above `startScreenShare`.
    "screen-share-start",
    "screen-share-stop",
];

/// Signaling for a voice channel's WebRTC mesh (see `routes/voice.rs` and
/// the client's `lib/voiceChannel.ts`). Kept separate from
/// `RELAYABLE_EVENT_TYPES` above because it's authorized differently: a DM
/// call's offer/answer/ICE events are allowed between two users who share
/// a conversation, but these carry a `channel_id` instead and are only
/// relayed between two users who are both currently joined to that voice
/// channel (see `relay_voice_signal`).
const VOICE_SIGNAL_EVENT_TYPES: &[&str] = &["voice-offer", "voice-answer", "voice-ice-candidate"];

#[derive(Deserialize)]
struct ClientEvent {
    #[serde(rename = "type")]
    event_type: String,
    // The client's `wsClient.send(type, payload)` wraps everything as
    // `{ type, payload }`, so `to_user` -- set by `sendSignal` in
    // `lib/calls.ts` -- arrives nested inside `payload`, not as a sibling
    // of `type`.
    #[serde(default)]
    payload: serde_json::Value,
}

#[derive(Deserialize)]
pub struct WsQuery {
    token: Option<String>,
}

pub async fn websocket_handler(
    ws: WebSocketUpgrade,
    Query(query): Query<WsQuery>,
    State(db): State<Database>,
) -> Response {
    // 1. Validate the token from the query string
    let claims = match query.token.as_deref().map(crate::extractors::auth::decode_access_token) {
        Some(Ok(claims)) => claims,
        Some(Err(e)) => {
            eprintln!("❌ WebSocket JWT decode error: {:?}", e);
            return StatusCode::UNAUTHORIZED.into_response();
        }
        None => {
            eprintln!("❌ WebSocket connection rejected: No token provided in query string");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    // 2. Start collecting events before the client sees the connection open.
    //    They wait here until access has been checked. Subscribing any later
    //    would lose whatever is sent while the checks below are running.
    let broadcast_rx = db.message_tx.subscribe();

    // 3. Upgrade first, then check access, so a refusal can be sent as a close
    //    code the app understands (browsers can't see an HTTP refusal here).
    ws.on_upgrade(move |socket| async move {
        handle_socket_connection(socket, claims.sub, claims.sid, db, broadcast_rx).await;
    })
}

// CodeQL flags the three log lines in this function ("connected", "Closing
// WebSocket", "disconnected") as "cleartext logging of sensitive
// information" because they interpolate `user_id`. False positive: `user_id`
// is an opaque `Uuid`, not a credential, and `AccessDenied::message()`
// (sessions.rs) returns only a fixed string or an admin-entered ban reason
// -- never a secret value.
async fn handle_socket_connection(
    socket: WebSocket,
    user_id: Uuid,
    session_id: Option<Uuid>,
    db: Database,
    mut broadcast_rx: broadcast::Receiver<BroadcastMessage>,
) {
    let (mut sender, mut receiver) = socket.split();

    // Register before checking access, so a ban landing in between still
    // reaches this connection.
    let session_id = session_id.unwrap_or_else(Uuid::nil);
    let (conn_id, mut kicked) = db.connections.register(user_id, session_id);

    if let Err(denied) = check_access(&db, user_id, session_id).await {
        db.connections.unregister(conn_id);
        let _ = sender.send(close_message(&denied)).await;
        return;
    }

    println!("🔌 User {} connected to WebSocket", user_id);
    crate::presence::connected(&db, user_id).await;

    // Outgoing messages go through one channel and one sending task.
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let closing = matches!(msg, Message::Close(_));
            if sender.send(msg).await.is_err() || closing {
                break; // client disconnected, or we just closed the connection
            }
        }
    });

    // Forward broadcast events. Events tied to a server only go to its members.
    let pool = db.pool.clone();
    let broadcast_tx = tx.clone();
    let broadcast_task = tokio::spawn(async move {
        loop {
            let broadcast_msg = match broadcast_rx.recv().await {
                Ok(msg) => msg,
                // Slow client fell behind: skip the missed events, keep going.
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            };

            if let Some(target) = broadcast_msg.to_user {
                if target != user_id {
                    continue;
                }
            } else if let Some(ref recipients) = broadcast_msg.to_users {
                if !recipients.contains(&user_id) {
                    continue;
                }
            } else if let Some(server_id) = broadcast_msg.server_id {
                let is_member: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM server_members WHERE server_id = $1 AND user_id = $2)",
                )
                .bind(server_id)
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .unwrap_or(false);

                if !is_member {
                    continue;
                }
            }

            // File links in events are signed for this recipient's session.
            let mut broadcast_msg = broadcast_msg;
            crate::files::sign_json(&mut broadcast_msg.payload, user_id, session_id);

            if let Ok(json_str) = serde_json::to_string(&broadcast_msg) {
                if broadcast_tx.send(Message::Text(json_str)).is_err() {
                    break;
                }
            }
        }
    });

    // Run until the client leaves or access is revoked.
    loop {
        tokio::select! {
            incoming = receiver.next() => match incoming {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(Message::Text(text))) => {
                    handle_client_message(&db, user_id, &text).await;
                }
                Some(Ok(_)) => {} // binary/ping/pong frames: nothing to act on
            },
            Some(denied) = kicked.recv() => {
                // Stop delivering events first, then tell the client why.
                broadcast_task.abort();
                println!("⛔ Closing WebSocket for user {}: {}", user_id, denied.message());
                let _ = tx.send(close_message(&denied));
                break;
            }
        }
    }

    // Clean up when the client disconnects or is kicked.
    broadcast_task.abort();
    drop(tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), send_task).await;
    db.connections.unregister(conn_id);
    crate::presence::disconnected(&db, user_id).await;

    // Also drop them from any voice channel they were in. A closed socket
    // (a crash, a closed laptop lid) never gets to call the `leave`
    // endpoint itself, so without this the roster -- and everyone else's
    // WebRTC mesh with them -- would be stuck thinking they're still there.
    announce_voice_departures(&db, user_id).await;

    println!("🔌 User {} disconnected from WebSocket", user_id);
}

/// Tells every member who can still view each of `user_id`'s voice channels
/// that they left, after an ungraceful disconnect (the client never got to
/// call `leave_voice_channel` itself) drops them from the in-memory roster.
///
/// Uses the same `broadcast_to_channel_viewers` helper as
/// `routes/voice.rs`'s own `leave_voice_channel` -- this is the other place
/// `voice_participant_left` gets sent from, and it needs the identical
/// scoping for the identical reason: a member denied VIEW_CHANNEL on a
/// private voice channel must not learn, live over the socket, that someone
/// was just in it, whether they left by calling the endpoint or by their
/// connection simply dropping.
async fn announce_voice_departures(db: &Database, user_id: Uuid) {
    for channel_id in db.voice.leave_all(user_id).await {
        if let Ok(server_id) = crate::access::channel_server_id(db, channel_id).await {
            crate::routes::voice::broadcast_to_channel_viewers(
                db,
                "voice_participant_left",
                serde_json::json!({ "channel_id": channel_id, "user_id": user_id }),
                server_id,
                channel_id,
            )
            .await;
        }
    }
}

/// Dispatches an allow-listed client event to the right relay, based on
/// which list of event types it belongs to.
async fn handle_client_message(db: &Database, from_user: Uuid, text: &str) {
    let Ok(event) = serde_json::from_str::<ClientEvent>(text) else { return };
    if RELAYABLE_EVENT_TYPES.contains(&event.event_type.as_str()) {
        relay_dm_signal(db, from_user, event).await;
    } else if VOICE_SIGNAL_EVENT_TYPES.contains(&event.event_type.as_str()) {
        relay_voice_signal(db, from_user, event).await;
    } else if event.event_type == "typing" {
        handle_typing(db, from_user, event).await;
    }
}

/// Broadcasts a lightweight "this user is typing" signal -- never message
/// content, just who and where -- to whoever would actually see it land:
/// the rest of a channel's members who can view it, or the other
/// participant of a DM conversation. The client is expected to resend this
/// every few seconds while the user is actively composing (see
/// `lib/typing.ts`) and the receiver times the indicator out on its own
/// after a few seconds of silence, rather than this needing an explicit
/// "stopped typing" event -- so a client that goes away mid-type (tab
/// closed, connection dropped) never leaves a stuck indicator behind.
async fn handle_typing(db: &Database, from_user: Uuid, event: ClientEvent) {
    let Some(payload_map) = event.payload.as_object() else { return };

    if let Some(channel_id) = payload_map
        .get("channel_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        // The same permission a real send needs -- someone who can't post
        // in a channel shouldn't be able to show up as "typing" in it
        // either, and this also implicitly confirms they're a member who
        // can view it (so the broadcast below can't be spoofed by sending
        // a `channel_id` for a channel this user has no access to).
        if crate::permissions::require_channel_permission(
            db,
            channel_id,
            from_user,
            crate::permissions::Permission::SEND_MESSAGES,
        )
        .await
        .is_err()
        {
            return;
        }
        let Ok(server_id) = crate::access::channel_server_id(db, channel_id).await else { return };
        crate::routes::voice::broadcast_to_channel_viewers(
            db,
            "typing",
            serde_json::json!({ "channel_id": channel_id, "user_id": from_user }),
            server_id,
            channel_id,
        )
        .await;
        return;
    }

    if let Some(conversation_id) = payload_map
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        let participants: Vec<Uuid> =
            sqlx::query_scalar("SELECT user_id FROM conversation_participants WHERE conversation_id = $1")
                .bind(conversation_id)
                .fetch_all(&db.pool)
                .await
                .unwrap_or_default();

        if !participants.contains(&from_user) {
            return; // not a participant of this conversation -- ignore, same as an unviewable channel_id above
        }
        let others: Vec<Uuid> = participants.into_iter().filter(|id| *id != from_user).collect();
        if others.is_empty() {
            return;
        }

        let _ = db.message_tx.send(BroadcastMessage::to_users(
            "typing",
            serde_json::json!({ "conversation_id": conversation_id, "user_id": from_user }),
            others,
        ));
    }
}

/// Relays a 1:1 call-signaling event to its target user, after checking the
/// sender and target actually share a DM conversation -- without that, the
/// WS could otherwise be used to ring or message any user id a client cares
/// to send, not just people already in your DMs.
async fn relay_dm_signal(db: &Database, from_user: Uuid, mut event: ClientEvent) {
    let Some(payload_map) = event.payload.as_object_mut() else { return };
    // `to_user` rides inside the payload (see the `ClientEvent` comment
    // above); pull it out here and don't forward it, since it'd otherwise
    // land verbatim in the recipient's own `payload.to_user`, holding
    // their own id right back at them.
    let Some(to_user) = payload_map.remove("to_user").and_then(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok())) else {
        return;
    };
    if to_user == from_user {
        return;
    }

    let shares_conversation: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM conversation_participants a
            JOIN conversation_participants b ON a.conversation_id = b.conversation_id
            WHERE a.user_id = $1 AND b.user_id = $2
        )
        "#,
    )
    .bind(from_user)
    .bind(to_user)
    .fetch_one(&db.pool)
    .await
    .unwrap_or(false);

    if !shares_conversation {
        return;
    }

    // The recipient needs to know who's calling/signaling -- stamp it in
    // server-side rather than trusting a client-supplied `from_user`.
    payload_map.insert("from_user".to_string(), serde_json::Value::String(from_user.to_string()));

    let _ = db.message_tx.send(BroadcastMessage::to_user(&event.event_type, event.payload, to_user));
}

/// Relays a voice-channel signaling event (see `routes/voice.rs`) to its
/// target user, after checking the sender and target are both currently
/// joined to the `channel_id` carried in the payload -- the channel-voice
/// equivalent of `relay_dm_signal`'s shared-conversation check, since
/// there's no DM to look up here.
async fn relay_voice_signal(db: &Database, from_user: Uuid, mut event: ClientEvent) {
    let Some(payload_map) = event.payload.as_object_mut() else { return };
    let Some(to_user) = payload_map.remove("to_user").and_then(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok())) else {
        return;
    };
    if to_user == from_user {
        return;
    }
    let Some(channel_id) = payload_map
        .get("channel_id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
    else {
        return;
    };

    if !db.voice.contains(channel_id, from_user).await || !db.voice.contains(channel_id, to_user).await {
        return;
    }

    payload_map.insert("from_user".to_string(), serde_json::Value::String(from_user.to_string()));
    let _ = db.message_tx.send(BroadcastMessage::to_user(&event.event_type, event.payload, to_user));
}

fn close_message(denied: &AccessDenied) -> Message {
    // Close reasons are limited to 123 bytes.
    let mut reason = denied.message();
    while reason.len() > 123 {
        reason.pop();
    }
    Message::Close(Some(CloseFrame { code: denied.close_code(), reason: reason.into() }))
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

    async fn create_test_server(db: &Database, owner_id: Uuid) -> Uuid {
        let server_id: Uuid = sqlx::query_scalar("INSERT INTO servers (name, owner_id) VALUES ($1, $2) RETURNING id")
            .bind(format!("Test Server {}", Uuid::new_v4()))
            .bind(owner_id)
            .fetch_one(&db.pool)
            .await
            .expect("failed to insert test server");
        sqlx::query("INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'owner')")
            .bind(server_id)
            .bind(owner_id)
            .execute(&db.pool)
            .await
            .expect("failed to insert owner membership");
        server_id
    }

    async fn add_server_member(db: &Database, server_id: Uuid, user_id: Uuid) {
        sqlx::query("INSERT INTO server_members (server_id, user_id, role) VALUES ($1, $2, 'member')")
            .bind(server_id)
            .bind(user_id)
            .execute(&db.pool)
            .await
            .expect("failed to insert member");
    }

    async fn create_test_voice_channel(db: &Database, server_id: Uuid) -> Uuid {
        sqlx::query_scalar("INSERT INTO channels (server_id, name, type) VALUES ($1, $2, 'voice') RETURNING id")
            .bind(server_id)
            .bind(format!("voice-{}", Uuid::new_v4()))
            .fetch_one(&db.pool)
            .await
            .expect("failed to insert test voice channel")
    }

    async fn create_test_text_channel(db: &Database, server_id: Uuid) -> Uuid {
        sqlx::query_scalar("INSERT INTO channels (server_id, name, type) VALUES ($1, $2, 'text') RETURNING id")
            .bind(server_id)
            .bind(format!("text-{}", Uuid::new_v4()))
            .fetch_one(&db.pool)
            .await
            .expect("failed to insert test text channel")
    }

    async fn create_test_conversation(db: &Database, a: Uuid, b: Uuid) -> Uuid {
        let conversation_id: Uuid = sqlx::query_scalar("INSERT INTO conversations DEFAULT VALUES RETURNING id")
            .fetch_one(&db.pool)
            .await
            .expect("failed to insert test conversation");
        sqlx::query("INSERT INTO conversation_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)")
            .bind(conversation_id)
            .bind(a)
            .bind(b)
            .execute(&db.pool)
            .await
            .expect("failed to insert test conversation participants");
        conversation_id
    }

    async fn cleanup_test_server(db: &Database, server_id: Uuid) {
        let _ = sqlx::query("DELETE FROM servers WHERE id = $1").bind(server_id).execute(&db.pool).await;
    }

    async fn cleanup_test_user(db: &Database, user_id: Uuid) {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&db.pool).await;
    }

    /// The disconnect-cleanup counterpart of
    /// `routes::voice::tests::voice_broadcasts_exclude_a_member_denied_view_channel`:
    /// an ungraceful disconnect (socket just drops, `leave_voice_channel` is
    /// never called) must scope its `voice_participant_left` announcement
    /// the same way the explicit endpoint does.
    #[tokio::test]
    async fn announce_voice_departures_excludes_a_member_denied_view_channel() {
        let db = test_db().await;
        let owner = create_test_user(&db).await;
        let server = create_test_server(&db, owner).await;
        let channel = create_test_voice_channel(&db, server).await;

        let viewer = create_test_user(&db).await;
        add_server_member(&db, server, viewer).await;
        let blocked = create_test_user(&db).await;
        add_server_member(&db, server, blocked).await;

        sqlx::query("INSERT INTO channel_member_overwrites (channel_id, user_id, allow, deny) VALUES ($1, $2, 0, $3)")
            .bind(channel)
            .bind(blocked)
            .bind(crate::permissions::Permission::VIEW_CHANNEL.0)
            .execute(&db.pool)
            .await
            .expect("inserting the member overwrite should succeed");

        // Put the owner in the roster directly, bypassing the join endpoint
        // -- `announce_voice_departures` is exercised as if their socket had
        // just dropped mid-call.
        db.voice.join(channel, owner, "owner".to_string()).await;

        let mut rx = db.message_tx.subscribe();
        announce_voice_departures(&db, owner).await;

        let left = rx.try_recv().expect("a voice_participant_left event should have been broadcast");
        assert_eq!(left.event_type, "voice_participant_left");
        let recipients = left.to_users.expect("voice_participant_left must be scoped with to_users, not sent to the whole server");
        assert!(recipients.contains(&viewer), "a member with VIEW_CHANNEL must still see the departure");
        assert!(
            !recipients.contains(&blocked),
            "a member denied VIEW_CHANNEL must not see who left a private voice channel, even on an ungraceful disconnect"
        );

        cleanup_test_server(&db, server).await;
        cleanup_test_user(&db, owner).await;
        cleanup_test_user(&db, viewer).await;
        cleanup_test_user(&db, blocked).await;
    }

    fn typing_event(payload: serde_json::Value) -> ClientEvent {
        ClientEvent { event_type: "typing".to_string(), payload }
    }

    /// Mirrors `announce_voice_departures_excludes_a_member_denied_view_channel`
    /// above: a typing indicator must be scoped exactly like any other
    /// channel broadcast, and must never be accepted from someone who
    /// couldn't actually post there in the first place (so the broadcast
    /// can't be spoofed with an arbitrary `channel_id`).
    #[tokio::test]
    async fn typing_in_a_channel_reaches_viewers_and_rejects_a_non_member() {
        let db = test_db().await;
        let owner = create_test_user(&db).await;
        let server = create_test_server(&db, owner).await;
        let channel = create_test_text_channel(&db, server).await;

        let viewer = create_test_user(&db).await;
        add_server_member(&db, server, viewer).await;
        let blocked = create_test_user(&db).await;
        add_server_member(&db, server, blocked).await;
        sqlx::query("INSERT INTO channel_member_overwrites (channel_id, user_id, allow, deny) VALUES ($1, $2, 0, $3)")
            .bind(channel)
            .bind(blocked)
            .bind(crate::permissions::Permission::VIEW_CHANNEL.0)
            .execute(&db.pool)
            .await
            .expect("inserting the member overwrite should succeed");
        let outsider = create_test_user(&db).await; // never joined the server at all

        let mut rx = db.message_tx.subscribe();
        handle_typing(&db, owner, typing_event(serde_json::json!({ "channel_id": channel }))).await;

        let typing = rx.try_recv().expect("a typing event should have been broadcast");
        assert_eq!(typing.event_type, "typing");
        let recipients = typing.to_users.expect("typing must be scoped with to_users, not sent to the whole server");
        assert!(recipients.contains(&viewer), "a member who can view the channel should see the typing indicator");
        assert!(!recipients.contains(&blocked), "a member denied VIEW_CHANNEL must not see who's typing there");
        assert_eq!(typing.payload["user_id"], owner.to_string(), "the typer's id must come from the authenticated connection, not the payload");

        // An outsider with no SEND_MESSAGES permission here at all (they
        // were never even added to the server) must not be able to make
        // the channel broadcast a typing event under their name.
        handle_typing(&db, outsider, typing_event(serde_json::json!({ "channel_id": channel }))).await;
        assert!(rx.try_recv().is_err(), "a non-member's typing event must be silently dropped, not broadcast");

        cleanup_test_server(&db, server).await;
        cleanup_test_user(&db, owner).await;
        cleanup_test_user(&db, viewer).await;
        cleanup_test_user(&db, blocked).await;
        cleanup_test_user(&db, outsider).await;
    }

    /// The DM counterpart: only the other participant of the conversation
    /// should see the indicator, and a user who isn't part of the
    /// conversation at all can't make it broadcast anything by guessing a
    /// `conversation_id`.
    #[tokio::test]
    async fn typing_in_a_dm_reaches_only_the_other_participant() {
        let db = test_db().await;
        let a = create_test_user(&db).await;
        let b = create_test_user(&db).await;
        let outsider = create_test_user(&db).await;
        let conversation = create_test_conversation(&db, a, b).await;

        let mut rx = db.message_tx.subscribe();
        handle_typing(&db, a, typing_event(serde_json::json!({ "conversation_id": conversation }))).await;

        let typing = rx.try_recv().expect("a typing event should have been broadcast");
        assert_eq!(typing.event_type, "typing");
        let recipients = typing.to_users.expect("a DM typing event must be scoped with to_users");
        assert_eq!(recipients, vec![b], "only the other participant should be notified");
        assert_eq!(typing.payload["user_id"], a.to_string());

        handle_typing(&db, outsider, typing_event(serde_json::json!({ "conversation_id": conversation }))).await;
        assert!(rx.try_recv().is_err(), "a non-participant's typing event must be silently dropped, not broadcast");

        let _ = sqlx::query("DELETE FROM conversations WHERE id = $1").bind(conversation).execute(&db.pool).await;
        cleanup_test_user(&db, a).await;
        cleanup_test_user(&db, b).await;
        cleanup_test_user(&db, outsider).await;
    }
}
