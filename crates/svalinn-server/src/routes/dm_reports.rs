// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

//! Reporting a DM message, and the review queue for it.
//!
//! See `migrations/0060_dm_reports.sql` and
//! `docs/metadata-minimization-plan.md`'s Stage C section for why this
//! exists: today, the only way to act on a harassing DM is a human looking
//! up `messages.user_id` directly in the database after an out-of-band
//! complaint -- there's no in-app report flow at all. This gives DMs the
//! same "recipient discloses at report time" shape Signal uses for sealed
//! sender, built so it keeps working once Stage C removes the server's
//! standing visibility into who sent what: the reporting CLIENT bundles the
//! decrypted content and the sender's identity into the report, rather than
//! the server reading either off the `messages` row.

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::Database;
use crate::errors::AppError;
use crate::extractors::auth::CurrentUser;
use crate::rate_limit::DM_REPORT_PER_USER;
use crate::routes::conversations::require_participant;

/// Known report categories. Validated in the handler, not a DB CHECK
/// constraint, so adding one never needs a migration -- see the `category`
/// column comment in the migration.
pub const CATEGORY_HARASSMENT: &str = "harassment";
pub const CATEGORY_SPAM: &str = "spam";
pub const CATEGORY_THREATS_OR_VIOLENCE: &str = "threats_or_violence";
/// Its own category, not folded into "other": this is the one kind of
/// report that should never sit in a queue waiting on ordinary review
/// priority, so keeping it a distinct, filterable value matters even
/// before any special-cased handling exists for it.
pub const CATEGORY_CHILD_SAFETY: &str = "child_safety";
pub const CATEGORY_OTHER: &str = "other";

const VALID_CATEGORIES: &[&str] = &[
    CATEGORY_HARASSMENT,
    CATEGORY_SPAM,
    CATEGORY_THREATS_OR_VIOLENCE,
    CATEGORY_CHILD_SAFETY,
    CATEGORY_OTHER,
];

/// Generous but bounded -- this is user-submitted free text landing
/// straight in the database, same spirit as every other free-text column
/// in this codebase (message content aside, which has its own, much larger
/// limit elsewhere).
const MAX_DETAILS_LEN: usize = 2000;
/// The reported message's content, as the reporting client decrypted it.
/// Matches the server's own message-length cap (see
/// `routes::messages::MAX_MESSAGE_LEN` if present) rather than inventing a
/// separate, smaller one -- a report must be able to carry the whole
/// message it's about.
const MAX_REPORTED_CONTENT_LEN: usize = 8000;

/// How many messages of surrounding conversation a report can carry,
/// besides the reported message itself. Bounds a malicious or buggy client
/// from attaching an unbounded amount of someone else's message history to
/// a single report row; ten is enough to tell "this was out of context"
/// from "this was the start of a harassment pattern" without turning a
/// report into a full conversation export.
const MAX_CONTEXT_MESSAGES: usize = 10;
/// Per-message cap within `context_messages` -- smaller than
/// `MAX_REPORTED_CONTENT_LEN` on purpose. Context messages are there to
/// orient a reviewer, not to carry the full weight of the report; the
/// reported message itself is still the one guaranteed to come through
/// uncut.
const MAX_CONTEXT_MESSAGE_LEN: usize = 2000;

fn validate_context_from(from: &str) -> Result<(), AppError> {
    if from == "reporter" || from == "reported" {
        Ok(())
    } else {
        Err(AppError::BadRequest(
            "context_messages[].from must be 'reporter' or 'reported'".into(),
        ))
    }
}

/// One message of surrounding context, as the reporting client's UI showed
/// it -- same trust model as `reported_content`: the server can't decrypt
/// a fan-out message, so this is the client's word for what it displayed,
/// not something re-derived from `messages` server-side. `from` is
/// relative to the report, not an absolute identity -- "reporter" or
/// "reported", not a user id -- since the server already knows both
/// parties from `reporter_id`/`reported_user_id` and doesn't need a second,
/// independently-trustable source for who's who.
#[derive(Deserialize, Serialize)]
pub struct ContextMessageInput {
    pub from: String,
    pub content: String,
    /// ISO-ish timestamp as the client's own clock/formatting has it.
    /// Display-only -- never parsed or used for ordering server-side, so a
    /// malformed value can't fail the whole report.
    pub sent_at: Option<String>,
}

#[derive(Deserialize)]
pub struct ReportDmMessageRequest {
    pub category: String,
    pub details: Option<String>,
    /// The decrypted message text, exactly as this client displayed it.
    /// `None` for an attachment-only message with no text. The server
    /// cannot read `messages.content` for a fan-out message (it's
    /// per-device ciphertext) and deliberately never tries to -- this is
    /// the one and only source for what's actually in the report.
    pub reported_content: Option<String>,
    /// Up to `MAX_CONTEXT_MESSAGES` messages immediately preceding the
    /// reported one, oldest first, as this client displayed them --
    /// protects the reported user from a report that's technically
    /// accurate about one line but misleading without what came before it.
    /// `None`/absent from an older client or when there's no prior history
    /// to attach; a report is still valid without it.
    pub context_messages: Option<Vec<ContextMessageInput>>,
}

#[derive(Serialize)]
pub struct DmReportResult {
    pub id: Uuid,
    pub status: String,
}

fn validate_category(category: &str) -> Result<(), AppError> {
    if VALID_CATEGORIES.contains(&category) {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "Unknown report category '{category}'. Expected one of: {}",
            VALID_CATEGORIES.join(", ")
        )))
    }
}

/// Truncates to `max` chars (not bytes -- `chars().take` is safe on UTF-8
/// boundaries where a byte slice wouldn't be), trimming first so padding
/// whitespace doesn't eat into the budget.
fn clamp(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

/// POST /api/v1/conversations/:conversation_id/messages/:message_id/report
///
/// Reports a DM message. The reporter must be a participant in the
/// conversation and must not be the message's own author -- you can't
/// report yourself. Rate limited per user (`DM_REPORT_PER_USER`): checked
/// before anything is written, so a user over the limit never gets a
/// partial/duplicate report recorded.
pub async fn report_dm_message(
    State(db): State<Database>,
    CurrentUser(user_id): CurrentUser,
    Path((conversation_id, message_id)): Path<(Uuid, Uuid)>,
    Json(payload): Json<ReportDmMessageRequest>,
) -> Result<Json<DmReportResult>, AppError> {
    require_participant(&db, conversation_id, user_id).await?;
    validate_category(&payload.category)?;
    for entry in payload.context_messages.iter().flatten() {
        validate_context_from(&entry.from)?;
    }
    db.limits.hit(&DM_REPORT_PER_USER, &user_id.to_string())?;

    let author_id: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM messages WHERE id = $1 AND conversation_id = $2",
    )
    .bind(message_id)
    .bind(conversation_id)
    .fetch_optional(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?
    .ok_or_else(|| AppError::NotFound("Message not found in this conversation".into()))?;

    if author_id == user_id {
        return Err(AppError::BadRequest("You can't report your own message".into()));
    }

    let details = payload.details.as_deref().map(|d| clamp(d, MAX_DETAILS_LEN)).filter(|d| !d.is_empty());
    let reported_content = payload
        .reported_content
        .as_deref()
        .map(|c| clamp(c, MAX_REPORTED_CONTENT_LEN))
        .filter(|c| !c.is_empty());

    // Keep the entries closest to the reported message, not the earliest
    // ones -- if a client (mistakenly or not) sends more than the limit,
    // the context right before the reported message is what a reviewer
    // actually needs; anything further back is the least useful to keep.
    let context_messages: Option<serde_json::Value> = payload.context_messages.map(|entries| {
        let trimmed: Vec<ContextMessageInput> = entries
            .into_iter()
            .map(|e| ContextMessageInput {
                from: e.from,
                content: clamp(&e.content, MAX_CONTEXT_MESSAGE_LEN),
                sent_at: e.sent_at,
            })
            .filter(|e| !e.content.is_empty())
            .collect();
        let start = trimmed.len().saturating_sub(MAX_CONTEXT_MESSAGES);
        serde_json::to_value(&trimmed[start..]).unwrap_or(serde_json::Value::Null)
    });

    let report_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO dm_reports
            (conversation_id, message_id, reporter_id, reported_user_id, category, details, reported_content, context_messages)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING id
        "#,
    )
    .bind(conversation_id)
    .bind(message_id)
    .bind(user_id)
    .bind(author_id)
    .bind(&payload.category)
    .bind(details)
    .bind(reported_content)
    .bind(context_messages)
    .fetch_one(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(Json(DmReportResult { id: report_id, status: "open".to_string() }))
}

const PAGE_SIZE: i64 = 50;
const MAX_PAGE_SIZE: i64 = 100;

async fn require_site_owner(db: &Database, user_id: Uuid) -> Result<(), AppError> {
    let is_site_owner: bool =
        sqlx::query_scalar("SELECT COALESCE(site_role = 'owner', false) FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    if is_site_owner {
        Ok(())
    } else {
        Err(AppError::Forbidden("Only site owners can review DM reports".into()))
    }
}

#[derive(Serialize, sqlx::FromRow)]
pub struct DmReportEntry {
    pub id: Uuid,
    pub conversation_id: Option<Uuid>,
    pub message_id: Uuid,
    pub reporter_id: Option<Uuid>,
    pub reporter_username: Option<String>,
    pub reported_user_id: Option<Uuid>,
    pub reported_username: Option<String>,
    pub category: String,
    pub details: Option<String>,
    pub reported_content: Option<String>,
    pub context_messages: Option<serde_json::Value>,
    pub status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Deserialize)]
pub struct ListDmReportsQuery {
    /// Defaults to "open" -- the review queue's whole point is surfacing
    /// what still needs attention; pass `status=all` to see everything.
    pub status: Option<String>,
    pub before: Option<Uuid>,
    pub limit: Option<i64>,
}

const DM_REPORT_COLUMNS: &str = r#"
    r.id, r.conversation_id, r.message_id,
    r.reporter_id, reporter.username AS reporter_username,
    r.reported_user_id, reported.username AS reported_username,
    r.category, r.details, r.reported_content, r.context_messages, r.status, r.created_at
"#;

/// GET /api/v1/admin/dm-reports?status=open&before=<id>&limit=50
///
/// Site-owner only. Oldest-first within a page: a report sitting unreviewed
/// longest is the one that most needs attention, same reasoning as the
/// index comment in the migration.
pub async fn list_dm_reports(
    State(db): State<Database>,
    CurrentUser(user_id): CurrentUser,
    Query(query): Query<ListDmReportsQuery>,
) -> Result<Json<Vec<DmReportEntry>>, AppError> {
    require_site_owner(&db, user_id).await?;

    let limit = query.limit.unwrap_or(PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let status_filter = query.status.as_deref().unwrap_or("open");

    let entries: Vec<DmReportEntry> = if let Some(before) = query.before {
        let cursor: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT created_at FROM dm_reports WHERE id = $1")
                .bind(before)
                .fetch_optional(&db.pool)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        let cursor = cursor.ok_or_else(|| AppError::NotFound("Report not found".into()))?;

        if status_filter == "all" {
            sqlx::query_as(&format!(
                r#"
                SELECT {DM_REPORT_COLUMNS}
                FROM dm_reports r
                LEFT JOIN users reporter ON reporter.id = r.reporter_id
                LEFT JOIN users reported ON reported.id = r.reported_user_id
                WHERE (r.created_at, r.id) > ($1, $2)
                ORDER BY r.created_at ASC, r.id ASC
                LIMIT $3
                "#
            ))
            .bind(cursor)
            .bind(before)
            .bind(limit)
            .fetch_all(&db.pool)
            .await
        } else {
            sqlx::query_as(&format!(
                r#"
                SELECT {DM_REPORT_COLUMNS}
                FROM dm_reports r
                LEFT JOIN users reporter ON reporter.id = r.reporter_id
                LEFT JOIN users reported ON reported.id = r.reported_user_id
                WHERE r.status = $1 AND (r.created_at, r.id) > ($2, $3)
                ORDER BY r.created_at ASC, r.id ASC
                LIMIT $4
                "#
            ))
            .bind(status_filter)
            .bind(cursor)
            .bind(before)
            .bind(limit)
            .fetch_all(&db.pool)
            .await
        }
        .map_err(|e| AppError::Database(e.to_string()))?
    } else if status_filter == "all" {
        sqlx::query_as(&format!(
            r#"
            SELECT {DM_REPORT_COLUMNS}
            FROM dm_reports r
            LEFT JOIN users reporter ON reporter.id = r.reporter_id
            LEFT JOIN users reported ON reported.id = r.reported_user_id
            ORDER BY r.created_at ASC, r.id ASC
            LIMIT $1
            "#
        ))
        .bind(limit)
        .fetch_all(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
    } else {
        sqlx::query_as(&format!(
            r#"
            SELECT {DM_REPORT_COLUMNS}
            FROM dm_reports r
            LEFT JOIN users reporter ON reporter.id = r.reporter_id
            LEFT JOIN users reported ON reported.id = r.reported_user_id
            WHERE r.status = $1
            ORDER BY r.created_at ASC, r.id ASC
            LIMIT $2
            "#
        ))
        .bind(status_filter)
        .bind(limit)
        .fetch_all(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
    };

    Ok(Json(entries))
}

#[derive(Deserialize)]
pub struct ResolveDmReportRequest {
    /// "actioned" or "dismissed" -- "open" is the only state a report
    /// starts in and is never a valid target for this endpoint.
    pub status: String,
}

/// PATCH /api/v1/admin/dm-reports/:report_id
///
/// Site-owner only. Marks a report reviewed. Deliberately does not itself
/// perform any account action (ban/kick/etc.) -- that's a separate,
/// explicit decision through the existing moderation endpoints; this just
/// records that someone looked at the report and what they concluded.
pub async fn resolve_dm_report(
    State(db): State<Database>,
    CurrentUser(user_id): CurrentUser,
    Path(report_id): Path<Uuid>,
    Json(payload): Json<ResolveDmReportRequest>,
) -> Result<Json<DmReportResult>, AppError> {
    require_site_owner(&db, user_id).await?;

    if payload.status != "actioned" && payload.status != "dismissed" {
        return Err(AppError::BadRequest(
            "status must be 'actioned' or 'dismissed'".into(),
        ));
    }

    let updated: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE dm_reports
        SET status = $1, reviewed_by = $2, reviewed_at = NOW()
        WHERE id = $3 AND status = 'open'
        RETURNING id
        "#,
    )
    .bind(&payload.status)
    .bind(user_id)
    .bind(report_id)
    .fetch_optional(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    let id = updated.ok_or_else(|| {
        AppError::NotFound("Report not found, or it's already been reviewed".into())
    })?;

    Ok(Json(DmReportResult { id, status: payload.status }))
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

    /// Like `create_test_user`, but sets `site_role = 'owner'` directly --
    /// same helper shape as `routes::users`' own copy, duplicated here
    /// rather than shared since each route module keeps its test helpers
    /// local (see e.g. `routes::moderation`'s tests).
    async fn create_test_site_owner(db: &Database) -> Uuid {
        let unique = Uuid::new_v4();
        sqlx::query_scalar(
            "INSERT INTO users (username, email, password_hash, display_name, site_role) VALUES ($1, $2, $3, $4, 'owner') RETURNING id",
        )
        .bind(format!("test_{unique}"))
        .bind(format!("test_{unique}@example.invalid"))
        .bind("not-a-real-hash")
        .bind(format!("Test User {unique}"))
        .fetch_one(&db.pool)
        .await
        .expect("failed to insert test site owner")
    }

    async fn create_test_conversation(db: &Database, a: Uuid, b: Uuid) -> Uuid {
        let conversation_id: Uuid =
            sqlx::query_scalar("INSERT INTO conversations DEFAULT VALUES RETURNING id")
                .fetch_one(&db.pool)
                .await
                .expect("failed to insert test conversation");
        for user_id in [a, b] {
            sqlx::query("INSERT INTO conversation_participants (conversation_id, user_id) VALUES ($1, $2)")
                .bind(conversation_id)
                .bind(user_id)
                .execute(&db.pool)
                .await
                .expect("failed to insert test participant");
        }
        conversation_id
    }

    async fn create_test_message(db: &Database, conversation_id: Uuid, author_id: Uuid, content: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO messages (conversation_id, user_id, content) VALUES ($1, $2, $3) RETURNING id",
        )
        .bind(conversation_id)
        .bind(author_id)
        .bind(content)
        .fetch_one(&db.pool)
        .await
        .expect("failed to insert test message")
    }

    async fn cleanup(db: &Database, conversation_id: Uuid, user_ids: &[Uuid]) {
        let _ = sqlx::query("DELETE FROM conversations WHERE id = $1").bind(conversation_id).execute(&db.pool).await;
        for user_id in user_ids {
            let _ = sqlx::query("DELETE FROM users WHERE id = $1").bind(user_id).execute(&db.pool).await;
        }
    }

    #[tokio::test]
    async fn reports_a_message_from_the_other_participant() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let result = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: CATEGORY_HARASSMENT.to_string(),
                details: Some("kept messaging after I asked them to stop".to_string()),
                reported_content: Some("hey there".to_string()),
                context_messages: None,
            }),
        )
        .await
        .expect("reporting should succeed");

        assert_eq!(result.status, "open");

        let (category, reported_user_id, reported_content): (String, Option<Uuid>, Option<String>) = sqlx::query_as(
            "SELECT category, reported_user_id, reported_content FROM dm_reports WHERE id = $1",
        )
        .bind(result.id)
        .fetch_one(&db.pool)
        .await
        .expect("report row should exist");
        assert_eq!(category, CATEGORY_HARASSMENT);
        assert_eq!(reported_user_id, Some(sender), "the report should name the actual sender, not the reporter");
        assert_eq!(reported_content.as_deref(), Some("hey there"));

        cleanup(&db, conversation_id, &[sender, recipient]).await;
    }

    #[tokio::test]
    async fn stores_and_returns_context_messages() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let owner = create_test_site_owner(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "you're pathetic").await;

        let report = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: CATEGORY_HARASSMENT.to_string(),
                details: None,
                reported_content: Some("you're pathetic".to_string()),
                context_messages: Some(vec![
                    ContextMessageInput { from: "reporter".to_string(), content: "can we talk about yesterday?".to_string(), sent_at: Some("2026-12-01T10:00:00Z".to_string()) },
                    ContextMessageInput { from: "reported".to_string(), content: "no, leave me alone".to_string(), sent_at: Some("2026-12-01T10:01:00Z".to_string()) },
                ]),
            }),
        )
        .await
        .expect("reporting should succeed");

        // The review queue is what a site owner actually reads -- so this
        // asserts through list_dm_reports, not a raw column read, to catch
        // a regression in DM_REPORT_COLUMNS too.
        let open_reports = list_dm_reports(
            State(db.clone()),
            CurrentUser(owner),
            Query(ListDmReportsQuery { status: None, before: None, limit: None }),
        )
        .await
        .expect("site owner should be able to list open reports");
        let entry = open_reports.iter().find(|r| r.id == report.id).expect("the new report should appear in the open queue");

        let context = entry.context_messages.as_ref().expect("context_messages should be present");
        let context: Vec<ContextMessageInput> =
            serde_json::from_value(context.clone()).expect("context_messages should round-trip through JSON");
        assert_eq!(context.len(), 2);
        assert_eq!(context[0].from, "reporter");
        assert_eq!(context[0].content, "can we talk about yesterday?");
        assert_eq!(context[1].from, "reported");
        assert_eq!(context[1].content, "no, leave me alone");

        cleanup(&db, conversation_id, &[sender, recipient, owner]).await;
    }

    #[tokio::test]
    async fn rejects_an_unknown_context_from_value() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let result = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: CATEGORY_OTHER.to_string(),
                details: None,
                reported_content: None,
                context_messages: Some(vec![ContextMessageInput {
                    from: "bystander".to_string(),
                    content: "shouldn't matter, this is rejected before it's stored".to_string(),
                    sent_at: None,
                }]),
            }),
        )
        .await;
        assert!(matches!(result, Err(AppError::BadRequest(_))), "an unrecognized context 'from' value should be rejected");

        cleanup(&db, conversation_id, &[sender, recipient]).await;
    }

    #[tokio::test]
    async fn keeps_only_the_messages_closest_to_the_reported_one_when_over_the_limit() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let owner = create_test_site_owner(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        // One more than MAX_CONTEXT_MESSAGES, numbered in order sent -- the
        // oldest ("msg 0") should be the one dropped, since it's the
        // furthest from the reported message.
        let context_messages: Vec<ContextMessageInput> = (0..=MAX_CONTEXT_MESSAGES)
            .map(|i| ContextMessageInput { from: "reporter".to_string(), content: format!("msg {i}"), sent_at: None })
            .collect();

        let report = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: CATEGORY_OTHER.to_string(),
                details: None,
                reported_content: None,
                context_messages: Some(context_messages),
            }),
        )
        .await
        .expect("reporting should succeed");

        let open_reports = list_dm_reports(
            State(db.clone()),
            CurrentUser(owner),
            Query(ListDmReportsQuery { status: None, before: None, limit: None }),
        )
        .await
        .expect("site owner should be able to list open reports");
        let entry = open_reports.iter().find(|r| r.id == report.id).expect("the new report should appear in the open queue");
        let context: Vec<ContextMessageInput> =
            serde_json::from_value(entry.context_messages.clone().expect("context_messages should be present"))
                .expect("context_messages should round-trip through JSON");

        assert_eq!(context.len(), MAX_CONTEXT_MESSAGES, "should be truncated to the limit, not stored in full");
        assert_eq!(context.first().unwrap().content, "msg 1", "the oldest/furthest message should be the one dropped");
        assert_eq!(context.last().unwrap().content, format!("msg {MAX_CONTEXT_MESSAGES}"), "the message closest to the reported one should be kept");

        cleanup(&db, conversation_id, &[sender, recipient, owner]).await;
    }

    #[tokio::test]
    async fn rejects_reporting_your_own_message() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let result = report_dm_message(
            State(db.clone()),
            CurrentUser(sender),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: CATEGORY_OTHER.to_string(),
                details: None,
                reported_content: Some("hey there".to_string()),
                context_messages: None,
            }),
        )
        .await;
        assert!(matches!(result, Err(AppError::BadRequest(_))), "reporting your own message should be rejected");

        cleanup(&db, conversation_id, &[sender, recipient]).await;
    }

    #[tokio::test]
    async fn rejects_a_non_participant() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let outsider = create_test_user(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let result = report_dm_message(
            State(db.clone()),
            CurrentUser(outsider),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: CATEGORY_SPAM.to_string(),
                details: None,
                reported_content: None,
                context_messages: None,
            }),
        )
        .await;
        assert!(matches!(result, Err(AppError::Forbidden(_))), "a non-participant must not be able to report a message in this conversation");

        cleanup(&db, conversation_id, &[sender, recipient, outsider]).await;
    }

    #[tokio::test]
    async fn rejects_an_unknown_category() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let result = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: "not_a_real_category".to_string(),
                details: None,
                reported_content: None,
                context_messages: None,
            }),
        )
        .await;
        assert!(matches!(result, Err(AppError::BadRequest(_))), "an unrecognized category should be rejected");

        cleanup(&db, conversation_id, &[sender, recipient]).await;
    }

    #[tokio::test]
    async fn plain_user_is_forbidden_from_listing_or_resolving_reports() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let report = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest { category: CATEGORY_SPAM.to_string(), details: None, reported_content: None, context_messages: None }),
        )
        .await
        .expect("reporting should succeed");

        let list_result = list_dm_reports(
            State(db.clone()),
            CurrentUser(recipient),
            Query(ListDmReportsQuery { status: None, before: None, limit: None }),
        )
        .await;
        assert!(matches!(list_result, Err(AppError::Forbidden(_))), "a plain user must not be able to list reports");

        let resolve_result = resolve_dm_report(
            State(db.clone()),
            CurrentUser(recipient),
            Path(report.id),
            Json(ResolveDmReportRequest { status: "dismissed".to_string() }),
        )
        .await;
        assert!(matches!(resolve_result, Err(AppError::Forbidden(_))), "a plain user must not be able to resolve reports");

        cleanup(&db, conversation_id, &[sender, recipient]).await;
    }

    #[tokio::test]
    async fn site_owner_lists_and_resolves_a_report() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let owner = create_test_site_owner(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let report = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest {
                category: CATEGORY_THREATS_OR_VIOLENCE.to_string(),
                details: None,
                reported_content: Some("hey there".to_string()),
                context_messages: None,
            }),
        )
        .await
        .expect("reporting should succeed");

        let open_reports = list_dm_reports(
            State(db.clone()),
            CurrentUser(owner),
            Query(ListDmReportsQuery { status: None, before: None, limit: None }),
        )
        .await
        .expect("site owner should be able to list open reports");
        assert!(open_reports.iter().any(|r| r.id == report.id), "the new report should appear in the open queue");

        let resolved = resolve_dm_report(
            State(db.clone()),
            CurrentUser(owner),
            Path(report.id),
            Json(ResolveDmReportRequest { status: "actioned".to_string() }),
        )
        .await
        .expect("site owner should be able to resolve the report");
        assert_eq!(resolved.status, "actioned");

        let still_open = list_dm_reports(
            State(db.clone()),
            CurrentUser(owner),
            Query(ListDmReportsQuery { status: None, before: None, limit: None }),
        )
        .await
        .expect("listing open reports should still succeed");
        assert!(!still_open.iter().any(|r| r.id == report.id), "a resolved report should no longer appear in the open queue");

        cleanup(&db, conversation_id, &[sender, recipient, owner]).await;
    }

    #[tokio::test]
    async fn resolving_an_already_resolved_report_fails() {
        let db = test_db().await;
        let sender = create_test_user(&db).await;
        let recipient = create_test_user(&db).await;
        let owner = create_test_site_owner(&db).await;
        let conversation_id = create_test_conversation(&db, sender, recipient).await;
        let message_id = create_test_message(&db, conversation_id, sender, "hey there").await;

        let report = report_dm_message(
            State(db.clone()),
            CurrentUser(recipient),
            Path((conversation_id, message_id)),
            Json(ReportDmMessageRequest { category: CATEGORY_OTHER.to_string(), details: None, reported_content: None, context_messages: None }),
        )
        .await
        .expect("reporting should succeed");

        resolve_dm_report(
            State(db.clone()),
            CurrentUser(owner),
            Path(report.id),
            Json(ResolveDmReportRequest { status: "dismissed".to_string() }),
        )
        .await
        .expect("first resolution should succeed");

        let second = resolve_dm_report(
            State(db.clone()),
            CurrentUser(owner),
            Path(report.id),
            Json(ResolveDmReportRequest { status: "actioned".to_string() }),
        )
        .await;
        assert!(matches!(second, Err(AppError::NotFound(_))), "resolving an already-resolved report again should fail");

        cleanup(&db, conversation_id, &[sender, recipient, owner]).await;
    }
}
