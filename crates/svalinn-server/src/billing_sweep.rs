// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

//! Enforces `users.patron_tier_expires_at` regardless of whether any
//! webhook ever arrives to do it explicitly.
//!
//! Both grant paths -- a Stripe subscription renewal (`routes::billing`'s
//! webhook handler) and a redeemed blind-token receipt
//! (`routes::blind_tokens::redeem`) -- write the same column. This sweep is
//! the one place that reads it back and actually downgrades a lapsed
//! account, which means it's also the *only* code in this server that
//! enforces a subscription's end: a dropped Stripe webhook (server
//! restart mid-delivery, a transient 5xx Stripe gives up retrying after
//! its own backoff window, etc.) can never leave someone paying-tier
//! forever, because this sweep doesn't care why the row is expired, only
//! that it is.
//!
//! Same `tokio::spawn` + `tokio::time::interval` shape as
//! `retention::spawn_sweeper` and `stats::spawn_snapshot_job`.

use std::time::Duration;

use crate::db::Database;

const SWEEP_INTERVAL: Duration = Duration::from_secs(15 * 60);

pub fn spawn_sweeper(db: Database) {
    tokio::spawn(run(db));
}

async fn run(db: Database) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        match sweep_once(&db).await {
            Ok(0) => {}
            Ok(n) => eprintln!("ℹ️  Billing sweep: downgraded {n} expired patron-tier grant(s) to free"),
            Err(e) => eprintln!("⚠️  Billing sweep failed: {e}"),
        }
    }
}

/// Downgrades every account whose grant has lapsed back to `free`, and
/// returns how many rows that was. Exposed (not just the spawned loop) so
/// tests can call it directly without waiting on `SWEEP_INTERVAL`.
///
/// Deliberately does NOT clear `stripe_customer_id`/`stripe_subscription_id`
/// -- those identify the Stripe objects themselves (for re-subscribing or
/// opening the Billing Portal later) and outlive any one subscription
/// period, unlike `patron_tier_expires_at`.
pub async fn sweep_once(db: &Database) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        r#"
        UPDATE users
        SET patron_tier = 'free', patron_tier_expires_at = NULL
        WHERE patron_tier_expires_at IS NOT NULL
          AND patron_tier_expires_at < now()
        "#,
    )
    .execute(&db.pool)
    .await?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    async fn test_db() -> Database {
        // Unlike other modules' test_db(), this one didn't load .env itself --
        // it only worked because some other test happened to call
        // dotenvy::dotenv() first within the same process, which is a race
        // depending on test scheduling/order, not something to rely on.
        dotenvy::dotenv().ok();
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for tests");
        Database::new(&url).await.expect("failed to connect to test database")
    }

    async fn create_user(db: &Database, patron_tier: &str, expires_at: Option<chrono::DateTime<chrono::Utc>>) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO users (id, username, email, password_hash, patron_tier, patron_tier_expires_at)
            VALUES ($1, $2, $3, 'test-hash', $4, $5)
            "#,
        )
        .bind(id)
        .bind(format!("sweep-test-{id}"))
        .bind(format!("sweep-test-{id}@example.invalid"))
        .bind(patron_tier)
        .bind(expires_at)
        .execute(&db.pool)
        .await
        .expect("failed to insert test user");
        id
    }

    #[tokio::test]
    async fn downgrades_only_accounts_past_their_expiry() {
        let db = test_db().await;
        let past = chrono::Utc::now() - chrono::Duration::days(1);
        let future = chrono::Utc::now() + chrono::Duration::days(1);

        let expired = create_user(&db, "patron", Some(past)).await;
        let still_valid = create_user(&db, "guild", Some(future)).await;
        let never_expiring = create_user(&db, "enterprise", None).await;

        sweep_once(&db).await.expect("sweep failed");

        let tier: String = sqlx::query_scalar("SELECT patron_tier FROM users WHERE id = $1")
            .bind(expired)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(tier, "free", "a lapsed grant must be downgraded");

        let tier: String = sqlx::query_scalar("SELECT patron_tier FROM users WHERE id = $1")
            .bind(still_valid)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(tier, "guild", "a grant that hasn't expired yet must be left alone");

        let tier: String = sqlx::query_scalar("SELECT patron_tier FROM users WHERE id = $1")
            .bind(never_expiring)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(tier, "enterprise", "a NULL expiry (e.g. a direct admin_update_patron_tier hand grant) must never be swept");

        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(&[expired, still_valid, never_expiring][..])
            .execute(&db.pool)
            .await
            .ok();
    }
}
