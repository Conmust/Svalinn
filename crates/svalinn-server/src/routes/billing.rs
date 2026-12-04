// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

//! Real (card, auto-renewing) subscriptions via Stripe Checkout + the
//! Billing Portal, sitting next to -- not replacing -- the existing
//! anonymous blind-token-receipt flow (`routes::blind_tokens`). See
//! `crate::stripe` for the API client and `crate::billing_sweep` for how
//! an expired subscription actually gets enforced.
//!
//! Three endpoints:
//!   - `POST /api/v1/billing/checkout` -- starts a subscription for
//!     patron/guild (never enterprise: see `crate::stripe`'s module doc).
//!   - `POST /api/v1/billing/portal` -- lets an existing subscriber manage
//!     or cancel their own subscription without emailing the site owner.
//!   - `POST /api/v1/billing/webhook` -- Stripe calls this; it's the only
//!     place `patron_tier`/`patron_tier_expires_at` actually get written
//!     for a card subscription. Deliberately unauthenticated (Stripe can't
//!     hold a session cookie) and instead verified via
//!     `crate::stripe::verify_webhook`'s HMAC check against the raw body.

use axum::body::Bytes;
use axum::extract::{Json, State};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::db::Database;
use crate::errors::AppError;
use crate::extractors::auth::CurrentUser;
use crate::stripe::{self, BillingError};

impl From<BillingError> for AppError {
    fn from(e: BillingError) -> Self {
        match e {
            BillingError::NotConfigured => {
                AppError::BadRequest("Billing isn't configured on this server yet.".into())
            }
            BillingError::BadSignature => AppError::Forbidden("Invalid webhook signature".into()),
            BillingError::Request(msg) | BillingError::Rejected(msg) => AppError::Internal(msg),
            // Reached only if a caller doesn't specifically recover from
            // this (see `create_checkout`, which does); treat it like any
            // other rejected request rather than leaving it unhandled.
            BillingError::CustomerNotFound(msg) => AppError::Internal(msg),
        }
    }
}

/// Self-serve tiers only -- enterprise is "Custom" pricing (see the
/// whitepaper) and stays on the manual blind-token-receipt path.
const SELF_SERVE_TIERS: &[&str] = &["patron", "guild"];

fn price_cents_for(tier: &str) -> Option<u32> {
    let var = match tier {
        "patron" => "STRIPE_PATRON_PRICE_CENTS",
        "guild" => "STRIPE_GUILD_PRICE_CENTS",
        _ => return None,
    };
    let default = match tier {
        "patron" => 500,  // $5/mo, matches the whitepaper
        "guild" => 2000,  // $20/mo, matches the whitepaper
        _ => return None,
    };
    Some(std::env::var(var).ok().and_then(|v| v.parse().ok()).unwrap_or(default))
}

/// A pre-created Stripe Price id for this tier, if the operator set one
/// (`STRIPE_PATRON_PRICE_ID` / `STRIPE_GUILD_PRICE_ID`). Only a Price
/// attached to a real Product can carry a tax code, so this is how an
/// operator who's set up Stripe Tax gets correct classification instead of
/// `create_checkout_session`'s inline-price fallback. Unset by default --
/// nothing here requires touching the Stripe Dashboard.
fn price_id_for(tier: &str) -> Option<String> {
    let var = match tier {
        "patron" => "STRIPE_PATRON_PRICE_ID",
        "guild" => "STRIPE_GUILD_PRICE_ID",
        _ => return None,
    };
    std::env::var(var).ok().filter(|v| !v.trim().is_empty())
}

fn currency() -> String {
    std::env::var("STRIPE_CURRENCY").unwrap_or_else(|_| "usd".into())
}

/// The public origin of the *chat app* (not the API -- see
/// `PUBLIC_API_URL` in `.env.example` for that one), used to build
/// Checkout/Portal return URLs. Same "easy to miss, silently wrong"
/// shape as `PUBLIC_API_URL`, so it gets the same documented,
/// loudly-defaulted treatment rather than panicking.
fn public_app_url() -> String {
    std::env::var("PUBLIC_APP_URL").unwrap_or_else(|_| "http://localhost:5173".into())
}

#[derive(Deserialize)]
pub struct CheckoutRequest {
    pub tier: String,
}

#[derive(Serialize)]
pub struct CheckoutResponse {
    pub checkout_url: String,
}

/// POST /api/v1/billing/checkout
pub async fn create_checkout(
    State(db): State<Database>,
    CurrentUser(user_id): CurrentUser,
    Json(payload): Json<CheckoutRequest>,
) -> Result<Json<CheckoutResponse>, AppError> {
    if !stripe::is_configured() {
        return Err(BillingError::NotConfigured.into());
    }
    if !SELF_SERVE_TIERS.contains(&payload.tier.as_str()) {
        return Err(AppError::BadRequest(
            "That tier isn't self-serve -- enterprise pricing is custom, contact sales.".into(),
        ));
    }
    let unit_amount_cents = price_cents_for(&payload.tier)
        .ok_or_else(|| AppError::BadRequest("Invalid tier".into()))?;

    // `email` is the legacy plaintext column: it's cleared for every
    // account by the one-time `backfill_email_privacy` startup routine
    // (see migration 0037 and main.rs), so it's NULL here for everyone,
    // not just an edge case. The real address lives encrypted in
    // `email_encrypted` -- decrypt it the same way `get_account` and
    // friends do, rather than querying the dead column.
    let (email_encrypted, existing_customer_id): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT email_encrypted, stripe_customer_id FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    let email = email_encrypted
        .as_deref()
        .and_then(|e| crate::email_privacy::decrypt(e).ok())
        .ok_or_else(|| {
            AppError::BadRequest(
                "Add an email to your account before subscribing with a card -- Stripe needs one on file.".into(),
            )
        })?;

    let customer_id = match existing_customer_id {
        Some(id) => id,
        None => create_and_store_customer(&db, &email, user_id).await?,
    };

    let app_url = public_app_url();
    let price_id = price_id_for(&payload.tier);
    let success_url = format!("{app_url}/?billing=success");
    let cancel_url = format!("{app_url}/?billing=cancel");

    let session = match stripe::create_checkout_session(
        &customer_id,
        user_id,
        &payload.tier,
        unit_amount_cents,
        &currency(),
        price_id.as_deref(),
        &success_url,
        &cancel_url,
    )
    .await
    {
        // The stored `stripe_customer_id` points at a customer that no
        // longer exists on this Stripe account/mode -- e.g. it was
        // deleted in the Dashboard, or the account's keys were swapped
        // (test <-> live, or a different Stripe account entirely) after
        // the id was saved. Rather than leaving the user stuck forever,
        // mint a fresh customer, overwrite the stale id, and retry once.
        Err(BillingError::CustomerNotFound(_)) => {
            let fresh_id = create_and_store_customer(&db, &email, user_id).await?;
            stripe::create_checkout_session(
                &fresh_id,
                user_id,
                &payload.tier,
                unit_amount_cents,
                &currency(),
                price_id.as_deref(),
                &success_url,
                &cancel_url,
            )
            .await?
        }
        other => other?,
    };

    Ok(Json(CheckoutResponse { checkout_url: session.url }))
}

/// Creates a brand-new Stripe Customer for `user_id` and persists it as
/// `stripe_customer_id`, overwriting whatever (possibly stale) value was
/// there before. Shared by the "no customer yet" and "stored customer id
/// is dead" paths in `create_checkout`.
async fn create_and_store_customer(
    db: &Database,
    email: &str,
    user_id: uuid::Uuid,
) -> Result<String, AppError> {
    let id = stripe::create_customer(email, user_id).await?;
    sqlx::query("UPDATE users SET stripe_customer_id = $1 WHERE id = $2")
        .bind(&id)
        .bind(user_id)
        .execute(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(id)
}

#[derive(Serialize)]
pub struct PortalResponse {
    pub portal_url: String,
}

/// POST /api/v1/billing/portal
pub async fn create_portal(
    State(db): State<Database>,
    CurrentUser(user_id): CurrentUser,
) -> Result<Json<PortalResponse>, AppError> {
    if !stripe::is_configured() {
        return Err(BillingError::NotConfigured.into());
    }

    let customer_id: Option<String> =
        sqlx::query_scalar("SELECT stripe_customer_id FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    let customer_id = customer_id.ok_or_else(|| {
        AppError::BadRequest("You don't have a billing account yet -- subscribe to a tier first.".into())
    })?;

    let portal_url = stripe::create_portal_session(&customer_id, &public_app_url()).await?;
    Ok(Json(PortalResponse { portal_url }))
}

const RECOGNIZED_TIERS: &[&str] = &["patron", "guild", "enterprise"];

/// POST /api/v1/billing/webhook
pub async fn webhook(
    State(db): State<Database>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<&'static str, AppError> {
    let signature = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::Forbidden("Missing Stripe-Signature header".into()))?;

    let event = stripe::verify_webhook(&body, signature)?;

    handle_event(&db, &event).await
}

/// Dispatches one already-verified Stripe event. Split out from `webhook`
/// so it can be exercised directly in tests without having to forge a
/// valid HMAC signature.
async fn handle_event(db: &Database, event: &serde_json::Value) -> Result<&'static str, AppError> {
    // Stripe doesn't guarantee exactly-once delivery -- the same event id
    // can arrive twice (a retry after we 2xx'd too slowly, a deliberate
    // redelivery from the Dashboard, etc.). `apply_subscription_update`/
    // `apply_subscription_cancellation` are naturally idempotent (they set
    // an absolute state), but `apply_invoice_payment` extends an expiry
    // additively, so reprocessing a duplicate would double-grant the paid
    // period. Recording every event id we've handled, and skipping (not
    // erroring -- Stripe should stop retrying) anything already recorded,
    // makes every handler here safe against redelivery, present and future.
    if let Some(event_id) = event.get("id").and_then(|v| v.as_str()) {
        let inserted = sqlx::query(
            "INSERT INTO processed_stripe_events (event_id) VALUES ($1) ON CONFLICT DO NOTHING",
        )
        .bind(event_id)
        .execute(&db.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        if inserted.rows_affected() == 0 {
            return Ok("ok"); // already processed this exact event
        }
    }

    let event_type = event.get("type").and_then(|v| v.as_str()).unwrap_or_default();
    let object = event.get("data").and_then(|d| d.get("object"));

    match event_type {
        "customer.subscription.created" | "customer.subscription.updated" => {
            let Some(object) = object else { return Ok("ignored") };
            apply_subscription_update(db, object).await?;
        }
        "customer.subscription.deleted" => {
            let Some(object) = object else { return Ok("ignored") };
            apply_subscription_cancellation(db, object).await?;
        }
        "invoice.paid" => {
            // Fires for every paid invoice, including a subscription's own
            // recurring one -- but a subscription's renewal invoice carries
            // no `duration_days`/`user_id`/`tier` metadata (that lives on
            // the *subscription* object, applied via
            // `customer.subscription.updated` instead), so
            // `apply_invoice_payment` no-ops for those and only grants
            // anything for an invoice `svalinn-admin create-invoice` made.
            let Some(object) = object else { return Ok("ignored") };
            apply_invoice_payment(db, object).await?;
        }
        _ => {
            // Everything else (invoice.payment_failed, payment_intent.*,
            // customer.updated, ...) is either informational or already
            // implied by an event we do handle -- Stripe retries on a
            // non-2xx, so acknowledging unhandled types is correct, not a
            // missed bug.
        }
    }

    Ok("ok")
}

async fn apply_subscription_update(db: &Database, object: &serde_json::Value) -> Result<(), AppError> {
    let status = object.get("status").and_then(|v| v.as_str()).unwrap_or_default();
    // A subscription can reach `.updated` in a non-paid state (e.g. the
    // customer canceled effective-immediately from the Portal, which fires
    // `.updated` with status "canceled" rather than always a separate
    // `.deleted` event). Treat any non-active status as a cancellation
    // rather than silently skipping it.
    if !matches!(status, "active" | "trialing" | "past_due") {
        return apply_subscription_cancellation(db, object).await;
    }

    let tier = object.get("metadata").and_then(|m| m.get("tier")).and_then(|v| v.as_str());
    let user_id = object
        .get("metadata")
        .and_then(|m| m.get("user_id"))
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok());
    let subscription_id = object.get("id").and_then(|v| v.as_str());
    let current_period_end = object.get("current_period_end").and_then(|v| v.as_i64());

    let (Some(tier), Some(user_id), Some(subscription_id), Some(period_end)) =
        (tier, user_id, subscription_id, current_period_end)
    else {
        // Missing metadata means this subscription wasn't created through
        // `create_checkout_session` (e.g. set up by hand in the Stripe
        // Dashboard) -- nothing safe to apply it to.
        return Ok(());
    };
    if !RECOGNIZED_TIERS.contains(&tier) {
        return Ok(());
    }
    let Some(expires_at) = chrono::DateTime::from_timestamp(period_end, 0) else {
        return Ok(());
    };

    // Unlike the blind-token redeem path, a Stripe subscription event sets
    // the tier directly rather than only-ever-upgrading: it's the
    // authoritative record of what the customer is currently paying for
    // (including a deliberate downgrade made through the Billing Portal),
    // not a one-time anonymous top-up layered on top of whatever else the
    // account might carry.
    sqlx::query(
        "UPDATE users SET patron_tier = $1, patron_tier_expires_at = $2, stripe_subscription_id = $3 WHERE id = $4",
    )
    .bind(tier)
    .bind(expires_at)
    .bind(subscription_id)
    .bind(user_id)
    .execute(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(())
}

async fn apply_subscription_cancellation(db: &Database, object: &serde_json::Value) -> Result<(), AppError> {
    let subscription_id = object.get("id").and_then(|v| v.as_str());
    let user_id = object
        .get("metadata")
        .and_then(|m| m.get("user_id"))
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok());

    let Some(subscription_id) = subscription_id else { return Ok(()) };

    // Match on stripe_subscription_id rather than requiring metadata.user_id
    // here too -- belt-and-suspenders in case Stripe ever sends a `.deleted`
    // for a subscription whose metadata got cleared along the way.
    let affected = sqlx::query(
        "UPDATE users SET patron_tier = 'free', patron_tier_expires_at = NULL, stripe_subscription_id = NULL
         WHERE stripe_subscription_id = $1",
    )
    .bind(subscription_id)
    .execute(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    if affected.rows_affected() == 0 {
        if let Some(user_id) = user_id {
            sqlx::query(
                "UPDATE users SET patron_tier = 'free', patron_tier_expires_at = NULL, stripe_subscription_id = NULL
                 WHERE id = $1",
            )
            .bind(user_id)
            .execute(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        }
    }

    Ok(())
}

fn tier_rank(tier: &str) -> Option<i32> {
    match tier {
        "free" => Some(0),
        "patron" => Some(1),
        "guild" => Some(2),
        "enterprise" => Some(3),
        _ => None,
    }
}

/// Grants (or extends) a tier from a paid one-off invoice created by
/// `svalinn-admin create-invoice` -- the Enterprise-custom-deal path, which
/// has no self-serve Checkout (see this module's doc comment). Treated as a
/// top-up layered on whatever the account already has, the same way a
/// blind-token-receipt redemption is (`routes::blind_tokens::redeem`):
/// stacks the expiry forward from whichever is later, now or the current
/// expiry, rather than resetting it, and only ever upgrades -- it never
/// downgrades an account that already has something ranked higher. This is
/// deliberately different from `apply_subscription_update`, which *is*
/// authoritative for its own tier because a live Stripe subscription is the
/// single source of truth for what it's currently paying for; a one-off
/// invoice is just a grant, like the blind-token path.
async fn apply_invoice_payment(db: &Database, object: &serde_json::Value) -> Result<(), AppError> {
    let tier = object.get("metadata").and_then(|m| m.get("tier")).and_then(|v| v.as_str());
    let user_id = object
        .get("metadata")
        .and_then(|m| m.get("user_id"))
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok());
    let duration_days: Option<i32> = object
        .get("metadata")
        .and_then(|m| m.get("duration_days"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse().ok());

    let (Some(tier), Some(user_id), Some(duration_days)) = (tier, user_id, duration_days) else {
        // Missing our metadata means this wasn't one of our own
        // create-invoice invoices (most commonly: a subscription's own
        // recurring invoice) -- nothing safe to apply it to.
        return Ok(());
    };
    let Some(rank) = tier_rank(tier) else { return Ok(()) };

    sqlx::query(
        r#"
        WITH current AS (
            SELECT patron_tier_expires_at,
                   CASE patron_tier WHEN 'free' THEN 0 WHEN 'patron' THEN 1 WHEN 'guild' THEN 2 WHEN 'enterprise' THEN 3 ELSE 0 END AS rank
            FROM users WHERE id = $2
        )
        UPDATE users
        SET patron_tier = $1,
            patron_tier_expires_at = GREATEST(COALESCE(current.patron_tier_expires_at, now()), now()) + make_interval(days => $4)
        FROM current
        WHERE users.id = $2 AND $3 >= current.rank
        "#,
    )
    .bind(tier)
    .bind(user_id)
    .bind(rank)
    .bind(duration_days)
    .execute(&db.pool)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use serde_json::json;

    async fn test_db() -> Database {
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
        .bind(format!("invoice-test-{id}"))
        .bind(format!("invoice-test-{id}@example.invalid"))
        .bind(patron_tier)
        .bind(expires_at)
        .execute(&db.pool)
        .await
        .expect("failed to insert test user");
        id
    }

    async fn tier_and_expiry(db: &Database, id: uuid::Uuid) -> (String, Option<chrono::DateTime<chrono::Utc>>) {
        sqlx::query_as("SELECT patron_tier, patron_tier_expires_at FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .expect("failed to read back test user")
    }

    /// Both secrets are read once per test binary (OnceLock) -- same
    /// pattern as users.rs's/auth.rs's own copy of this helper. Needed
    /// because `create_checkout` decrypts `email_encrypted` via
    /// `email_privacy`.
    fn ensure_test_secrets() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            dotenvy::dotenv().ok();
            crate::email_privacy::init_keys("development")
                .expect("test .env must set EMAIL_ENCRYPTION_KEY/EMAIL_BLIND_INDEX_PEPPER");
        });
    }

    /// A user whose legacy plaintext `email` column is NULL but who does
    /// have a real, encrypted address on file in `email_encrypted` -- the
    /// normal shape for every account today, now that the one-time
    /// `backfill_email_privacy` startup routine (migration 0037) clears
    /// the plaintext column for everyone, not just an edge case.
    async fn create_user_with_encrypted_email(db: &Database, email: &str) -> uuid::Uuid {
        ensure_test_secrets();
        let id = uuid::Uuid::new_v4();
        let email_encrypted = crate::email_privacy::encrypt(email);
        sqlx::query(
            r#"
            INSERT INTO users (id, username, email, email_encrypted, password_hash)
            VALUES ($1, $2, NULL, $3, 'test-hash')
            "#,
        )
        .bind(id)
        // username is VARCHAR(50); keep well under that with a short prefix.
        .bind(format!("enc-email-{id}"))
        .bind(&email_encrypted)
        .execute(&db.pool)
        .await
        .expect("failed to insert test user with an encrypted email");
        id
    }

    /// A user with no email at all -- neither the legacy plaintext column
    /// nor `email_encrypted` is set. Regression fixture for the bug where
    /// `create_checkout`'s lookup query decoded the (always-NULL) legacy
    /// `email` column as a plain `String` instead of `Option<String>` and
    /// panicked with "error occurred while decoding column 0: unexpected
    /// null" the moment *any* account clicked "Subscribe with card".
    async fn create_user_without_email(db: &Database) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO users (id, username, email, password_hash)
            VALUES ($1, $2, NULL, 'test-hash')
            "#,
        )
        .bind(id)
        // username is VARCHAR(50); "no-email-test-" + a UUID is exactly 50,
        // which works today but leaves no margin -- keep it shorter.
        .bind(format!("no-email-{id}"))
        .execute(&db.pool)
        .await
        .expect("failed to insert test user without an email");
        id
    }

    fn paid_invoice_object(user_id: uuid::Uuid, tier: &str, duration_days: u32) -> serde_json::Value {
        json!({
            "id": "in_test",
            "metadata": {
                "user_id": user_id.to_string(),
                "tier": tier,
                "duration_days": duration_days.to_string(),
            }
        })
    }

    #[tokio::test]
    async fn redelivering_the_same_invoice_paid_event_does_not_double_grant() {
        let db = test_db().await;
        let user_id = create_user(&db, "free", None).await;
        let event_id = format!("evt_test_{user_id}");
        let event = json!({
            "id": event_id,
            "type": "invoice.paid",
            "data": {"object": paid_invoice_object(user_id, "enterprise", 365)},
        });

        handle_event(&db, &event).await.expect("first delivery should succeed");
        handle_event(&db, &event).await.expect("redelivery should be a safe no-op, not an error");

        let (tier, expires_at) = tier_and_expiry(&db, user_id).await;
        assert_eq!(tier, "enterprise");
        let expires_at = expires_at.expect("expected an expiry to be set");
        let expected = chrono::Utc::now() + chrono::Duration::days(365);
        assert!(
            (expires_at - expected).num_minutes().abs() < 5,
            "redelivery stacked a second grant: expiry {expires_at} should still be ~365 days out, not ~730"
        );
    }

    #[tokio::test]
    async fn invoice_payment_grants_the_tier_for_the_requested_duration() {
        let db = test_db().await;
        let user_id = create_user(&db, "free", None).await;

        apply_invoice_payment(&db, &paid_invoice_object(user_id, "enterprise", 365))
            .await
            .expect("apply_invoice_payment failed");

        let (tier, expires_at) = tier_and_expiry(&db, user_id).await;
        assert_eq!(tier, "enterprise");
        let expires_at = expires_at.expect("expected an expiry to be set");
        let expected = chrono::Utc::now() + chrono::Duration::days(365);
        assert!((expires_at - expected).num_minutes().abs() < 5, "expiry {expires_at} wasn't ~365 days out");
    }

    #[tokio::test]
    async fn a_second_invoice_payment_stacks_rather_than_resets_the_expiry() {
        let db = test_db().await;
        let far_future = chrono::Utc::now() + chrono::Duration::days(300);
        let user_id = create_user(&db, "enterprise", Some(far_future)).await;

        apply_invoice_payment(&db, &paid_invoice_object(user_id, "enterprise", 365))
            .await
            .expect("apply_invoice_payment failed");

        let (_, expires_at) = tier_and_expiry(&db, user_id).await;
        let expires_at = expires_at.expect("expected an expiry to be set");
        let expected = far_future + chrono::Duration::days(365);
        assert!(
            (expires_at - expected).num_minutes().abs() < 5,
            "expiry {expires_at} should have stacked onto the existing {far_future}, not reset from now"
        );
    }

    #[tokio::test]
    async fn invoice_payment_without_our_metadata_is_ignored() {
        let db = test_db().await;
        let user_id = create_user(&db, "free", None).await;

        // A subscription's own recurring invoice.paid carries none of our
        // metadata -- this must be a safe no-op, not a panic or a bogus grant.
        apply_invoice_payment(&db, &json!({"id": "in_test", "metadata": {}}))
            .await
            .expect("apply_invoice_payment failed");

        let (tier, expires_at) = tier_and_expiry(&db, user_id).await;
        assert_eq!(tier, "free");
        assert!(expires_at.is_none());
    }

    #[tokio::test]
    async fn invoice_payment_never_downgrades_a_higher_existing_tier() {
        let db = test_db().await;
        let existing_expiry = chrono::Utc::now() + chrono::Duration::days(10);
        let user_id = create_user(&db, "guild", Some(existing_expiry)).await;

        // A stray/duplicate "patron" invoice must not clobber an existing
        // higher-ranked "guild" grant.
        apply_invoice_payment(&db, &paid_invoice_object(user_id, "patron", 30))
            .await
            .expect("apply_invoice_payment failed");

        let (tier, expires_at) = tier_and_expiry(&db, user_id).await;
        assert_eq!(tier, "guild");
        let expires_at = expires_at.expect("expiry should be unchanged, not cleared");
        assert!((expires_at - existing_expiry).num_minutes().abs() < 1);
    }

    #[tokio::test]
    async fn checkout_lookup_query_does_not_panic_on_a_null_legacy_email() {
        let db = test_db().await;
        let user_id = create_user_without_email(&db).await;

        // The legacy plaintext `email` column is NULL for every account
        // (see create_user_without_email's doc comment), so decoding it
        // into `(Option<String>, Option<String>)` must succeed -- decoding
        // into a bare `String` for column 0 is what used to panic here.
        let (email, customer_id): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT email, stripe_customer_id FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&db.pool)
                .await
                .expect("query should decode cleanly, not panic, on a NULL email");

        assert_eq!(email, None);
        assert_eq!(customer_id, None);
    }

    #[tokio::test]
    async fn checkout_recovers_the_real_email_from_the_encrypted_column() {
        let db = test_db().await;
        let user_id = create_user_with_encrypted_email(&db, "checkout-test@example.invalid").await;

        // This is the query `create_checkout` actually runs post-fix: the
        // real address lives in `email_encrypted`, not the dead legacy
        // `email` column, so this must decrypt back to the original
        // address rather than falling through to the "no email" error.
        let (email_encrypted, _customer_id): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT email_encrypted, stripe_customer_id FROM users WHERE id = $1")
                .bind(user_id)
                .fetch_one(&db.pool)
                .await
                .expect("query should decode cleanly");

        let email = email_encrypted
            .as_deref()
            .and_then(|e| crate::email_privacy::decrypt(e).ok());

        assert_eq!(email.as_deref(), Some("checkout-test@example.invalid"));
    }
}
