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

    let (email, existing_customer_id): (String, Option<String>) =
        sqlx::query_as("SELECT email, stripe_customer_id FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&db.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

    let customer_id = match existing_customer_id {
        Some(id) => id,
        None => {
            let id = stripe::create_customer(&email, user_id).await?;
            sqlx::query("UPDATE users SET stripe_customer_id = $1 WHERE id = $2")
                .bind(&id)
                .bind(user_id)
                .execute(&db.pool)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            id
        }
    };

    let app_url = public_app_url();
    let session = stripe::create_checkout_session(
        &customer_id,
        user_id,
        &payload.tier,
        unit_amount_cents,
        &currency(),
        &format!("{app_url}/?billing=success"),
        &format!("{app_url}/?billing=cancel"),
    )
    .await?;

    Ok(Json(CheckoutResponse { checkout_url: session.url }))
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

    let event_type = event.get("type").and_then(|v| v.as_str()).unwrap_or_default();
    let object = event.get("data").and_then(|d| d.get("object"));

    match event_type {
        "customer.subscription.created" | "customer.subscription.updated" => {
            let Some(object) = object else { return Ok("ignored") };
            apply_subscription_update(&db, object).await?;
        }
        "customer.subscription.deleted" => {
            let Some(object) = object else { return Ok("ignored") };
            apply_subscription_cancellation(&db, object).await?;
        }
        _ => {
            // Everything else (invoice.*, payment_intent.*, customer.updated,
            // ...) is either informational or already implied by a
            // subscription event we do handle -- Stripe retries on a non-2xx,
            // so acknowledging unhandled types is correct, not a missed bug.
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
