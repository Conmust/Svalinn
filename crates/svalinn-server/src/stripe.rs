// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

//! Thin, hand-rolled client for the slice of the Stripe API this server
//! needs: creating a Customer, starting a subscription Checkout session,
//! opening a self-service Billing Portal session, and verifying a webhook
//! signature. No `stripe` crate dependency -- Stripe's API is plain
//! form-encoded REST, and `reqwest`/`hmac`/`sha2` (already workspace deps)
//! cover all of it.
//!
//! Reads `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` from the
//! environment once at startup (see [`init`]), mirroring
//! `email_delivery::init`'s pattern: billing is entirely optional (a
//! self-hoster who doesn't want Stripe just never sets these), so unlike
//! the JWT/email-privacy keys this never fails startup -- `routes::billing`
//! returns a clear "billing isn't configured" error at call time instead.
//!
//! Pricing (`STRIPE_PATRON_PRICE_CENTS`, `STRIPE_GUILD_PRICE_CENTS`,
//! `STRIPE_CURRENCY`) is also read here rather than hardcoded, so a
//! self-hoster can price their own instance. Enterprise has no self-serve
//! price (see the whitepaper: "Custom") and is deliberately not offered
//! through Checkout -- it stays on the existing manual blind-token-receipt
//! path.
//!
//! `create_checkout_session` prefers a pre-created Stripe Price
//! (`STRIPE_PATRON_PRICE_ID` / `STRIPE_GUILD_PRICE_ID`) when one is set,
//! since only a Price attached to a real Product can carry a `tax_code`
//! for Stripe Tax to classify correctly. A self-hoster who hasn't set up
//! Stripe Tax (or hasn't created Products at all) still works with zero
//! Dashboard setup: falling back to the original inline `price_data`,
//! which now also tags its ad-hoc product with a tax code so automatic
//! tax calculation (`automatic_tax[enabled]`, always on) still classifies
//! it reasonably even without a persistent Product.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::OnceLock;
use std::time::Duration;

static SECRET_KEY: OnceLock<String> = OnceLock::new();
static WEBHOOK_SECRET: OnceLock<String> = OnceLock::new();
static HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

const STRIPE_API_BASE: &str = "https://api.stripe.com/v1";

/// How far a webhook's `t=` timestamp may drift from now before it's
/// refused as a (possibly replayed) stale signature. Stripe's own
/// libraries default to 5 minutes; matched here.
const WEBHOOK_TOLERANCE: chrono::Duration = chrono::Duration::minutes(5);

/// Always called at startup. Unlike `email_delivery::init`, a missing key
/// is never fatal -- it just means `is_configured()` stays false and the
/// billing routes answer with [`BillingError::NotConfigured`] until the
/// self-hoster sets one.
pub fn init() -> Option<String> {
    let secret_key = std::env::var("STRIPE_SECRET_KEY").unwrap_or_default();
    let webhook_secret = std::env::var("STRIPE_WEBHOOK_SECRET").unwrap_or_default();

    if secret_key.trim().is_empty() {
        return Some(
            "STRIPE_SECRET_KEY not set -- card subscriptions are disabled; the manual blind-token-receipt flow still works.".into(),
        );
    }
    if webhook_secret.trim().is_empty() {
        return Some(
            "STRIPE_SECRET_KEY is set but STRIPE_WEBHOOK_SECRET isn't -- Checkout can be started, but renewals/cancellations can never be applied without a verified webhook. Set STRIPE_WEBHOOK_SECRET too.".into(),
        );
    }

    let client = reqwest::Client::builder().timeout(Duration::from_secs(15)).build().ok();

    let _ = SECRET_KEY.set(secret_key);
    let _ = WEBHOOK_SECRET.set(webhook_secret);
    if let Some(c) = client {
        let _ = HTTP_CLIENT.set(c);
    }
    None
}

pub fn is_configured() -> bool {
    SECRET_KEY.get().is_some() && HTTP_CLIENT.get().is_some()
}

#[derive(Debug, thiserror::Error)]
pub enum BillingError {
    #[error("billing isn't configured on this server")]
    NotConfigured,
    #[error("couldn't reach Stripe: {0}")]
    Request(String),
    #[error("Stripe rejected the request: {0}")]
    Rejected(String),
    #[error("invalid webhook signature")]
    BadSignature,
    /// Stripe's `resource_missing` on the `customer` param specifically --
    /// the stored `stripe_customer_id` doesn't exist on this Stripe
    /// account/mode anymore (deleted in the Dashboard, or the account's
    /// keys were swapped, e.g. test <-> live, after the id was saved).
    /// Split out from the generic `Rejected` so callers that can recover
    /// (by minting a fresh customer and retrying) can do that instead of
    /// just surfacing a dead end to the user.
    #[error("no such Stripe customer: {0}")]
    CustomerNotFound(String),
}

fn client() -> Result<&'static reqwest::Client, BillingError> {
    HTTP_CLIENT.get().ok_or(BillingError::NotConfigured)
}

fn secret_key() -> Result<&'static str, BillingError> {
    SECRET_KEY.get().map(String::as_str).ok_or(BillingError::NotConfigured)
}

async fn post_form(path: &str, form: &[(&str, &str)]) -> Result<serde_json::Value, BillingError> {
    let res = client()?
        .post(format!("{STRIPE_API_BASE}{path}"))
        .basic_auth(secret_key()?, Some(""))
        .form(form)
        .send()
        .await
        .map_err(|e| BillingError::Request(e.to_string()))?;

    let status = res.status();
    let body: serde_json::Value = res.json().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        let error = body.get("error");
        let message = error
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("unknown error")
            .to_string();
        let code = error.and_then(|e| e.get("code")).and_then(|c| c.as_str());
        let param = error.and_then(|e| e.get("param")).and_then(|p| p.as_str());
        if code == Some("resource_missing") && param == Some("customer") {
            return Err(BillingError::CustomerNotFound(message));
        }
        return Err(BillingError::Rejected(message));
    }
    Ok(body)
}

/// Creates a brand-new Stripe Customer for a user who doesn't have one yet.
/// Callers are expected to persist the returned id on `users.stripe_customer_id`
/// and reuse it on every later call -- Stripe has no "find or create"
/// endpoint, so dedup happens on our side.
pub async fn create_customer(email: &str, user_id: uuid::Uuid) -> Result<String, BillingError> {
    let user_id_str = user_id.to_string();
    let body = post_form(
        "/customers",
        &[("email", email), ("metadata[user_id]", &user_id_str)],
    )
    .await?;
    body.get("id")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| BillingError::Rejected("Stripe didn't return a customer id".into()))
}

pub struct CheckoutSession {
    pub url: String,
}

/// The product tax code for the self-serve tiers: SaaS, personal use.
/// Enterprise (negotiated, business use) gets the separate "business use"
/// code where its invoice items are created -- see `create_invoice` below.
const SELF_SERVE_TAX_CODE: &str = "txcd_10103000";

/// Starts a subscription Checkout session for one of the self-serve tiers
/// (patron/guild -- never enterprise, see module doc). Automatic tax is
/// always requested: harmless with no registrations on file yet (nothing
/// is collected until one exists), and means tax starts working the
/// moment a registration is added, with no further code or deploy needed.
pub async fn create_checkout_session(
    customer_id: &str,
    user_id: uuid::Uuid,
    tier: &str,
    unit_amount_cents: u32,
    currency: &str,
    price_id: Option<&str>,
    success_url: &str,
    cancel_url: &str,
) -> Result<CheckoutSession, BillingError> {
    let user_id_str = user_id.to_string();
    let amount_str = unit_amount_cents.to_string();
    let product_name = format!("Svalinn {}", title_case(tier));

    let mut form: Vec<(&str, &str)> = vec![
        ("mode", "subscription"),
        ("customer", customer_id),
        ("success_url", success_url),
        ("cancel_url", cancel_url),
        // Required for tax to be calculated at all; still inert with no
        // registrations on the account (see this module's doc comment).
        ("automatic_tax[enabled]", "true"),
        // Checkout needs an address to resolve the customer's tax
        // jurisdiction -- collect it every time rather than only when
        // Stripe guesses one is needed.
        ("billing_address_collection", "required"),
        // Save that address back onto the Customer so a later Billing
        // Portal update/renewal still has it without re-asking.
        ("customer_update[address]", "auto"),
        ("line_items[0][quantity]", "1"),
        ("metadata[user_id]", &user_id_str),
        ("metadata[tier]", tier),
        ("subscription_data[metadata][user_id]", &user_id_str),
        ("subscription_data[metadata][tier]", tier),
    ];

    if let Some(price_id) = price_id {
        form.push(("line_items[0][price]", price_id));
    } else {
        form.push(("line_items[0][price_data][currency]", currency));
        form.push(("line_items[0][price_data][unit_amount]", &amount_str));
        form.push(("line_items[0][price_data][recurring][interval]", "month"));
        form.push(("line_items[0][price_data][product_data][name]", &product_name));
        form.push(("line_items[0][price_data][product_data][tax_code]", SELF_SERVE_TAX_CODE));
    }

    let body = post_form("/checkout/sessions", &form).await?;

    body.get("url")
        .and_then(|v| v.as_str())
        .map(|url| CheckoutSession { url: url.to_string() })
        .ok_or_else(|| BillingError::Rejected("Stripe didn't return a Checkout URL".into()))
}

/// Opens a Billing Portal session so a subscriber can update their card,
/// switch tiers, or cancel entirely without emailing the site owner.
/// Requires the customer to have at least one past Checkout session
/// against this Stripe account (true for anyone who's used `create_checkout_session`).
pub async fn create_portal_session(customer_id: &str, return_url: &str) -> Result<String, BillingError> {
    let body = post_form(
        "/billing_portal/sessions",
        &[("customer", customer_id), ("return_url", return_url)],
    )
    .await?;
    body.get("url")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| BillingError::Rejected("Stripe didn't return a Billing Portal URL".into()))
}

pub struct Invoice {
    pub id: String,
    pub hosted_invoice_url: String,
}

/// Creates and sends a one-off invoice for a custom (Enterprise) deal: a
/// pending invoice item, then an invoice that collects it by emailing the
/// customer a Stripe-hosted payment page (`collection_method: send_invoice`)
/// -- no in-app payment flow needed, and no separate email-sending capability
/// of our own required, since Stripe sends that email itself on finalize.
///
/// `tier` and `duration_days` ride along as invoice metadata so
/// `routes::billing::webhook`'s `invoice.paid` handler knows what to grant
/// once the invoice is actually paid -- nothing is granted before then, and
/// an invoice that's never paid (or that expires past `days_until_due`)
/// grants nothing at all.
pub async fn create_invoice(
    customer_id: &str,
    user_id: uuid::Uuid,
    tier: &str,
    description: &str,
    unit_amount_cents: i64,
    currency: &str,
    days_until_due: u32,
    duration_days: u32,
) -> Result<Invoice, BillingError> {
    // Create the invoice first, as a draft (auto_advance defaults to
    // false), then attach the item to *this specific invoice id* below.
    // Attaching directly, rather than creating a free-floating "pending"
    // invoice item and asking the invoice to sweep up whatever's pending
    // for the customer (`pending_invoice_items_behavior: include`), means
    // this can never accidentally bill a stray item left over from an
    // earlier call (a previous run that errored out before finalizing, a
    // retried command, etc.) -- each invoice only ever contains the one
    // item created for it.
    let user_id_str = user_id.to_string();
    let days_str = days_until_due.to_string();
    let duration_str = duration_days.to_string();
    let body = post_form(
        "/invoices",
        &[
            ("customer", customer_id),
            ("collection_method", "send_invoice"),
            ("days_until_due", &days_str),
            ("metadata[user_id]", &user_id_str),
            ("metadata[tier]", tier),
            ("metadata[duration_days]", &duration_str),
        ],
    )
    .await?;

    let invoice_id = body
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| BillingError::Rejected("Stripe didn't return an invoice id".into()))?
        .to_string();

    let amount_str = unit_amount_cents.to_string();
    post_form(
        "/invoiceitems",
        &[
            ("customer", customer_id),
            ("invoice", &invoice_id),
            ("amount", &amount_str),
            ("currency", currency),
            ("description", description),
        ],
    )
    .await?;

    // Finalizing a `send_invoice`-collection invoice is what actually
    // triggers Stripe to email it to the customer.
    let finalized = post_form(&format!("/invoices/{invoice_id}/finalize"), &[]).await?;

    let hosted_invoice_url = finalized
        .get("hosted_invoice_url")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| BillingError::Rejected("Stripe didn't return a hosted invoice URL".into()))?;

    // Belt-and-suspenders against the exact bug `pending_invoice_items_behavior`
    // just above fixes (or any future one like it): if the item somehow
    // still didn't attach, Stripe auto-marks a $0 invoice paid immediately,
    // with nothing ever actually collected. Catch that here rather than
    // silently reporting success on an invoice that grants a paid tier for
    // free.
    let amount_due = finalized.get("amount_due").and_then(|v| v.as_i64()).unwrap_or(0);
    if amount_due != unit_amount_cents {
        return Err(BillingError::Rejected(format!(
            "Invoice {invoice_id} finalized with amount_due={amount_due}, expected {unit_amount_cents} -- \
             the invoice item likely didn't attach. Not reporting this as sent; check the invoice in the \
             Stripe Dashboard before retrying."
        )));
    }

    Ok(Invoice { id: invoice_id, hosted_invoice_url })
}

fn title_case(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Verifies a Stripe webhook's `Stripe-Signature` header against the raw
/// request body, per <https://docs.stripe.com/webhooks#verify-manually>.
/// The header looks like `t=1699999999,v1=<hex-hmac>[,v1=<hex-hmac>...]`
/// (Stripe sends multiple `v1`s during a secret rotation; matching any one
/// of them is correct). Returns the parsed event body on success.
pub fn verify_webhook(payload: &[u8], signature_header: &str) -> Result<serde_json::Value, BillingError> {
    let webhook_secret = WEBHOOK_SECRET.get().ok_or(BillingError::NotConfigured)?;

    let mut timestamp: Option<i64> = None;
    let mut candidates: Vec<&str> = Vec::new();
    for part in signature_header.split(',') {
        let mut kv = part.splitn(2, '=');
        match (kv.next(), kv.next()) {
            (Some("t"), Some(v)) => timestamp = v.parse().ok(),
            (Some("v1"), Some(v)) => candidates.push(v),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or(BillingError::BadSignature)?;
    if candidates.is_empty() {
        return Err(BillingError::BadSignature);
    }

    let event_time = chrono::DateTime::from_timestamp(timestamp, 0).ok_or(BillingError::BadSignature)?;
    let now = chrono::Utc::now();
    let drift = if event_time > now { event_time - now } else { now - event_time };
    if drift > WEBHOOK_TOLERANCE {
        return Err(BillingError::BadSignature);
    }

    let signed_payload = format!("{timestamp}.{}", String::from_utf8_lossy(payload));
    let mut mac = Hmac::<Sha256>::new_from_slice(webhook_secret.as_bytes())
        .map_err(|_| BillingError::BadSignature)?;
    mac.update(signed_payload.as_bytes());
    let expected = mac.finalize().into_bytes();
    let expected_hex = hex_encode(&expected);

    let matches_any = candidates.iter().any(|c| constant_time_eq(c.as_bytes(), expected_hex.as_bytes()));
    if !matches_any {
        return Err(BillingError::BadSignature);
    }

    serde_json::from_slice(payload).map_err(|_| BillingError::BadSignature)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Constant-time byte comparison, same reasoning as every other secret
/// comparison in this codebase (refresh tokens, receipt hashes): a
/// timing side-channel on signature verification is a real (if narrow)
/// attack surface, and this costs nothing to close.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn title_case_capitalizes_first_letter_only() {
        assert_eq!(title_case("patron"), "Patron");
        assert_eq!(title_case("guild"), "Guild");
    }

    #[test]
    fn constant_time_eq_matches_identical_bytes() {
        assert!(constant_time_eq(b"abc123", b"abc123"));
    }

    #[test]
    fn constant_time_eq_rejects_different_bytes_or_lengths() {
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc123", b"abc12"));
    }
}
