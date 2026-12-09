// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

#[cfg(desktop)]
mod gauge;
mod secure_storage;

use tauri::Manager;

/// The one migration the local message cache (`lib/message-cache.ts`) needs
/// so far: a per-device, per-channel table of already-decrypted messages,
/// kept for instant "fast-start" rendering and basic offline browsing --
/// see that file's header comment for what it does and doesn't store (the
/// `content` column is itself encrypted at the application layer before it
/// ever reaches this table, the same way `message-history.ts` encrypts
/// before writing to IndexedDB; this plugin and this migration only see
/// ciphertext). `content`/`nonce` TEXT rather than BLOB because the JS side
/// already deals in base64 strings everywhere else in this codebase
/// (`ratchet.ts`'s `b64`/`fromB64`) -- keeping that convention here avoids
/// introducing a second encoding just for this one table.
const MESSAGE_CACHE_DB_URL: &str = "sqlite:message-cache.db";

fn message_cache_migrations() -> Vec<tauri_plugin_sql::Migration> {
    vec![
        tauri_plugin_sql::Migration {
            version: 1,
            description: "create cached_channel_messages",
            sql: r#"
                CREATE TABLE cached_channel_messages (
                    id TEXT PRIMARY KEY,
                    channel_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    nickname TEXT,
                    avatar_url TEXT,
                    patron_tier TEXT,
                    content TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    is_edited INTEGER NOT NULL,
                    updated_at TEXT
                );
                CREATE INDEX idx_cached_channel_messages_channel
                    ON cached_channel_messages (channel_id, created_at DESC, id DESC);
            "#,
            kind: tauri_plugin_sql::MigrationKind::Up,
        },
        // DM counterpart to `cached_channel_messages` above -- its own
        // table rather than a shared one, since a DM message (see
        // `lib/conversations.ts`'s `ConversationMessage`) carries no
        // nickname/avatar/patron-tier/updated_at at all. See
        // `message-cache.ts`'s header comment for the full reasoning.
        tauri_plugin_sql::Migration {
            version: 2,
            description: "create cached_conversation_messages",
            sql: r#"
                CREATE TABLE cached_conversation_messages (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    content TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    is_edited INTEGER NOT NULL
                );
                CREATE INDEX idx_cached_conversation_messages_conversation
                    ON cached_conversation_messages (conversation_id, created_at DESC, id DESC);
            "#,
            kind: tauri_plugin_sql::MigrationKind::Up,
        },
    ]
}

/// Shared entry point for every Tauri target (desktop binary and, once
/// `tauri android init` / `tauri ios init` have been run on a machine with
/// the relevant SDKs, the generated mobile app shells call this too).
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();

    // The local message cache's SQLite store (see `MESSAGE_CACHE_DB_URL`'s
    // doc comment above). Meaningful on mobile too -- it's not a
    // desktop-specific feature like the gauge or single-instance guard
    // below -- so, like notifications, it's registered unconditionally.
    let builder = builder.plugin(
        tauri_plugin_sql::Builder::new()
            .add_migrations(MESSAGE_CACHE_DB_URL, message_cache_migrations())
            .build(),
    );

    // Desktop-only, and registered FIRST per the plugin's own setup
    // instructions. Without this, launching the app a second time (two
    // separate OS processes, each with its own webview and local storage)
    // let both processes race to set up encryption from scratch on first
    // ever launch -- each generating and registering its OWN device
    // keypair with the server for what the user thinks of as one install.
    // This closes that off at the root by refusing the second launch
    // outright and focusing the window that's already open, rather than
    // trying to coordinate two already-running, separate native processes
    // after the fact. See `crypto.ts`'s `ensureDeviceKeypair` doc comment
    // for the matching client-side guard, which covers the one case this
    // plugin can't: two tabs of the web (non-Tauri) build sharing one
    // browser's `localStorage`.
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.set_focus();
            if window.is_minimized().unwrap_or(false) {
                let _ = window.unminimize();
            }
        }
    }));

    // Native OS notifications for new messages/mentions (see
    // `lib/notifications.ts`). Unlike single-instance above, this is
    // meaningful on both desktop and mobile, so it's registered
    // unconditionally rather than behind `#[cfg(desktop)]`.
    let builder = builder.plugin(tauri_plugin_notification::init());

    // Encrypted-at-rest private key storage (see `secure_storage.rs`'s
    // header comment). Meaningful on every target, same as notifications
    // and the SQLite cache above -- the private keys it replaces
    // `localStorage` for exist on mobile builds too. Note this does NOT
    // register `tauri_plugin_stronghold`'s own plugin/commands: those give
    // the frontend a generic "open this vault file with this password"
    // API, which is exactly the broad surface this module avoids by only
    // ever exposing the three narrow, key-material-shaped commands below.
    // Only the plugin's `Stronghold` snapshot-file wrapper type is reused,
    // from ordinary Rust code, in `secure_storage.rs`.
    let builder = builder.setup(|app| {
        let storage = secure_storage::init(app.handle())?;
        app.manage(storage);
        Ok(())
    });

    #[cfg(desktop)]
    let builder = builder
        .manage(gauge::GaugeState::new())
        .invoke_handler(tauri::generate_handler![
            gauge::get_gauge_stats,
            secure_storage::secure_get,
            secure_storage::secure_set,
            secure_storage::secure_remove,
        ]);

    #[cfg(not(desktop))]
    let builder = builder.invoke_handler(tauri::generate_handler![
        secure_storage::secure_get,
        secure_storage::secure_set,
        secure_storage::secure_remove,
    ]);

    builder
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
