// Copyright © 2026 Trevor Mustatia. All rights reserved.
// Proprietary and confidential. Unauthorized copying, modification,
// distribution, or use of this file, via any medium, is strictly
// prohibited without prior written permission. See the repository's
// LICENSE file for the full terms.

//! Encrypted-at-rest replacement for the handful of `localStorage` keys in
//! `lib/crypto.ts`, `lib/ratchet.ts` and `lib/blind-tokens.ts` that hold raw
//! private key material (the long-term X25519 identity key, the Double
//! Ratchet Ed25519 signing key and signed-prekey, one-time prekeys, and
//! pending blind-signature tokens).
//!
//! **What this fixes:** `localStorage` on every Tauri target is an
//! unencrypted SQLite (desktop WebKit/WebView2) or LevelDB-style file on
//! disk, directly readable by anything with filesystem access to the
//! profile directory (another local process, malware, a stolen/imaged
//! disk, a backup) -- no passphrase, no OS login, nothing standing between
//! that file and the private key bytes inside it. It's also reachable from
//! inside the webview by any script running on the app's own origin via
//! the plain `localStorage.getItem()`/`.setItem()` JS API, which is exactly
//! the surface an XSS bug would use to exfiltrate it.
//!
//! This module moves that key material into an [IOTA Stronghold]
//! (https://github.com/iotaledger/stronghold.rs) vault instead: a snapshot
//! file encrypted at rest with a randomly generated 256-bit password. That
//! password is itself generated once per install and written to a second
//! file in the app's private data directory (`vault.key`, `0600` on
//! Unix) -- never to `localStorage`, never returned to the frontend, and
//! never passed through this module's own commands. The frontend only ever
//! calls `secure_get`/`secure_set`/`secure_remove` (see below), which take
//! or return the plaintext *value*, exactly like the `localStorage` calls
//! they replace -- so `lib/crypto.ts` et al. need no cryptographic changes,
//! just a different (async) storage backend.
//!
//! **What this does NOT fix, and is tracked as follow-up work:** this
//! closes the at-rest/cross-process exposure (the file on disk is now
//! ciphertext, and the password to open it isn't reachable from the
//! webview's JS environment at all), but `secure_get` still has to hand the
//! plaintext key back to the frontend, because the actual X25519/XChaCha20-
//! Poly1305/HKDF operations in `crypto.ts`/`ratchet.ts` run in JS via
//! `libsodium-wrappers-sumo`, not in Rust. A sufficiently capable in-session
//! XSS that can call this app's own `invoke()` bridge can still call
//! `secure_get` and read a key, same as it could read `localStorage`
//! before. Removing that residual exposure needs the encryption/signing
//! *operations* themselves moved behind Tauri commands too (so the raw key
//! bytes never cross the IPC bridge to JS at all) -- a larger change, not
//! attempted here.
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use rand::RngCore;
use rand::rngs::OsRng;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_stronghold::stronghold::Stronghold;

/// Snapshot file holding the actual (encrypted) secrets.
const VAULT_FILE_NAME: &str = "secure-vault.stronghold";
/// Raw 256-bit password that snapshot is encrypted with. Lives next to the
/// snapshot, in the same app-private data directory -- NOT in `localStorage`,
/// and never exposed to the frontend by any command in this file.
const VAULT_KEY_FILE_NAME: &str = "secure-vault.key";
/// Stronghold groups secrets under a "client"; one is enough here, since
/// this vault only ever holds this one install's own secrets.
const CLIENT_PATH: &[u8] = b"svalinn-secure-storage";

/// Tauri-managed state: one Stronghold instance (and its in-memory client
/// cache) for the life of the app process, guarded by a `Mutex` since
/// Tauri commands can run concurrently across webview calls.
pub struct SecureStorage(Mutex<Stronghold>);

/// Reads the vault's password file, generating (and persisting) a fresh
/// random one on first run. Returns the raw 32 bytes Stronghold wants as
/// a key -- see `Stronghold::new`'s doc comment on `iota_stronghold`'s
/// requirement that it be exactly 32 bytes.
fn vault_password(dir: &Path) -> Result<Vec<u8>, String> {
    let key_path = dir.join(VAULT_KEY_FILE_NAME);
    if let Ok(existing) = fs::read(&key_path) {
        if existing.len() == 32 {
            return Ok(existing);
        }
        // Any other length means a corrupt/truncated write from a previous
        // run (e.g. the process was killed mid-write) rather than a key we
        // can trust -- regenerating is safer than trying to use a partial
        // key, and only costs this one vault's contents, not anything the
        // user can't recover (the frontend re-derives/re-registers a fresh
        // device identity the same way it already does for a cleared
        // `localStorage` today -- see `crypto.ts`'s `ensureDeviceKeypair`).
    }
    let mut password = vec![0u8; 32];
    OsRng.fill_bytes(&mut password);
    fs::write(&key_path, &password).map_err(|e| format!("could not write vault key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)) {
            // Best-effort: a permissions call failing doesn't make the key
            // wrong, just less tightly scoped on a multi-user machine.
            eprintln!("secure_storage: could not restrict vault key permissions: {e}");
        }
    }
    Ok(password)
}

/// Builds the managed `SecureStorage` state. Called once from `run()`'s
/// `.setup()` hook, which is the first point an `AppHandle` (and therefore
/// `app_data_dir()`) exists.
pub fn init(app: &AppHandle) -> Result<SecureStorage, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("could not resolve app data dir: {e}"))?;
    fs::create_dir_all(&dir).map_err(|e| format!("could not create app data dir: {e}"))?;
    let password = vault_password(&dir)?;
    let stronghold = Stronghold::new(dir.join(VAULT_FILE_NAME), password)
        .map_err(|e| format!("could not open secure vault: {e}"))?;
    Ok(SecureStorage(Mutex::new(stronghold)))
}

/// Returns this vault's one client, loading it from the snapshot (if this
/// is the first call since the snapshot was read from disk) or creating it
/// fresh (first run ever). `get_client` only looks at what's already been
/// deserialized into memory this session, so the loading step matters on
/// every run after the very first one.
fn client(stronghold: &Stronghold) -> Result<iota_stronghold::Client, String> {
    if let Ok(client) = stronghold.get_client(CLIENT_PATH) {
        return Ok(client);
    }
    if let Ok(client) = stronghold.load_client(CLIENT_PATH) {
        return Ok(client);
    }
    stronghold
        .create_client(CLIENT_PATH)
        .map_err(|e| format!("could not open secure storage client: {e}"))
}

/// Reads `key`'s stored value, or `None` if nothing has been stored under
/// it yet. Mirrors `localStorage.getItem`'s signature so call sites in
/// `lib/*.ts` need only add `await` and an `invoke(...)`, not rework how
/// they use the result.
#[tauri::command]
pub fn secure_get(state: State<SecureStorage>, key: String) -> Result<Option<String>, String> {
    let stronghold = state.0.lock().map_err(|_| "secure storage lock poisoned".to_string())?;
    let client = client(&stronghold)?;
    let value = client
        .store()
        .get(key.as_bytes())
        .map_err(|e| format!("secure storage read failed: {e}"))?;
    Ok(value.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
}

/// Stores `value` under `key`, overwriting whatever was there before, and
/// commits the vault to disk so the write survives a restart. Mirrors
/// `localStorage.setItem`.
#[tauri::command]
pub fn secure_set(state: State<SecureStorage>, key: String, value: String) -> Result<(), String> {
    let stronghold = state.0.lock().map_err(|_| "secure storage lock poisoned".to_string())?;
    let client = client(&stronghold)?;
    client
        .store()
        .insert(key.into_bytes(), value.into_bytes(), None)
        .map_err(|e| format!("secure storage write failed: {e}"))?;
    stronghold
        .save()
        .map_err(|e| format!("could not persist secure vault: {e}"))
}

/// Removes `key` if present; a no-op, not an error, if it wasn't there.
/// Mirrors `localStorage.removeItem`.
#[tauri::command]
pub fn secure_remove(state: State<SecureStorage>, key: String) -> Result<(), String> {
    let stronghold = state.0.lock().map_err(|_| "secure storage lock poisoned".to_string())?;
    let client = client(&stronghold)?;
    client
        .store()
        .delete(key.as_bytes())
        .map_err(|e| format!("secure storage delete failed: {e}"))?;
    stronghold
        .save()
        .map_err(|e| format!("could not persist secure vault: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercises the same path `secure_get`/`secure_set`/`secure_remove`
    /// do, minus the `tauri::State` wrapper (which needs a running `App`
    /// to construct) -- a fresh vault, a write, a read, an overwrite, a
    /// delete, and -- the part that's easy to get wrong with Stronghold's
    /// get-or-load-or-create client dance (see `client()`'s doc comment)
    /// -- a second, independent open of the SAME snapshot file, proving a
    /// value written in one process run is still there after it restarts.
    #[test]
    fn round_trips_a_value_across_a_fresh_vault_open() {
        let dir = std::env::temp_dir().join(format!(
            "svalinn-secure-storage-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // First "run": nothing on disk yet.
        {
            let password = vault_password(&dir).unwrap();
            assert_eq!(password.len(), 32);
            let stronghold =
                Stronghold::new(dir.join(VAULT_FILE_NAME), password).expect("fresh vault opens");
            let c = client(&stronghold).expect("fresh client creates");
            assert!(
                c.store().get(b"svalinn_e2ee_private_key").unwrap().is_none(),
                "a fresh vault has nothing stored yet"
            );
            c.store()
                .insert(b"svalinn_e2ee_private_key".to_vec(), b"top-secret".to_vec(), None)
                .unwrap();
            stronghold.save().unwrap();
        }

        // Second "run": a brand new `Stronghold`/`Mutex` wrapping the same
        // snapshot + password files on disk, exactly like an app restart.
        {
            let password = vault_password(&dir).unwrap();
            let stronghold =
                Stronghold::new(dir.join(VAULT_FILE_NAME), password).expect("existing vault reopens");
            let c = client(&stronghold).expect("existing client loads from snapshot");
            let value = c.store().get(b"svalinn_e2ee_private_key").unwrap();
            assert_eq!(value, Some(b"top-secret".to_vec()), "value survives a reopen");

            // Overwrite, then delete, then confirm it's gone -- and that
            // deleting an already-absent key is not an error (mirrors
            // `localStorage.removeItem`'s no-op-on-miss behavior).
            c.store()
                .insert(b"svalinn_e2ee_private_key".to_vec(), b"rotated-secret".to_vec(), None)
                .unwrap();
            c.store().delete(b"svalinn_e2ee_private_key".to_vec().as_slice()).unwrap();
            c.store().delete(b"svalinn_e2ee_private_key".to_vec().as_slice()).unwrap();
            stronghold.save().unwrap();
        }

        // Third "run": confirm the delete was actually persisted, not just
        // held in the second run's in-memory client.
        {
            let password = vault_password(&dir).unwrap();
            let stronghold =
                Stronghold::new(dir.join(VAULT_FILE_NAME), password).expect("vault reopens again");
            let c = client(&stronghold).expect("client loads again");
            assert!(c.store().get(b"svalinn_e2ee_private_key").unwrap().is_none());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A corrupt/truncated password file (anything other than exactly 32
    /// bytes -- the one failure mode a killed-mid-write process could
    /// leave behind) is regenerated rather than used, per
    /// `vault_password`'s doc comment, instead of handing Stronghold a key
    /// size it will reject outright.
    #[test]
    fn regenerates_a_corrupt_password_file_instead_of_using_it() {
        let dir = std::env::temp_dir().join(format!(
            "svalinn-secure-storage-test-corrupt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(VAULT_KEY_FILE_NAME), b"too-short").unwrap();

        let password = vault_password(&dir).unwrap();
        assert_eq!(password.len(), 32);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
