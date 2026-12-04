#![forbid(unsafe_code)]

pub mod genx;
pub mod keys;
pub mod kit;
pub mod pass;
pub mod path_guard;
pub mod sign;
pub mod vault;

use std::sync::Arc;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_ios_folder::IosFolderExt;

use keys::KeysSharedState;
use pass::PassSharedState;
use sign::SignSharedState;
use vault::state::VaultAppState;

#[derive(Debug, Clone, Serialize)]
pub struct CipherOneSecurityStatus {
    pub vault_unlocked_count: usize,
    pub pass_unlocked: bool,
    pub sign_unlocked_count: usize,
    pub keys_unlocked: bool,
}

#[tauri::command]
fn cipherone_security_status(
    vault_state: State<'_, VaultAppState>,
    pass_state: State<'_, Arc<PassSharedState>>,
    sign_state: State<'_, SignSharedState>,
    keys_state: State<'_, KeysSharedState>,
) -> CipherOneSecurityStatus {
    CipherOneSecurityStatus {
        vault_unlocked_count: vault_state.unlocked_count(),
        pass_unlocked: pass_state.is_unlocked(),
        sign_unlocked_count: sign_state.unlocked_count(),
        keys_unlocked: keys_state.is_unlocked(),
    }
}

#[tauri::command]
fn cipherone_lock_all(
    app: AppHandle,
    vault_state: State<'_, VaultAppState>,
    pass_state: State<'_, Arc<PassSharedState>>,
    sign_state: State<'_, SignSharedState>,
    keys_state: State<'_, KeysSharedState>,
) -> CipherOneSecurityStatus {
    let locked_vaults = vault_state.lock_all();
    if !locked_vaults.is_empty() {
        let _ = app.emit("vault:auto-locked", locked_vaults);
    }
    let _ = pass_state.lock_and_zeroize(&app);
    let _ = sign_state.lock_all();
    let _ = keys_state.lock_and_zeroize();
    let _ = app.clipboard().clear();
    let _ = app.ios_folder().cleanup_picked_files();
    CipherOneSecurityStatus {
        vault_unlocked_count: 0,
        pass_unlocked: false,
        sign_unlocked_count: 0,
        keys_unlocked: false,
    }
}

/// Presents Apple's native `UIDocumentPickerViewController` in folder-selection mode on iOS
/// with persistent security-scoped bookmark storage. Returns `None` on non-iOS platforms.
#[tauri::command]
async fn cipherone_pick_ios_folder(app: AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || app.ios_folder().pick_folder())
        .await
        .map_err(|e| format!("iOS folder picker task failed: {e}"))?
}

/// Presents Apple's native `UIDocumentPickerViewController` in copy-import mode (`asCopy: true`)
/// on iOS so iCloud Drive / File Provider documents are fully materialized before reading.
#[tauri::command]
async fn cipherone_pick_ios_files(app: AppHandle, multiple: bool) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || app.ios_folder().pick_files(multiple))
        .await
        .map_err(|e| format!("iOS file picker task failed: {e}"))?
}

/// Switches the native iOS Home Screen icon (`UIApplication.shared.setAlternateIconName`).
/// Pass `None` or empty string to restore the primary N4 icon. Returns `false` on non-iOS.
#[tauri::command]
async fn cipherone_set_ios_app_icon(
    app: AppHandle,
    icon_name: Option<String>,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || app.ios_folder().set_app_icon(icon_name))
        .await
        .map_err(|e| format!("iOS icon switcher task failed: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let vault_state = VaultAppState::new();
    let pass_state = Arc::new(PassSharedState::new());
    let sign_state = SignSharedState::new();
    let keys_state = KeysSharedState::new();
    let pass_setup_state = Arc::clone(&pass_state);

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_ios_folder::init());

    #[cfg(any(target_os = "android", target_os = "ios"))]
    let builder = builder.plugin(tauri_plugin_biometric::init());

    builder
        .manage(vault_state)
        .manage(pass_state)
        .manage(sign_state)
        .manage(keys_state)
        .setup(move |app| {
            let handle = app.handle().clone();

            #[cfg(desktop)]
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.set_content_protected(true);
            }

            // Initialize isolated per-module storage directories:
            // - Private config: app_local_data_dir/{ciphervault,cipherpass,ciphergenx,ciphersign,cipherkit,cipherkeys}/
            // - On iOS, CipherVault vaults/exports/archives live inside Documents/CipherVault
            //   so they appear directly in the iOS Files app (On My iPhone -> CipherOne).
            if let Ok(base) = app
                .path()
                .app_local_data_dir()
                .or_else(|_| app.path().app_data_dir())
            {
                let vault_cfg_dir = base.join("ciphervault");
                let _ = std::fs::create_dir_all(&vault_cfg_dir);

                let vault_storage_root = if cfg!(target_os = "ios") {
                    app.path()
                        .document_dir()
                        .map(|d| d.join("CipherVault"))
                        .unwrap_or_else(|_| vault_cfg_dir.clone())
                } else {
                    vault_cfg_dir.clone()
                };
                let _ = std::fs::create_dir_all(&vault_storage_root);
                vault::registry::init_storage_dirs(vault_cfg_dir, vault_storage_root);

                let pass_dir = base.join("cipherpass");
                let _ = std::fs::create_dir_all(&pass_dir);

                let genx_dir = base.join("ciphergenx");
                let _ = std::fs::create_dir_all(&genx_dir);

                let sign_dir = base.join("ciphersign");
                let _ = std::fs::create_dir_all(&sign_dir);

                let kit_dir = base.join("cipherkit");
                let _ = std::fs::create_dir_all(&kit_dir);

                let keys_dir = base.join("cipherkeys");
                let _ = std::fs::create_dir_all(&keys_dir);
            }

            let vault_bg = app.state::<VaultAppState>().inner().clone();
            vault::state::spawn_autolock_task(handle.clone(), vault_bg);
            let sign_bg = app.state::<SignSharedState>().inner().clone();
            sign::spawn_sign_autolock_task(handle.clone(), sign_bg);
            let keys_bg = app.state::<KeysSharedState>().inner().clone();
            keys::spawn_keys_autolock_task(handle.clone(), keys_bg);
            pass::start_background_tasks(handle, pass_setup_state);

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Unified CipherOne master security commands
            cipherone_security_status,
            cipherone_lock_all,
            cipherone_pick_ios_folder,
            cipherone_pick_ios_files,
            cipherone_set_ios_app_icon,
            // CipherVault (Fortress — full version, no trial/access gate)
            vault::commands::vault_storage_info,
            vault::commands::vault_default_vault_path,
            vault::commands::vault_default_export_dir,
            vault::commands::vault_list_vaults,
            vault::commands::vault_create_vault,
            vault::commands::vault_register_existing_vault,
            vault::commands::vault_remove_vault_entry,
            vault::commands::vault_clear_recent_vaults,
            vault::commands::vault_unlock_vault,
            vault::commands::vault_unlock_vault_with_recovery,
            vault::commands::vault_reset_password_with_recovery,
            vault::commands::vault_change_vault_password,
            vault::commands::vault_lock_vault,
            vault::commands::vault_lock_all_vaults,
            vault::commands::vault_mount_vault,
            vault::commands::vault_unmount_vault,
            vault::commands::vault_get_mount_info,
            vault::commands::vault_reveal_mount,
            vault::commands::vault_list_dir,
            vault::commands::vault_create_dir,
            vault::commands::vault_import_file,
            vault::commands::vault_import_paths,
            vault::commands::vault_move_paths_into_vault,
            vault::commands::vault_export_file,
            vault::commands::vault_export_dir,
            vault::commands::vault_preview_file,
            vault::commands::vault_rename_entry,
            vault::commands::vault_move_entry,
            vault::commands::vault_delete_entry,
            vault::commands::vault_search_vault,
            vault::commands::vault_verify_vault,
            vault::commands::vault_get_settings,
            vault::commands::vault_update_settings,
            vault::commands::vault_touch_activity,
            vault::commands::vault_encrypt_standalone_file,
            vault::commands::vault_decrypt_standalone_file,
            vault::commands::vault_export_as_zip,
            vault::commands::vault_export_encrypted_zip,
            vault::commands::vault_import_archive,
            vault::commands::vault_compress_paths_to_zip,
            vault::commands::vault_compress_paths_to_7z,
            vault::commands::vault_extract_archive,
            vault::commands::vault_extract_archive_parts,
            vault::commands::vault_list_backup_profiles,
            vault::commands::vault_save_backup_profile,
            vault::commands::vault_delete_backup_profile,
            vault::commands::vault_run_backup_profile,
            vault::commands::vault_run_auto_backups_for_vault,
            vault::commands::vault_open_cryptomator_vault,
            vault::commands::vault_close_cryptomator_vault,
            vault::commands::vault_list_cryptomator_dir,
            vault::commands::vault_export_cryptomator_file,
            // CipherPass (KDBX 4/4.1 + TOTP + NIST FIPS 203 ML-KEM-1024)
            pass::pass_get_default_vault_dir,
            pass::pass_get_storage_roots,
            pass::pass_list_directory_folders,
            pass::pass_create_directory,
            pass::pass_list_local_vaults,
            pass::pass_clear_recent_vaults,
            pass::pass_get_vault_status,
            pass::pass_create_vault,
            pass::pass_create_vault_from_import,
            pass::pass_open_vault,
            pass::pass_lock_vault,
            pass::pass_save_vault,
            pass::pass_move_vault_to_path,
            pass::pass_generate_keyfile_to_path,
            pass::pass_write_text_file,
            pass::pass_read_text_file,
            pass::pass_list_groups,
            pass::pass_create_group,
            pass::pass_rename_group,
            pass::pass_delete_group,
            pass::pass_import_bitwarden_json_file,
            pass::pass_import_csv_file,
            pass::pass_import_kdbx_into_vault,
            pass::pass_export_encrypted_json_file,
            pass::pass_list_entries,
            pass::pass_get_entry,
            pass::pass_copy_entry_password,
            pass::pass_upsert_entry,
            pass::pass_delete_entry,
            pass::pass_restore_entry,
            pass::pass_empty_recycle_bin,
            pass::pass_toggle_favorite,
            pass::pass_get_totp_code,
            pass::pass_get_entry_totp_code,
            pass::pass_generate_password_cmd,
            pass::pass_generate_passphrase_cmd,
            pass::pass_evaluate_password_cmd,
            pass::pass_copy_secret_with_auto_clear,
            pass::pass_clear_clipboard_now,
            pass::pass_update_security_settings,
            pass::pass_change_master_credentials,
            pass::pass_run_security_audit_cmd,
            pass::pass_export_vault_backup,
            pass::pass_generate_pq_keypair_cmd,
            pass::pass_run_pq_self_test,
            pass::pass_export_pq_armored_vault,
            pass::pass_unseal_pq_armored_vault,
            pass::pass_has_biometric_slot,
            pass::pass_enable_biometric_unlock,
            pass::pass_disable_biometric_unlock,
            pass::pass_unlock_vault_biometric,
            // CipherGenX (CSPRNG + Diceware + BIP-39 + Argon2id Stateless Vault)
            genx::genx_generate_passwords,
            genx::genx_generate_passphrases,
            genx::genx_generate_pins,
            genx::genx_generate_keys,
            genx::genx_generate_uuids,
            genx::genx_generate_bip39,
            genx::genx_generate_recovery_codes,
            genx::genx_derive_vault_password,
            genx::genx_compute_master_fingerprint,
            genx::genx_analyze_secret,
            // CipherSign (Ed25519 Digital Signatures + SHA-256/SHA-512/BLAKE3 Verification)
            sign::sign_default_output_dir,
            sign::sign_list_identities,
            sign::sign_create_identity,
            sign::sign_unlock_identity,
            sign::sign_lock_identity,
            sign::sign_lock_all,
            sign::sign_delete_identity,
            sign::sign_message,
            sign::sign_verify_message,
            sign::sign_hash_file,
            sign::sign_file,
            sign::sign_verify_file,
            sign::sign_verify_checksums,
            // CipherKit (100% Offline Cold-Storage Emergency Recovery Kit PDF Generator)
            kit::kit_default_output_dir,
            kit::kit_generate_pdf_preview,
            kit::kit_save_pdf,
            kit::kit_secure_delete_pdf,
            // CipherKeys (Zero-Knowledge 2FA TOTP/HOTP/Steam Vault · Argon2id + XChaCha20-Poly1305 + Travel Mode)
            keys::keys_default_vault_path,
            keys::keys_default_export_dir,
            keys::keys_vault_status,
            keys::keys_create_vault,
            keys::keys_unlock_vault,
            keys::keys_lock_vault,
            keys::keys_set_autolock_secs,
            keys::keys_set_clock_offset,
            keys::keys_change_passphrase,
            keys::keys_list_codes,
            keys::keys_upsert_entry,
            keys::keys_delete_entry,
            keys::keys_toggle_travel,
            keys::keys_toggle_favorite,
            keys::keys_increment_hotp,
            keys::keys_reveal_otpauth_uri,
            keys::keys_import_uri_text,
            keys::keys_import_bytes,
            keys::keys_import_file,
            keys::keys_export_ckeys,
            keys::keys_export_aegis_encrypted,
            keys::keys_verify_backup_bytes,
            keys::keys_verify_backup_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CipherOne application");
}
