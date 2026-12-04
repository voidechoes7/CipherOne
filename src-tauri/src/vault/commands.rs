use std::io;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cvz_core::{
    Argon2Params, CipherSuite, IntegrityReport, KdfProfile, RecoveryKey, Vault, VaultEntry,
    VaultSummary,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_fs::{FilePath, FsExt, OpenOptions};
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::archive;
use super::registry::{self, AppSettings, KnownVault};
use super::state::VaultAppState;
use crate::path_guard::{self, StagedFileGuard};

const MAX_PREVIEW_BYTES: u64 = 12 * 1024 * 1024;

/// Normalize a path returned by Tauri dialogs on iOS (`file://` percent-encoded URIs),
/// Android, Windows, or Linux into a native filesystem `PathBuf`, enforcing cross-module
/// isolation against private keystores and blocking `..` traversal / NUL bytes.
fn resolve_io_path(app: &AppHandle, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("File path cannot be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("File path contains invalid NUL byte".to_string());
    }
    let pb = if trimmed.starts_with("file://") {
        let url = tauri::Url::parse(trimmed).map_err(|e| format!("Invalid file URI: {e}"))?;
        url.to_file_path()
            .map_err(|_| "Unsupported or invalid file:// URI".to_string())?
    } else {
        PathBuf::from(trimmed)
    };
    path_guard::validate_user_io_path(app, &pb)?;
    Ok(pb)
}

/// Materialize an input path for reading. Supports standard paths, iOS `file://` URIs
/// (with automatic `tauri-plugin-fs` fallback if direct POSIX open fails or sees a
/// dataless File Provider placeholder), and Android `content://` URIs.
/// Automatically zero-wipes temporary iOS `cipherone_picked/` copies on drop.
fn materialize_source_for_read(
    app: &AppHandle,
    raw: &str,
) -> Result<(PathBuf, Option<TempDir>, StagedFileGuard), String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("content://") {
        let url =
            tauri::Url::parse(trimmed).map_err(|e| format!("Invalid Android content URI: {e}"))?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        let mut src_file = app
            .fs()
            .open(FilePath::Url(url.clone()), opts)
            .map_err(|e| format!("Failed to open content URI: {e}"))?;
        let tmp_dir = TempDir::new().map_err(|e| e.to_string())?;
        let inferred_name = url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|s| !s.is_empty())
            .map(|s| s.replace(['/', '\\', '\0'], "_"))
            .unwrap_or_else(|| "imported_file".to_string());
        let dst = tmp_dir.path().join(inferred_name);
        let mut out = std::fs::File::create(&dst).map_err(|e| e.to_string())?;
        io::copy(&mut src_file, &mut out).map_err(|e| e.to_string())?;
        return Ok((dst, Some(tmp_dir), StagedFileGuard::none()));
    }

    let resolved = resolve_io_path(app, trimmed)?;
    path_guard::reject_symlink(&resolved)?;
    let staged_guard = StagedFileGuard::for_path(&resolved);
    if trimmed.starts_with("file://") {
        let needs_fs_fallback = match std::fs::metadata(&resolved) {
            Ok(meta) => meta.is_file() && meta.len() == 0,
            Err(_) => true,
        };
        if needs_fs_fallback {
            if let Ok(url) = tauri::Url::parse(trimmed) {
                let mut opts = OpenOptions::new();
                opts.read(true);
                if let Ok(mut src_file) = app.fs().open(FilePath::Url(url), opts) {
                    if let Ok(tmp_dir) = TempDir::new() {
                        let name = resolved
                            .file_name()
                            .and_then(|s| s.to_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("imported_file");
                        let dst = tmp_dir.path().join(name);
                        if let Ok(mut out) = std::fs::File::create(&dst) {
                            if io::copy(&mut src_file, &mut out).is_ok() {
                                return Ok((dst, Some(tmp_dir), staged_guard));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok((resolved, None, staged_guard))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStorageInfo {
    pub platform: String,
    pub storage_root: String,
    pub vaults_root: String,
    pub exports_root: String,
    pub archives_root: String,
    pub ios_files_visible: bool,
}

#[tauri::command]
pub fn vault_storage_info() -> Result<VaultStorageInfo, String> {
    Ok(VaultStorageInfo {
        platform: std::env::consts::OS.to_string(),
        storage_root: registry::storage_root()?.to_string_lossy().to_string(),
        vaults_root: registry::default_vaults_root()?
            .to_string_lossy()
            .to_string(),
        exports_root: registry::default_exports_root()?
            .to_string_lossy()
            .to_string(),
        archives_root: registry::default_archives_root()?
            .to_string_lossy()
            .to_string(),
        ios_files_visible: cfg!(target_os = "ios"),
    })
}

/// Create and return an empty, writable vault directory inside the app's
/// platform-managed storage root (essential on Android & iOS where native
/// directory pickers are unavailable).
#[tauri::command]
pub fn vault_default_vault_path(name: Option<String>) -> Result<String, String> {
    let root = registry::default_vaults_root()?;
    let raw = name.unwrap_or_else(|| "vault".to_string());
    let sanitized: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base_name = if sanitized.is_empty() {
        "vault".to_string()
    } else {
        sanitized
    };

    let mut candidate = root.join(&base_name);
    let mut suffix = 2u32;
    while candidate.exists()
        && std::fs::read_dir(&candidate)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(true)
    {
        candidate = root.join(format!("{base_name}-{suffix}"));
        suffix += 1;
    }
    std::fs::create_dir_all(&candidate).map_err(|e| e.to_string())?;
    Ok(candidate.to_string_lossy().to_string())
}

/// Return a writable export directory inside the app's managed storage root
/// for mobile platforms where desktop save-file dialogs are unavailable.
#[tauri::command]
pub fn vault_default_export_dir() -> Result<String, String> {
    let root = registry::default_exports_root()?;
    Ok(root.to_string_lossy().to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultInfo {
    pub id: String,
    pub name: String,
    pub path: String,
    pub unlocked: bool,
    pub summary: Option<VaultSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVaultResult {
    pub vault: VaultInfo,
    pub recovery_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub vault_id: String,
    pub operation: String,
    pub done: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewPayload {
    pub mime: String,
    pub base64: String,
    pub size: usize,
}

#[tauri::command]
pub fn vault_list_vaults(state: State<'_, VaultAppState>) -> Vec<VaultInfo> {
    registry::load()
        .into_iter()
        .map(|kv| {
            let unlocked = state.is_unlocked(&kv.id);
            let summary = if unlocked {
                state
                    .get_session(&kv.id)
                    .ok()
                    .and_then(|arc| arc.read().ok().map(|v| v.summary()))
            } else {
                None
            };
            VaultInfo {
                id: kv.id,
                name: kv.name,
                path: kv.path,
                unlocked,
                summary,
            }
        })
        .collect()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn vault_create_vault(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    name: String,
    path: String,
    suite: CipherSuite,
    kdf_profile: KdfProfile,
    password: String,
    custom_kdf: Option<Argon2Params>,
) -> Result<CreateVaultResult, String> {
    let password = Zeroizing::new(password);
    let resolved_path_str = if path.trim().is_empty() {
        vault_default_vault_path(if name.trim().is_empty() {
            None
        } else {
            Some(name.clone())
        })?
    } else {
        let p = resolve_io_path(&app, &path)?;
        path_guard::reject_symlink(&p)?;
        if !p.is_absolute() {
            vault_default_vault_path(Some(p.to_string_lossy().to_string()))?
        } else {
            p.to_string_lossy().to_string()
        }
    };
    let root = PathBuf::from(&resolved_path_str);
    std::fs::create_dir_all(&root).map_err(|e| format!("Failed to create vault folder: {e}"))?;
    let params = custom_kdf.unwrap_or_else(|| Argon2Params::for_profile(kdf_profile));
    params.validate().map_err(|e| e.to_string())?;

    let (vault, recovery) = tauri::async_runtime::spawn_blocking(move || {
        Vault::create(&root, &password, suite, params)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
    .map_err(|e| e.to_string())?;

    let summary = vault.summary();
    let display_name = if name.trim().is_empty() {
        registry::safe_folder_name(&resolved_path_str)
    } else {
        name.trim().to_string()
    };
    let kv = registry::add(display_name, resolved_path_str)?;
    state.insert_session(kv.id.clone(), vault)?;

    Ok(CreateVaultResult {
        vault: VaultInfo {
            id: kv.id,
            name: kv.name,
            path: kv.path,
            unlocked: true,
            summary: Some(summary),
        },
        recovery_key: recovery.to_display_string(),
    })
}

#[tauri::command]
pub fn vault_register_existing_vault(
    app: AppHandle,
    name: Option<String>,
    path: String,
) -> Result<KnownVault, String> {
    let normalized = resolve_io_path(&app, &path)?.to_string_lossy().to_string();
    let display = name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| registry::safe_folder_name(&normalized));
    registry::add(display, normalized)
}

#[tauri::command]
pub fn vault_remove_vault_entry(
    state: State<'_, VaultAppState>,
    vault_id: String,
) -> Result<bool, String> {
    state.lock(&vault_id);
    registry::remove(&vault_id)
}

#[tauri::command]
pub fn vault_clear_recent_vaults(state: State<'_, VaultAppState>) -> Result<usize, String> {
    let _ = state.lock_all();
    registry::clear_all()
}

#[tauri::command]
pub async fn vault_unlock_vault(
    state: State<'_, VaultAppState>,
    vault_id: String,
    password: String,
) -> Result<VaultInfo, String> {
    let password = Zeroizing::new(password);
    let kv = registry::find(&vault_id).ok_or_else(|| "vault not found in registry".to_string())?;
    let root = PathBuf::from(&kv.path);

    let vault =
        tauri::async_runtime::spawn_blocking(move || Vault::unlock_with_password(&root, &password))
            .await
            .map_err(|_| "background task failed".to_string())?
            .map_err(|e| e.to_string())?;

    let summary = vault.summary();
    state.insert_session(kv.id.clone(), vault)?;

    Ok(VaultInfo {
        id: kv.id,
        name: kv.name,
        path: kv.path,
        unlocked: true,
        summary: Some(summary),
    })
}

#[tauri::command]
pub async fn vault_unlock_vault_with_recovery(
    state: State<'_, VaultAppState>,
    vault_id: String,
    recovery_key: String,
) -> Result<VaultInfo, String> {
    let recovery_key = Zeroizing::new(recovery_key);
    let kv = registry::find(&vault_id).ok_or_else(|| "vault not found in registry".to_string())?;
    let root = PathBuf::from(&kv.path);

    let vault = tauri::async_runtime::spawn_blocking(move || {
        let parsed = RecoveryKey::parse(&recovery_key)?;
        Vault::unlock_with_recovery(&root, &parsed)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
    .map_err(|e| e.to_string())?;

    let summary = vault.summary();
    state.insert_session(kv.id.clone(), vault)?;

    Ok(VaultInfo {
        id: kv.id,
        name: kv.name,
        path: kv.path,
        unlocked: true,
        summary: Some(summary),
    })
}

#[tauri::command]
pub async fn vault_reset_password_with_recovery(
    state: State<'_, VaultAppState>,
    vault_id: String,
    recovery_key: String,
    new_password: String,
    kdf_profile: KdfProfile,
) -> Result<VaultInfo, String> {
    let recovery_key = Zeroizing::new(recovery_key);
    let new_password = Zeroizing::new(new_password);
    let kv = registry::find(&vault_id).ok_or_else(|| "vault not found in registry".to_string())?;
    let root = PathBuf::from(&kv.path);
    let params = Argon2Params::for_profile(kdf_profile);

    let vault = tauri::async_runtime::spawn_blocking(move || {
        let parsed = RecoveryKey::parse(&recovery_key)?;
        Vault::reset_password_with_recovery(&root, &parsed, &new_password, params)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
    .map_err(|e| e.to_string())?;

    let summary = vault.summary();
    state.insert_session(kv.id.clone(), vault)?;

    Ok(VaultInfo {
        id: kv.id,
        name: kv.name,
        path: kv.path,
        unlocked: true,
        summary: Some(summary),
    })
}

#[tauri::command]
pub async fn vault_change_vault_password(
    state: State<'_, VaultAppState>,
    vault_id: String,
    current_password: String,
    new_password: String,
    kdf_profile: KdfProfile,
) -> Result<(), String> {
    let current_password = Zeroizing::new(current_password);
    let new_password = Zeroizing::new(new_password);
    let session = state.get_session(&vault_id)?;
    let params = Argon2Params::for_profile(kdf_profile);

    tauri::async_runtime::spawn_blocking(move || {
        let mut vault = session
            .write()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault
            .change_password(&current_password, &new_password, params)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub fn vault_lock_vault(state: State<'_, VaultAppState>, vault_id: String) -> bool {
    state.lock(&vault_id)
}

#[tauri::command]
pub fn vault_lock_all_vaults(state: State<'_, VaultAppState>) -> Vec<String> {
    state.lock_all()
}

#[tauri::command]
pub async fn vault_mount_vault(
    state: State<'_, VaultAppState>,
    vault_id: String,
) -> Result<super::webdav::MountInfo, String> {
    if let Some(existing) = state.get_mount_info(&vault_id) {
        return Ok(existing);
    }
    let session = state.get_session(&vault_id)?;
    let handle = super::webdav::start_mount(vault_id.clone(), session).await?;
    state.insert_mount(vault_id, handle)
}

#[tauri::command]
pub fn vault_unmount_vault(state: State<'_, VaultAppState>, vault_id: String) -> bool {
    state.unmount(&vault_id)
}

#[tauri::command]
pub fn vault_get_mount_info(
    state: State<'_, VaultAppState>,
    vault_id: String,
) -> Option<super::webdav::MountInfo> {
    state.get_mount_info(&vault_id)
}

#[tauri::command]
pub fn vault_reveal_mount(state: State<'_, VaultAppState>, vault_id: String) -> Result<(), String> {
    let info = state
        .get_mount_info(&vault_id)
        .ok_or_else(|| "vault is not mounted".to_string())?;
    super::webdav::reveal_mount_point(&info.mount_point)
}

#[tauri::command]
pub async fn vault_list_dir(
    state: State<'_, VaultAppState>,
    vault_id: String,
    path: String,
) -> Result<Vec<VaultEntry>, String> {
    let session = state.get_session(&vault_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault.list_dir(&path).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_create_dir(
    state: State<'_, VaultAppState>,
    vault_id: String,
    path: String,
) -> Result<(), String> {
    let session = state.get_session(&vault_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault.create_dir(&path).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_import_file(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    src_path: String,
    dst_vault_path: String,
) -> Result<u64, String> {
    let session = state.get_session(&vault_id)?;
    let (src, _tmp_guard, _staged_guard) = materialize_source_for_read(&app, &src_path)?;
    let vid = vault_id.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let _guard = (_tmp_guard, _staged_guard);
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let mut cb = |done: u64, total: u64| {
            let _ = app.emit(
                "vault:transfer-progress",
                TransferProgress {
                    vault_id: vid.clone(),
                    operation: "import".to_string(),
                    done,
                    total,
                },
            );
        };
        vault
            .import_file(&src, &dst_vault_path, Some(&mut cb))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_import_paths(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    paths: Vec<String>,
    dst_dir: String,
) -> Result<u64, String> {
    let session = state.get_session(&vault_id)?;
    let vid = vault_id.clone();
    let mut materialized = Vec::with_capacity(paths.len());
    for p in paths {
        materialized.push(materialize_source_for_read(&app, &p)?);
    }

    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let base_dir = dst_dir.trim_end_matches('/');
        let mut total_imported: u64 = 0;

        fn import_one(
            vault: &Vault,
            app: &AppHandle,
            vid: &str,
            disk_path: &std::path::Path,
            vault_parent: &str,
            total_imported: &mut u64,
        ) -> Result<(), String> {
            let meta = std::fs::symlink_metadata(disk_path).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                return Ok(());
            }
            let name = disk_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| "invalid source filename".to_string())?;
            let target_vpath = if vault_parent.is_empty() || vault_parent == "/" {
                format!("/{name}")
            } else {
                format!("{vault_parent}/{name}")
            };

            if meta.is_dir() {
                match vault.create_dir(&target_vpath) {
                    Ok(()) | Err(cvz_core::VaultError::AlreadyExists) => {}
                    Err(e) => return Err(e.to_string()),
                }
                let rd = std::fs::read_dir(disk_path).map_err(|e| e.to_string())?;
                for entry in rd {
                    let entry = entry.map_err(|e| e.to_string())?;
                    import_one(
                        vault,
                        app,
                        vid,
                        &entry.path(),
                        &target_vpath,
                        total_imported,
                    )?;
                }
            } else if meta.is_file() {
                let mut cb = |done: u64, total: u64| {
                    let _ = app.emit(
                        "vault:transfer-progress",
                        TransferProgress {
                            vault_id: vid.to_string(),
                            operation: "import".to_string(),
                            done,
                            total,
                        },
                    );
                };
                let bytes = vault
                    .import_file(disk_path, &target_vpath, Some(&mut cb))
                    .map_err(|e| e.to_string())?;
                *total_imported += bytes;
            }
            Ok(())
        }

        for (disk_path, _guard, _staged) in materialized {
            import_one(
                &vault,
                &app,
                &vid,
                &disk_path,
                base_dir,
                &mut total_imported,
            )?;
        }
        Ok(total_imported)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_export_file(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    src_vault_path: String,
    dst_path: String,
) -> Result<u64, String> {
    let session = state.get_session(&vault_id)?;
    let dst = resolve_io_path(&app, &dst_path)?;
    path_guard::reject_symlink(&dst)?;
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let vid = vault_id.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let mut cb = |done: u64, total: u64| {
            let _ = app.emit(
                "vault:transfer-progress",
                TransferProgress {
                    vault_id: vid.clone(),
                    operation: "export".to_string(),
                    done,
                    total,
                },
            );
        };
        vault
            .export_file(&src_vault_path, &dst, Some(&mut cb))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

/// Recursively export an entire vault directory (all nested subfolders & files)
/// into `dst_parent_dir/<folder_name>` using authenticated streaming decryption
/// and atomic writes.
#[tauri::command]
pub async fn vault_export_dir(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    src_vault_dir: String,
    dst_parent_dir: String,
) -> Result<u64, String> {
    let session = state.get_session(&vault_id)?;
    let dst_parent = resolve_io_path(&app, &dst_parent_dir)?;
    path_guard::reject_symlink(&dst_parent)?;
    let vid = vault_id.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;

        fn sanitize_component(name: &str) -> Result<&str, String> {
            let trimmed = name.trim();
            if trimmed.is_empty()
                || trimmed == "."
                || trimmed == ".."
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.contains('\0')
            {
                return Err(format!("unsafe entry name rejected: {trimmed}"));
            }
            Ok(trimmed)
        }

        fn export_recursive(
            vault: &Vault,
            app: &AppHandle,
            vid: &str,
            vault_dir: &str,
            disk_dir: &std::path::Path,
            total_exported: &mut u64,
        ) -> Result<(), String> {
            path_guard::reject_symlink(disk_dir)?;
            std::fs::create_dir_all(disk_dir).map_err(|e| e.to_string())?;
            let entries = vault.list_dir(vault_dir).map_err(|e| e.to_string())?;
            for entry in entries {
                match entry.kind {
                    cvz_core::EntryKind::Directory => {
                        let safe = sanitize_component(&entry.name)?;
                        let child_disk = disk_dir.join(safe);
                        export_recursive(
                            vault,
                            app,
                            vid,
                            &entry.path,
                            &child_disk,
                            total_exported,
                        )?;
                    }
                    cvz_core::EntryKind::File => {
                        let safe = sanitize_component(&entry.name)?;
                        let child_disk = disk_dir.join(safe);
                        path_guard::reject_symlink(&child_disk)?;
                        let mut cb = |done: u64, total: u64| {
                            let _ = app.emit(
                                "vault:transfer-progress",
                                TransferProgress {
                                    vault_id: vid.to_string(),
                                    operation: "export".to_string(),
                                    done,
                                    total,
                                },
                            );
                        };
                        let bytes = vault
                            .export_file(&entry.path, &child_disk, Some(&mut cb))
                            .map_err(|e| e.to_string())?;
                        *total_exported += bytes;
                    }
                    cvz_core::EntryKind::Unreadable => {
                        return Err(format!(
                            "integrity error: unreadable entry encountered in {vault_dir}"
                        ));
                    }
                }
            }
            Ok(())
        }

        let folder_name = src_vault_dir
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("vault-export");
        let safe_root_name = sanitize_component(folder_name)?;
        let target_root = dst_parent.join(safe_root_name);
        let mut total_exported = 0u64;
        export_recursive(
            &vault,
            &app,
            &vid,
            &src_vault_dir,
            &target_root,
            &mut total_exported,
        )?;
        Ok(total_exported)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_preview_file(
    state: State<'_, VaultAppState>,
    vault_id: String,
    path: String,
) -> Result<PreviewPayload, String> {
    let session = state.get_session(&vault_id)?;
    let mime = guess_mime(&path).to_string();

    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let bytes = vault
            .read_file_bytes(&path, MAX_PREVIEW_BYTES)
            .map_err(|e| e.to_string())?;
        let size = bytes.len();
        Ok(PreviewPayload {
            mime,
            base64: STANDARD.encode(bytes),
            size,
        })
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_rename_entry(
    state: State<'_, VaultAppState>,
    vault_id: String,
    path: String,
    new_name: String,
) -> Result<(), String> {
    let session = state.get_session(&vault_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault
            .rename_entry(&path, &new_name)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_move_entry(
    state: State<'_, VaultAppState>,
    vault_id: String,
    src_path: String,
    dst_dir: String,
) -> Result<(), String> {
    let session = state.get_session(&vault_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault
            .move_entry(&src_path, &dst_dir)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_delete_entry(
    state: State<'_, VaultAppState>,
    vault_id: String,
    path: String,
) -> Result<(), String> {
    let session = state.get_session(&vault_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault.delete_entry(&path).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_search_vault(
    state: State<'_, VaultAppState>,
    vault_id: String,
    query: String,
) -> Result<Vec<VaultEntry>, String> {
    let session = state.get_session(&vault_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault.search(&query).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_verify_vault(
    state: State<'_, VaultAppState>,
    vault_id: String,
) -> Result<IntegrityReport, String> {
    let session = state.get_session(&vault_id)?;
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        vault.verify_integrity().map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub fn vault_get_settings() -> AppSettings {
    registry::load_settings()
}

#[tauri::command]
pub fn vault_update_settings(settings: AppSettings) -> Result<(), String> {
    registry::save_settings(&settings)
}

#[tauri::command]
pub fn vault_touch_activity(state: State<'_, VaultAppState>) {
    state.touch();
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn vault_encrypt_standalone_file(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    src_path: String,
    dst_path: String,
    password: String,
    suite: CipherSuite,
    kdf_profile: KdfProfile,
    custom_kdf: Option<Argon2Params>,
) -> Result<u64, String> {
    state.touch();
    let password = Zeroizing::new(password);
    let (src, _tmp_guard, _staged_guard) = materialize_source_for_read(&app, &src_path)?;
    let dst = resolve_io_path(&app, &dst_path)?;
    path_guard::reject_symlink(&dst)?;
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let params = custom_kdf.unwrap_or_else(|| Argon2Params::for_profile(kdf_profile));
    params.validate().map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = (_tmp_guard, _staged_guard);
        cvz_core::standalone::encrypt_standalone_file(&src, &dst, &password, suite, params)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_decrypt_standalone_file(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    src_path: String,
    dst_path: String,
    password: String,
) -> Result<u64, String> {
    state.touch();
    let password = Zeroizing::new(password);
    let (src, _tmp_guard, _staged_guard) = materialize_source_for_read(&app, &src_path)?;
    let dst = resolve_io_path(&app, &dst_path)?;
    path_guard::reject_symlink(&dst)?;
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = (_tmp_guard, _staged_guard);
        cvz_core::standalone::decrypt_standalone_file(&src, &dst, &password)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

fn timestamp_slug() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[tauri::command]
pub async fn vault_export_as_zip(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    src_vault_dir: String,
    dst_zip_path: Option<String>,
) -> Result<String, String> {
    let session = state.get_session(&vault_id)?;
    let dst = match dst_zip_path.filter(|s| !s.trim().is_empty()) {
        Some(p) => resolve_io_path(&app, &p)?,
        None => {
            let base = src_vault_dir
                .trim_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("vault-export");
            registry::default_archives_root()?.join(format!("{base}-{}.zip", timestamp_slug()))
        }
    };
    path_guard::reject_symlink(&dst)?;
    let dst_out = dst.to_string_lossy().to_string();
    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        archive::export_vault_to_zip(&vault, &src_vault_dir, &dst)?;
        Ok(dst_out)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn vault_export_encrypted_zip(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    src_vault_dir: String,
    dst_path: Option<String>,
    password: String,
    suite: CipherSuite,
    kdf_profile: KdfProfile,
    custom_kdf: Option<Argon2Params>,
) -> Result<String, String> {
    let session = state.get_session(&vault_id)?;
    let password = Zeroizing::new(password);
    let dst = match dst_path.filter(|s| !s.trim().is_empty()) {
        Some(p) => resolve_io_path(&app, &p)?,
        None => {
            let base = src_vault_dir
                .trim_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("vault-export");
            registry::default_archives_root()?
                .join(format!("{base}-{}.zip.cvxenc", timestamp_slug()))
        }
    };
    path_guard::reject_symlink(&dst)?;
    let dst_out = dst.to_string_lossy().to_string();
    let params = custom_kdf.unwrap_or_else(|| Argon2Params::for_profile(kdf_profile));
    params.validate().map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        let tmp_dir = TempDir::new().map_err(|e| e.to_string())?;
        let tmp_zip = tmp_dir.path().join("bundle.zip");
        {
            let vault = session
                .read()
                .map_err(|_| "vault lock poisoned".to_string())?;
            archive::export_vault_to_zip(&vault, &src_vault_dir, &tmp_zip)?;
        }
        cvz_core::standalone::encrypt_standalone_file(&tmp_zip, &dst, &password, suite, params)
            .map_err(|e| e.to_string())?;
        Ok(dst_out)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_import_archive(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    src_archive_path: String,
    dst_vault_dir: String,
) -> Result<u64, String> {
    let session = state.get_session(&vault_id)?;
    let (src, _tmp_guard, _staged_guard) = materialize_source_for_read(&app, &src_archive_path)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = (_tmp_guard, _staged_guard);
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        archive::import_archive_into_vault(&vault, &src, &dst_vault_dir)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveImportResult {
    pub bytes_imported: u64,
    pub files_moved: u64,
    pub originals_deleted: u64,
    pub staged_only_count: u64,
}

fn is_staged_temp_copy(path: &std::path::Path) -> bool {
    path.components()
        .any(|c| c.as_os_str() == "cipherone_picked")
}

/// Move files or folders into an unlocked vault:
/// 1. Encrypt every file/folder into the vault.
/// 2. Verify each encrypted entry exists with exact matching plaintext size (`vault.stat_entry`).
/// 3. ONLY after verified encryption, securely zero-wipe (when `secure_wipe` is true) & delete originals.
#[tauri::command]
pub async fn vault_move_paths_into_vault(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
    paths: Vec<String>,
    dst_dir: String,
    secure_wipe: Option<bool>,
) -> Result<MoveImportResult, String> {
    let session = state.get_session(&vault_id)?;
    let vid = vault_id.clone();
    let wipe = secure_wipe.unwrap_or(true);
    let mut materialized = Vec::with_capacity(paths.len());
    for p in paths {
        let is_content_uri = p.trim().starts_with("content://");
        let (disk_path, tmp_guard, staged_guard) = materialize_source_for_read(&app, &p)?;
        let staged_only = is_content_uri || tmp_guard.is_some() || is_staged_temp_copy(&disk_path);
        materialized.push((disk_path, tmp_guard, staged_guard, staged_only));
    }

    tauri::async_runtime::spawn_blocking(move || {
        let vault = session
            .read()
            .map_err(|_| "vault lock poisoned".to_string())?;
        let base_dir = dst_dir.trim_end_matches('/');
        let mut bytes_imported = 0u64;
        let mut files_moved = 0u64;
        let mut originals_deleted = 0u64;
        let mut staged_only_count = 0u64;

        #[allow(clippy::too_many_arguments)]
        fn move_one(
            vault: &Vault,
            app: &AppHandle,
            vid: &str,
            disk_path: &std::path::Path,
            vault_parent: &str,
            staged_only: bool,
            wipe: bool,
            bytes_imported: &mut u64,
            files_moved: &mut u64,
            originals_deleted: &mut u64,
            staged_only_count: &mut u64,
        ) -> Result<bool, String> {
            let meta = std::fs::symlink_metadata(disk_path).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                return Ok(false);
            }
            let name = disk_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| "invalid source filename".to_string())?;
            let target_vpath = if vault_parent.is_empty() || vault_parent == "/" {
                format!("/{name}")
            } else {
                format!("{vault_parent}/{name}")
            };

            if meta.is_dir() {
                match vault.create_dir(&target_vpath) {
                    Ok(()) | Err(cvz_core::VaultError::AlreadyExists) => {}
                    Err(e) => return Err(e.to_string()),
                }
                let mut all_children_deleted = true;
                let rd = std::fs::read_dir(disk_path).map_err(|e| e.to_string())?;
                for entry in rd {
                    let entry = entry.map_err(|e| e.to_string())?;
                    let deleted = move_one(
                        vault,
                        app,
                        vid,
                        &entry.path(),
                        &target_vpath,
                        staged_only,
                        wipe,
                        bytes_imported,
                        files_moved,
                        originals_deleted,
                        staged_only_count,
                    )?;
                    if !deleted {
                        all_children_deleted = false;
                    }
                }
                if !staged_only && all_children_deleted {
                    let _ = std::fs::remove_dir(disk_path);
                    return Ok(true);
                }
                Ok(false)
            } else if meta.is_file() {
                let expected_size = meta.len();
                let mut cb = |done: u64, total: u64| {
                    let _ = app.emit(
                        "vault:transfer-progress",
                        TransferProgress {
                            vault_id: vid.to_string(),
                            operation: "move".to_string(),
                            done,
                            total,
                        },
                    );
                };
                let written = vault
                    .import_file(disk_path, &target_vpath, Some(&mut cb))
                    .map_err(|e| e.to_string())?;
                // Verify entry exists inside the vault with exact plaintext size before deleting original!
                let stat = vault
                    .stat_entry(&target_vpath)
                    .map_err(|e| format!("Verification failed before delete: {e}"))?;
                if stat.size != expected_size {
                    return Err(format!(
                        "Integrity size mismatch for '{name}' ({} != {}) — original preserved",
                        stat.size, expected_size
                    ));
                }
                *bytes_imported = bytes_imported.saturating_add(written);
                *files_moved += 1;

                if staged_only {
                    *staged_only_count += 1;
                    Ok(false)
                } else {
                    let removed = if wipe {
                        path_guard::secure_zero_unlink(disk_path);
                        !disk_path.exists()
                    } else {
                        std::fs::remove_file(disk_path).is_ok()
                    };
                    if removed {
                        *originals_deleted += 1;
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                }
            } else {
                Ok(false)
            }
        }

        for (disk_path, _tmp_guard, _staged_guard, staged_only) in materialized {
            let _ = move_one(
                &vault,
                &app,
                &vid,
                &disk_path,
                base_dir,
                staged_only,
                wipe,
                &mut bytes_imported,
                &mut files_moved,
                &mut originals_deleted,
                &mut staged_only_count,
            )?;
        }

        Ok(MoveImportResult {
            bytes_imported,
            files_moved,
            originals_deleted,
            staged_only_count,
        })
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_compress_paths_to_zip(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    src_paths: Vec<String>,
    dst_zip_path: Option<String>,
    password: Option<String>,
    volume_size_bytes: Option<u64>,
) -> Result<String, String> {
    state.touch();
    let password = password.map(Zeroizing::new);
    let dst = match dst_zip_path.filter(|s| !s.trim().is_empty()) {
        Some(p) => resolve_io_path(&app, &p)?,
        None => registry::default_archives_root()?
            .join(format!("cipherone-archive-{}.zip", timestamp_slug())),
    };
    path_guard::reject_symlink(&dst)?;
    let mut materialized = Vec::with_capacity(src_paths.len());
    for raw in src_paths {
        materialized.push(materialize_source_for_read(&app, &raw)?);
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths: Vec<PathBuf> = materialized.iter().map(|(p, _, _)| p.clone()).collect();
        let res = archive::zip_paths_to_volumes_with_password(
            &paths,
            &dst,
            password.as_deref().map(String::as_str),
            volume_size_bytes,
        );
        drop(materialized);
        let outcome = res?;
        if outcome.volume_count > 1 {
            Ok(format!(
                "{} ({} volumes created)",
                outcome.primary_path, outcome.volume_count
            ))
        } else {
            Ok(outcome.primary_path)
        }
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_compress_paths_to_7z(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    src_paths: Vec<String>,
    dst_7z_path: Option<String>,
    password: Option<String>,
    volume_size_bytes: Option<u64>,
) -> Result<String, String> {
    state.touch();
    let password = password.map(Zeroizing::new);
    let dst = match dst_7z_path.filter(|s| !s.trim().is_empty()) {
        Some(p) => resolve_io_path(&app, &p)?,
        None => registry::default_archives_root()?
            .join(format!("cipherone-archive-{}.7z", timestamp_slug())),
    };
    path_guard::reject_symlink(&dst)?;
    let mut materialized = Vec::with_capacity(src_paths.len());
    for raw in src_paths {
        materialized.push(materialize_source_for_read(&app, &raw)?);
    }
    tauri::async_runtime::spawn_blocking(move || {
        let paths: Vec<PathBuf> = materialized.iter().map(|(p, _, _)| p.clone()).collect();
        let res = archive::sevenz_paths_to_volumes_with_password(
            &paths,
            &dst,
            password.as_deref().map(String::as_str),
            volume_size_bytes,
        );
        drop(materialized);
        let outcome = res?;
        if outcome.volume_count > 1 {
            Ok(format!(
                "{} ({} volumes created)",
                outcome.primary_path, outcome.volume_count
            ))
        } else {
            Ok(outcome.primary_path)
        }
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_extract_archive(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    src_archive_path: String,
    dst_dir: Option<String>,
    password: Option<String>,
) -> Result<String, String> {
    state.touch();
    let password = password.map(Zeroizing::new);
    let (src, _tmp_guard, _staged_guard) = materialize_source_for_read(&app, &src_archive_path)?;
    let dst = match dst_dir.filter(|s| !s.trim().is_empty()) {
        Some(p) => resolve_io_path(&app, &p)?,
        None => {
            let stem = src
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("extracted");
            registry::default_exports_root()?.join(format!("{stem}-{}", timestamp_slug()))
        }
    };
    path_guard::reject_symlink(&dst)?;
    let dst_out = dst.to_string_lossy().to_string();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = (_tmp_guard, _staged_guard);
        archive::extract_archive_auto(&src, &dst, password.as_deref().map(String::as_str))?;
        Ok(dst_out)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_extract_archive_parts(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    src_archive_paths: Vec<String>,
    dst_dir: Option<String>,
    password: Option<String>,
) -> Result<String, String> {
    state.touch();
    if src_archive_paths.is_empty() {
        return Err("Select at least one archive or volume part".to_string());
    }
    let password = password.map(Zeroizing::new);
    let mut materialized = Vec::with_capacity(src_archive_paths.len());
    for raw in src_archive_paths {
        materialized.push(materialize_source_for_read(&app, &raw)?);
    }
    let first_stem = materialized[0]
        .0
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("extracted")
        .to_string();
    let dst = match dst_dir.filter(|s| !s.trim().is_empty()) {
        Some(p) => resolve_io_path(&app, &p)?,
        None => {
            registry::default_exports_root()?.join(format!("{first_stem}-{}", timestamp_slug()))
        }
    };
    path_guard::reject_symlink(&dst)?;
    let dst_out = dst.to_string_lossy().to_string();
    tauri::async_runtime::spawn_blocking(move || {
        let paths: Vec<PathBuf> = materialized.iter().map(|(p, _, _)| p.clone()).collect();
        let res =
            archive::extract_archive_parts(&paths, &dst, password.as_deref().map(String::as_str));
        drop(materialized);
        res?;
        Ok(dst_out)
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub fn vault_list_backup_profiles() -> Vec<super::backup::BackupProfileSummary> {
    super::backup::load_profiles()
        .into_iter()
        .map(|p| p.to_summary())
        .collect()
}

#[tauri::command]
pub fn vault_save_backup_profile(
    input: super::backup::BackupProfileInput,
) -> Result<super::backup::BackupProfileSummary, String> {
    super::backup::upsert_profile(input)
}

#[tauri::command]
pub fn vault_delete_backup_profile(profile_id: String) -> Result<bool, String> {
    super::backup::delete_profile(&profile_id)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn vault_run_backup_profile(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    profile_id: String,
    password: Option<String>,
    suite: Option<CipherSuite>,
    kdf_profile: Option<KdfProfile>,
    custom_kdf: Option<Argon2Params>,
) -> Result<super::backup::BackupRunResult, String> {
    state.touch();
    let profiles = super::backup::load_profiles();
    let profile = profiles
        .into_iter()
        .find(|p| p.id == profile_id)
        .ok_or_else(|| "Backup profile not found".to_string())?;

    let src_root = resolve_io_path(&app, &profile.source_folder)?;
    path_guard::reject_symlink(&src_root)?;
    let ran_at = timestamp_slug();

    match profile.mode {
        super::backup::BackupMode::VaultMirror => {
            let vid = profile
                .target_vault_id
                .clone()
                .ok_or_else(|| "Backup profile is missing target vault".to_string())?;
            let session = state.get_session(&vid)?;
            let mut manifest = profile.manifest.clone();
            let pid = profile.id.clone();
            let vdir = profile.target_vault_dir.clone();
            let pname = profile.name.clone();

            let (synced, skipped, bytes, updated_manifest) =
                tauri::async_runtime::spawn_blocking(move || {
                    let vault = session
                        .read()
                        .map_err(|_| "vault lock poisoned".to_string())?;
                    let (s, sk, b) = super::backup::run_vault_mirror_sync(
                        &pid,
                        &src_root,
                        &vault,
                        &vdir,
                        &mut manifest,
                    )?;
                    Ok::<_, String>((s, sk, b, manifest))
                })
                .await
                .map_err(|_| "background task failed".to_string())??;

            let mut all = super::backup::load_profiles();
            if let Some(p) = all.iter_mut().find(|x| x.id == profile_id) {
                p.manifest = updated_manifest;
                p.last_run_epoch_secs = Some(ran_at);
                p.last_files_synced = synced;
                p.last_files_skipped = skipped;
                p.last_bytes_synced = bytes;
                p.last_output_path = Some(p.target_vault_dir.clone());
                super::backup::save_profiles(&all)?;
            }

            Ok(super::backup::BackupRunResult {
                profile_id,
                profile_name: pname,
                mode: super::backup::BackupMode::VaultMirror,
                files_synced: synced,
                files_skipped: skipped,
                bytes_synced: bytes,
                output_path: Some(profile.target_vault_dir),
                ran_at_epoch_secs: ran_at,
            })
        }
        super::backup::BackupMode::EncryptedSnapshot => {
            let pw = Zeroizing::new(
                password
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "Password is required to encrypt snapshot".to_string())?,
            );
            let out_dir = match profile
                .snapshot_output_dir
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                Some(p) => resolve_io_path(&app, p)?,
                None => registry::default_archives_root()?,
            };
            path_guard::reject_symlink(&out_dir)?;
            let chosen_suite = suite.unwrap_or(CipherSuite::XChaCha20Poly1305);
            let chosen_kdf =
                kdf_profile.unwrap_or(if cfg!(any(target_os = "ios", target_os = "android")) {
                    KdfProfile::Mobile
                } else {
                    KdfProfile::Desktop
                });
            let params = custom_kdf.unwrap_or_else(|| Argon2Params::for_profile(chosen_kdf));
            params.validate().map_err(|e| e.to_string())?;
            let pname = profile.name.clone();
            let pname_clone = pname.clone();

            let (snap_path, bytes) = tauri::async_runtime::spawn_blocking(move || {
                super::backup::run_encrypted_snapshot(
                    &pname_clone,
                    &src_root,
                    &out_dir,
                    &pw,
                    chosen_suite,
                    params,
                )
            })
            .await
            .map_err(|_| "background task failed".to_string())??;

            let out_str = snap_path.to_string_lossy().to_string();
            let mut all = super::backup::load_profiles();
            if let Some(p) = all.iter_mut().find(|x| x.id == profile_id) {
                p.last_run_epoch_secs = Some(ran_at);
                p.last_files_synced = 1;
                p.last_files_skipped = 0;
                p.last_bytes_synced = bytes;
                p.last_output_path = Some(out_str.clone());
                super::backup::save_profiles(&all)?;
            }

            Ok(super::backup::BackupRunResult {
                profile_id,
                profile_name: pname,
                mode: super::backup::BackupMode::EncryptedSnapshot,
                files_synced: 1,
                files_skipped: 0,
                bytes_synced: bytes,
                output_path: Some(out_str),
                ran_at_epoch_secs: ran_at,
            })
        }
    }
}

#[tauri::command]
pub async fn vault_run_auto_backups_for_vault(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    vault_id: String,
) -> Result<Vec<super::backup::BackupRunResult>, String> {
    let matching: Vec<String> = super::backup::load_profiles()
        .into_iter()
        .filter(|p| {
            p.mode == super::backup::BackupMode::VaultMirror
                && p.auto_run_on_unlock
                && p.target_vault_id.as_deref() == Some(vault_id.as_str())
        })
        .map(|p| p.id)
        .collect();

    let mut results = Vec::new();
    for pid in matching {
        if let Ok(res) =
            vault_run_backup_profile(app.clone(), state.clone(), pid, None, None, None, None).await
        {
            results.push(res);
        }
    }
    Ok(results)
}

#[tauri::command]
pub async fn vault_open_cryptomator_vault(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    path: String,
    password: String,
) -> Result<cvz_core::cryptomator::CryptomatorVaultInfo, String> {
    let password = Zeroizing::new(password);
    let root = resolve_io_path(&app, &path)?;
    path_guard::reject_symlink(&root)?;
    let cm = tauri::async_runtime::spawn_blocking(move || {
        cvz_core::cryptomator::CryptomatorVault::open(&root, &password).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())??;
    let info = cm.info();
    state.set_cryptomator(cm)?;
    Ok(info)
}

#[tauri::command]
pub fn vault_close_cryptomator_vault(state: State<'_, VaultAppState>) -> bool {
    state.close_cryptomator()
}

#[tauri::command]
pub async fn vault_list_cryptomator_dir(
    state: State<'_, VaultAppState>,
    path: String,
) -> Result<Vec<VaultEntry>, String> {
    let cm = state.get_cryptomator()?;
    tauri::async_runtime::spawn_blocking(move || cm.list_dir(&path).map_err(|e| e.to_string()))
        .await
        .map_err(|_| "background task failed".to_string())?
}

#[tauri::command]
pub async fn vault_export_cryptomator_file(
    app: AppHandle,
    state: State<'_, VaultAppState>,
    src_vault_path: String,
    dst_path: String,
) -> Result<u64, String> {
    let cm = state.get_cryptomator()?;
    let dst = resolve_io_path(&app, &dst_path)?;
    path_guard::reject_symlink(&dst)?;
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    tauri::async_runtime::spawn_blocking(move || {
        cm.export_file(&src_vault_path, &dst)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "background task failed".to_string())?
}

fn guess_mime(path: &str) -> &'static str {
    let lower = path.to_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") || lower.ends_with(".json") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}
