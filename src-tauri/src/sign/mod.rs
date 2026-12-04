use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ciphersign_core::{
    create_identity, hash_reader, unlock_identity, verify_checksum_manifest, verify_file_signature,
    verify_signed_message, ChecksumMatchResult, DetachedFileSignature, EncryptedIdentityFile,
    FileDigestReport, IdentitySummary, KdfProfile, UnlockedSigningIdentity, VerifyFileResult,
    VerifyMessageResult,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::path_guard::{self, StagedFileGuard};

const SIGN_AUTOLOCK_SECS: u64 = 300; // 5 minutes idle timeout for unlocked Ed25519 seeds

#[derive(Clone)]
pub struct SignSharedState {
    unlocked: Arc<Mutex<HashMap<String, UnlockedSigningIdentity>>>,
    last_activity: Arc<Mutex<Instant>>,
}

impl Default for SignSharedState {
    fn default() -> Self {
        Self::new()
    }
}

impl SignSharedState {
    pub fn new() -> Self {
        Self {
            unlocked: Arc::new(Mutex::new(HashMap::new())),
            last_activity: Arc::new(Mutex::new(Instant::now())),
        }
    }

    pub fn touch(&self) {
        if let Ok(mut guard) = self.last_activity.lock() {
            *guard = Instant::now();
        }
    }

    pub fn idle_duration(&self) -> Duration {
        self.last_activity
            .lock()
            .map(|t| t.elapsed())
            .unwrap_or_default()
    }

    pub fn unlocked_count(&self) -> usize {
        self.unlocked.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn lock_all(&self) -> usize {
        if let Ok(mut guard) = self.unlocked.lock() {
            let count = guard.len();
            // Dropping each UnlockedSigningIdentity runs Zeroize on its 32-byte Ed25519 seed
            guard.clear();
            count
        } else {
            0
        }
    }
}

/// Spawns a background idle auto-lock task that zeroizes unlocked Ed25519 signing seeds
/// after 5 minutes of inactivity and notifies the frontend via `sign:auto-locked`.
pub fn spawn_sign_autolock_task(app: AppHandle, state: SignSharedState) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            interval.tick().await;
            if state.unlocked_count() > 0
                && state.idle_duration() >= Duration::from_secs(SIGN_AUTOLOCK_SECS)
            {
                let locked = state.lock_all();
                if locked > 0 {
                    let _ = app.emit("sign:auto-locked", locked);
                }
            }
        }
    });
}

#[derive(Debug, Clone, Serialize)]
pub struct SignedFileOutput {
    pub sig_path: String,
    pub signature: DetachedFileSignature,
}

fn resolve_io_path(app: &AppHandle, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("File path cannot be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("Path contains invalid NUL byte".to_string());
    }
    if trimmed.starts_with("file://") {
        let url = tauri::Url::parse(trimmed).map_err(|e| format!("Invalid file URI: {e}"))?;
        let pb = url
            .to_file_path()
            .map_err(|_| "Unsupported file:// URI".to_string())?;
        path_guard::validate_user_io_path(app, &pb)?;
        return Ok(pb);
    }
    let pb = PathBuf::from(trimmed);
    path_guard::validate_user_io_path(app, &pb)?;
    Ok(pb)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    path_guard::reject_symlink(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create parent folder: {e}"))?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("csign"),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let mut f = File::create(&tmp_path).map_err(|e| format!("Failed to create temp file: {e}"))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to write file atomically: {e}")
    })?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to commit atomic file: {e}")
    })
}

fn identities_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let base = app
        .path()
        .app_local_data_dir()
        .or_else(|_| app.path().app_data_dir())
        .map_err(|e| format!("Failed to resolve app data dir: {e}"))?;
    let dir = base.join("ciphersign").join("identities");
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create identities dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn default_signatures_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = if cfg!(target_os = "ios") {
        app.path()
            .document_dir()
            .map(|d| d.join("CipherSign"))
            .or_else(|_| {
                app.path()
                    .app_local_data_dir()
                    .map(|d| d.join("ciphersign"))
            })
            .map_err(|e| format!("Failed to resolve CipherSign output dir: {e}"))?
    } else {
        app.path()
            .document_dir()
            .map(|d| d.join("CipherSign"))
            .or_else(|_| {
                app.path()
                    .app_local_data_dir()
                    .map(|d| d.join("ciphersign"))
            })
            .map_err(|e| format!("Failed to resolve CipherSign output dir: {e}"))?
    };
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create CipherSign dir: {e}"))?;
    Ok(dir)
}

fn identity_file_path(app: &AppHandle, id: &str) -> Result<PathBuf, String> {
    let parsed = Uuid::parse_str(id.trim()).map_err(|_| "Invalid identity UUID".to_string())?;
    Ok(identities_dir(app)?.join(format!("{parsed}.csignkey")))
}

fn open_source_reader(
    app: &AppHandle,
    raw: &str,
) -> Result<(Box<dyn Read>, String, StagedFileGuard), String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("content://") {
        use tauri_plugin_fs::FsExt;
        let url = tauri::Url::parse(trimmed).map_err(|e| format!("Invalid content URI: {e}"))?;
        let file = app
            .fs()
            .open(
                tauri_plugin_fs::FilePath::Url(url),
                tauri_plugin_fs::OpenOptions::new().read(true).to_owned(),
            )
            .map_err(|e| format!("Failed to open content URI: {e}"))?;
        let name = trimmed
            .rsplit(['/', '%'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("file")
            .to_string();
        return Ok((Box::new(file), name, StagedFileGuard::none()));
    }
    let pb = resolve_io_path(app, trimmed)?;
    path_guard::reject_symlink(&pb)?;
    let name = pb
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();
    let file = File::open(&pb).map_err(|e| format!("Failed to open file: {e}"))?;
    let guard = StagedFileGuard::for_path(&pb);
    Ok((Box::new(file), name, guard))
}

#[tauri::command]
pub fn sign_default_output_dir(app: AppHandle) -> Result<String, String> {
    Ok(default_signatures_dir(&app)?.to_string_lossy().to_string())
}

#[tauri::command]
pub fn sign_list_identities(
    app: AppHandle,
    state: State<'_, SignSharedState>,
) -> Result<Vec<IdentitySummary>, String> {
    let dir = identities_dir(&app)?;
    let unlocked_guard = state
        .unlocked
        .lock()
        .map_err(|_| "Sign state lock poisoned".to_string())?;

    let mut out = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|e| format!("Failed to list identities: {e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("csignkey") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<EncryptedIdentityFile>(&raw) {
                let post_quantum = parsed.version >= 2 && parsed.pq_public_key_b64.is_some();
                out.push(IdentitySummary {
                    unlocked: unlocked_guard.contains_key(&parsed.id),
                    id: parsed.id,
                    label: parsed.label,
                    created_utc: parsed.created_utc,
                    algorithm: parsed.algorithm,
                    post_quantum,
                    public_key_b64: parsed.public_key_b64,
                    pq_public_key_b64: parsed.pq_public_key_b64,
                    fingerprint: parsed.fingerprint,
                });
            }
        }
    }
    out.sort_by(|a, b| b.created_utc.cmp(&a.created_utc));
    Ok(out)
}

#[tauri::command]
pub fn sign_create_identity(
    app: AppHandle,
    state: State<'_, SignSharedState>,
    label: String,
    passphrase: String,
    profile: Option<KdfProfile>,
) -> Result<IdentitySummary, String> {
    let passphrase = Zeroizing::new(passphrase);
    let kdf_profile = profile.unwrap_or(if cfg!(any(target_os = "ios", target_os = "android")) {
        KdfProfile::Mobile
    } else {
        KdfProfile::Desktop
    });

    let (enc_file, unlocked) =
        create_identity(&label, &passphrase, kdf_profile).map_err(|e| e.to_string())?;
    let path = identity_file_path(&app, &enc_file.id)?;
    let serialized =
        serde_json::to_vec_pretty(&enc_file).map_err(|e| format!("Serialize error: {e}"))?;
    write_atomic(&path, &serialized)?;

    let summary = unlocked.summary();
    let mut guard = state
        .unlocked
        .lock()
        .map_err(|_| "Sign state lock poisoned".to_string())?;
    guard.insert(unlocked.id.clone(), unlocked);
    state.touch();
    Ok(summary)
}

#[tauri::command]
pub fn sign_unlock_identity(
    app: AppHandle,
    state: State<'_, SignSharedState>,
    id: String,
    passphrase: String,
) -> Result<IdentitySummary, String> {
    let passphrase = Zeroizing::new(passphrase);
    let path = identity_file_path(&app, &id)?;
    let raw = fs::read_to_string(&path).map_err(|_| "Identity key file not found".to_string())?;
    let enc: EncryptedIdentityFile =
        serde_json::from_str(&raw).map_err(|_| "Corrupted identity key file".to_string())?;
    let unlocked = unlock_identity(&enc, &passphrase).map_err(|e| e.to_string())?;
    let summary = unlocked.summary();
    let mut guard = state
        .unlocked
        .lock()
        .map_err(|_| "Sign state lock poisoned".to_string())?;
    guard.insert(unlocked.id.clone(), unlocked);
    state.touch();
    Ok(summary)
}

#[tauri::command]
pub fn sign_lock_identity(state: State<'_, SignSharedState>, id: String) -> Result<bool, String> {
    let mut guard = state
        .unlocked
        .lock()
        .map_err(|_| "Sign state lock poisoned".to_string())?;
    Ok(guard.remove(id.trim()).is_some())
}

#[tauri::command]
pub fn sign_lock_all(state: State<'_, SignSharedState>) -> usize {
    state.lock_all()
}

#[tauri::command]
pub fn sign_delete_identity(
    app: AppHandle,
    state: State<'_, SignSharedState>,
    id: String,
) -> Result<bool, String> {
    let path = identity_file_path(&app, &id)?;
    if let Ok(mut guard) = state.unlocked.lock() {
        guard.remove(id.trim());
    }
    if path.exists() {
        path_guard::secure_zero_unlink(&path);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
pub fn sign_message(
    state: State<'_, SignSharedState>,
    identity_id: String,
    message: String,
) -> Result<String, String> {
    state.touch();
    let guard = state
        .unlocked
        .lock()
        .map_err(|_| "Sign state lock poisoned".to_string())?;
    let id = guard
        .get(identity_id.trim())
        .ok_or_else(|| "Identity is locked — unlock it first to sign.".to_string())?;
    Ok(id.sign_message(&message))
}

#[tauri::command]
pub fn sign_verify_message(
    armored: String,
    expected_pubkey_b64: Option<String>,
) -> Result<VerifyMessageResult, String> {
    verify_signed_message(&armored, expected_pubkey_b64.as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn sign_hash_file(app: AppHandle, path: String) -> Result<FileDigestReport, String> {
    let (reader, _, _staged_guard) = open_source_reader(&app, &path)?;
    hash_reader(reader).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn sign_file(
    app: AppHandle,
    state: State<'_, SignSharedState>,
    identity_id: String,
    file_path: String,
    output_sig_path: Option<String>,
) -> Result<SignedFileOutput, String> {
    state.touch();
    let (reader, file_name, _staged_guard) = open_source_reader(&app, &file_path)?;
    let report = hash_reader(reader).map_err(|e| e.to_string())?;

    let signature = {
        let guard = state
            .unlocked
            .lock()
            .map_err(|_| "Sign state lock poisoned".to_string())?;
        let id = guard
            .get(identity_id.trim())
            .ok_or_else(|| "Identity is locked — unlock it first to sign.".to_string())?;
        id.sign_file_digest(
            &file_name,
            report.file_size,
            &report.sha256_hex,
            &report.blake3_hex,
        )
        .map_err(|e| e.to_string())?
    };

    let dst = match output_sig_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => resolve_io_path(&app, custom)?,
        None => default_signatures_dir(&app)?.join(format!("{file_name}.csig")),
    };

    let bytes = serde_json::to_vec_pretty(&signature)
        .map_err(|e| format!("Failed to serialize signature: {e}"))?;
    write_atomic(&dst, &bytes)?;

    Ok(SignedFileOutput {
        sig_path: dst.to_string_lossy().to_string(),
        signature,
    })
}

#[tauri::command]
pub fn sign_verify_file(
    app: AppHandle,
    file_path: String,
    sig_path: String,
    expected_pubkey_b64: Option<String>,
) -> Result<VerifyFileResult, String> {
    let (sig_reader, _, _sig_guard) = open_source_reader(&app, &sig_path)?;
    let mut sig_raw = String::new();
    sig_reader
        .take(256 * 1024)
        .read_to_string(&mut sig_raw)
        .map_err(|e| format!("Failed to read .csig file: {e}"))?;
    let sig: DetachedFileSignature = serde_json::from_str(&sig_raw)
        .map_err(|_| "Invalid .csig detached signature file".to_string())?;

    let (file_reader, _, _file_guard) = open_source_reader(&app, &file_path)?;
    let report = hash_reader(file_reader).map_err(|e| e.to_string())?;

    verify_file_signature(
        &sig,
        report.file_size,
        &report.sha256_hex,
        &report.blake3_hex,
        expected_pubkey_b64.as_deref(),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn sign_verify_checksums(
    app: AppHandle,
    file_path: String,
    manifest_text: String,
) -> Result<ChecksumMatchResult, String> {
    let (reader, file_name, _staged_guard) = open_source_reader(&app, &file_path)?;
    let report = hash_reader(reader).map_err(|e| e.to_string())?;
    Ok(verify_checksum_manifest(
        &manifest_text,
        &file_name,
        &report.sha256_hex,
    ))
}
