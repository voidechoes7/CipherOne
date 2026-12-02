use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use chrono::Utc;
use cipherkeys_core::{
    build_otpauth_uri, decrypt_vault, encrypt_vault, encrypt_vault_with_dek,
    export_aegis_encrypted_json, generate_live_code, import_aegis_json, import_twofas_json,
    is_aegis_json, is_ckeys_vault, normalize_and_validate_base32, parse_otp_text_batch,
    reencrypt_payload_with_dek, verify_backup_bytes, BackupVerificationReport, EncryptedVaultFile,
    KdfProfile, OtpAlgorithm, OtpEntry, OtpType, ParsedOtpAccount, VaultPayload,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::path_guard::{self, StagedFileGuard};

const DEFAULT_AUTOLOCK_SECS: u64 = 180;
const MAX_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB guard

struct UnlockedKeysSession {
    path: PathBuf,
    envelope: EncryptedVaultFile,
    dek: Zeroizing<[u8; 32]>,
    payload: VaultPayload,
}

#[derive(Clone)]
pub struct KeysSharedState {
    session: Arc<Mutex<Option<UnlockedKeysSession>>>,
    last_activity: Arc<Mutex<Instant>>,
    autolock_secs: Arc<Mutex<u64>>,
}

impl Default for KeysSharedState {
    fn default() -> Self {
        Self::new()
    }
}

impl KeysSharedState {
    pub fn new() -> Self {
        Self {
            session: Arc::new(Mutex::new(None)),
            last_activity: Arc::new(Mutex::new(Instant::now())),
            autolock_secs: Arc::new(Mutex::new(DEFAULT_AUTOLOCK_SECS)),
        }
    }

    pub fn touch(&self) {
        if let Ok(mut g) = self.last_activity.lock() {
            *g = Instant::now();
        }
    }

    pub fn idle_duration(&self) -> Duration {
        self.last_activity
            .lock()
            .map(|t| t.elapsed())
            .unwrap_or_default()
    }

    pub fn autolock_secs(&self) -> u64 {
        self.autolock_secs
            .lock()
            .map(|v| *v)
            .unwrap_or(DEFAULT_AUTOLOCK_SECS)
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn lock_and_zeroize(&self) -> bool {
        if let Ok(mut g) = self.session.lock() {
            // Dropping UnlockedKeysSession zeroizes DEK and every OtpEntry secret & note in RAM.
            g.take().is_some()
        } else {
            false
        }
    }
}

pub fn spawn_keys_autolock_task(app: AppHandle, state: KeysSharedState) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            interval.tick().await;
            let timeout = state.autolock_secs();
            if timeout > 0
                && state.is_unlocked()
                && state.idle_duration() >= Duration::from_secs(timeout)
            {
                if state.lock_and_zeroize() {
                    let _ = app.emit("keys:auto-locked", true);
                }
            }
        }
    });
}

fn default_vault_dir(app: &AppHandle) -> PathBuf {
    app.path()
        .app_local_data_dir()
        .or_else(|_| app.path().app_data_dir())
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("cipherkeys")
}

fn default_export_dir(app: &AppHandle) -> PathBuf {
    if cfg!(target_os = "ios") {
        app.path()
            .document_dir()
            .map(|d| d.join("CipherKeys"))
            .unwrap_or_else(|_| default_vault_dir(app).join("exports"))
    } else if cfg!(target_os = "android") {
        app.path()
            .download_dir()
            .or_else(|_| app.path().document_dir())
            .map(|d| d.join("CipherKeys"))
            .unwrap_or_else(|_| default_vault_dir(app).join("exports"))
    } else {
        dirs::document_dir()
            .or_else(dirs::download_dir)
            .map(|d| d.join("CipherKeys"))
            .unwrap_or_else(|| default_vault_dir(app).join("exports"))
    }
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
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed to create directory: {e}"))?;
        }
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4()));
    path_guard::reject_symlink(&tmp_path)?;

    let write_res = (|| -> Result<(), String> {
        let mut f =
            File::create(&tmp_path).map_err(|e| format!("Failed to create temp file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("Failed to write temp file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("Failed to sync temp file: {e}"))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to finalize atomic write: {err}"));
    }
    Ok(())
}

fn decode_device_pepper(pepper_b64: Option<String>) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match pepper_b64 {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .map_err(|_| "Invalid hardware device key encoding".to_string())?;
            if bytes.len() < 16 {
                return Err("Hardware device key is too short".to_string());
            }
            Ok(Some(Zeroizing::new(bytes)))
        }
    }
}

fn persist_session(session: &mut UnlockedKeysSession) -> Result<(), String> {
    let next_env = reencrypt_payload_with_dek(&session.envelope, &*session.dek, &session.payload)
        .map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec_pretty(&next_env)
        .map_err(|_| "Failed to serialize encrypted vault".to_string())?;
    write_atomic(&session.path, &bytes)?;
    session.envelope = next_env;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct KeysVaultStatus {
    pub unlocked: bool,
    pub vault_exists: bool,
    pub vault_path: String,
    pub vault_name: Option<String>,
    pub device_bound: bool,
    pub kdf_summary: Option<String>,
    pub entry_count: usize,
    pub travel_count: usize,
    pub clock_offset_secs: i64,
    pub autolock_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveOtpEntryView {
    pub id: String,
    pub issuer: String,
    pub account: String,
    pub otp_type: OtpType,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
    pub group: String,
    pub note: String,
    pub travel: bool,
    pub favorite: bool,
    pub color: Option<String>,
    pub code: String,
    pub next_code: Option<String>,
    pub remaining_secs: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertOtpEntryInput {
    pub id: Option<String>,
    pub issuer: String,
    pub account: String,
    pub secret: Option<String>,
    pub otp_type: OtpType,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
    pub group: String,
    pub note: String,
    pub travel: bool,
    pub favorite: bool,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub imported: usize,
    pub skipped: usize,
    pub source_format: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportSummary {
    pub path: String,
    pub file_name: String,
    pub entry_count: usize,
    pub travel_only: bool,
    pub format: String,
    /// Pure ciphertext JSON envelope (never plaintext) so Android/iOS can save via native SAF/share without storage permissions.
    pub encrypted_content: String,
}

#[tauri::command]
pub fn keys_default_vault_path(app: AppHandle) -> Result<String, String> {
    let dir = default_vault_dir(&app);
    let _ = fs::create_dir_all(&dir);
    Ok(dir
        .join("CipherKeys_Vault.ckeys")
        .to_string_lossy()
        .into_owned())
}

#[tauri::command]
pub fn keys_default_export_dir(app: AppHandle) -> Result<String, String> {
    let dir = default_export_dir(&app);
    let _ = fs::create_dir_all(&dir);
    Ok(dir.to_string_lossy().into_owned())
}

#[tauri::command]
pub fn keys_vault_status(
    app: AppHandle,
    state: State<'_, KeysSharedState>,
    path: Option<String>,
) -> Result<KeysVaultStatus, String> {
    let target = match path {
        Some(p) if !p.trim().is_empty() => resolve_io_path(&app, &p)?,
        _ => default_vault_dir(&app).join("CipherKeys_Vault.ckeys"),
    };

    let guard = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    if let Some(sess) = guard.as_ref() {
        let travel_count = sess.payload.entries.iter().filter(|e| e.travel).count();
        return Ok(KeysVaultStatus {
            unlocked: true,
            vault_exists: true,
            vault_path: sess.path.to_string_lossy().into_owned(),
            vault_name: Some(sess.payload.name.clone()),
            device_bound: sess.envelope.device_bound,
            kdf_summary: Some(format!(
                "Argon2id ({} MiB · t={} · p={})",
                sess.envelope.kdf.m_cost_kib / 1024,
                sess.envelope.kdf.t_cost,
                sess.envelope.kdf.p_cost
            )),
            entry_count: sess.payload.entries.len(),
            travel_count,
            clock_offset_secs: sess.payload.clock_offset_secs,
            autolock_secs: state.autolock_secs(),
        });
    }

    let exists = target.exists();
    let mut device_bound = false;
    let mut kdf_summary = None;
    if exists {
        if let Ok(raw) = fs::read(&target) {
            if let Ok(env) = serde_json::from_slice::<EncryptedVaultFile>(&raw) {
                device_bound = env.device_bound;
                kdf_summary = Some(format!(
                    "Argon2id ({} MiB · t={} · p={})",
                    env.kdf.m_cost_kib / 1024,
                    env.kdf.t_cost,
                    env.kdf.p_cost
                ));
            }
        }
    }

    Ok(KeysVaultStatus {
        unlocked: false,
        vault_exists: exists,
        vault_path: target.to_string_lossy().into_owned(),
        vault_name: None,
        device_bound,
        kdf_summary,
        entry_count: 0,
        travel_count: 0,
        clock_offset_secs: 0,
        autolock_secs: state.autolock_secs(),
    })
}

#[tauri::command]
pub async fn keys_create_vault(
    app: AppHandle,
    state: State<'_, KeysSharedState>,
    path: Option<String>,
    name: String,
    passphrase: String,
    profile: Option<KdfProfile>,
    device_pepper_b64: Option<String>,
) -> Result<KeysVaultStatus, String> {
    let target = match path {
        Some(p) if !p.trim().is_empty() => resolve_io_path(&app, &p)?,
        _ => default_vault_dir(&app).join("CipherKeys_Vault.ckeys"),
    };
    let pepper = decode_device_pepper(device_pepper_b64)?;
    let vault_name = if name.trim().is_empty() {
        "CipherKeys Vault".to_string()
    } else {
        name.trim().to_string()
    };

    let payload = VaultPayload::new(vault_name);
    let kdf_profile = profile.unwrap_or(KdfProfile::Standard);
    let target_clone = target.clone();
    let payload_clone = payload.clone();

    let (envelope, dek) = tauri::async_runtime::spawn_blocking(move || {
        let (envelope, dek) = encrypt_vault_with_dek(
            &payload_clone,
            &passphrase,
            kdf_profile,
            pepper.as_ref().map(|v| v.as_slice()),
        )
        .map_err(|e| e.to_string())?;
        let bytes = serde_json::to_vec_pretty(&envelope)
            .map_err(|_| "Failed to serialize new vault".to_string())?;
        write_atomic(&target_clone, &bytes)?;
        Ok::<_, String>((envelope, dek))
    })
    .await
    .map_err(|e| format!("Vault creation task failed: {e}"))??;

    {
        let mut g = state
            .session
            .lock()
            .map_err(|_| "State lock poisoned".to_string())?;
        *g = Some(UnlockedKeysSession {
            path: target.clone(),
            envelope,
            dek,
            payload,
        });
    }
    state.touch();
    keys_vault_status(app, state, Some(target.to_string_lossy().into_owned()))
}

#[tauri::command]
pub async fn keys_unlock_vault(
    app: AppHandle,
    state: State<'_, KeysSharedState>,
    path: Option<String>,
    passphrase: String,
    device_pepper_b64: Option<String>,
) -> Result<KeysVaultStatus, String> {
    let target = match path {
        Some(p) if !p.trim().is_empty() => resolve_io_path(&app, &p)?,
        _ => default_vault_dir(&app).join("CipherKeys_Vault.ckeys"),
    };
    let pepper = decode_device_pepper(device_pepper_b64)?;
    let target_clone = target.clone();

    let (envelope, payload, dek) = tauri::async_runtime::spawn_blocking(move || {
        let _guard = StagedFileGuard::for_path(&target_clone);
        path_guard::reject_symlink(&target_clone)?;

        let meta = fs::metadata(&target_clone).map_err(|_| "Vault file not found".to_string())?;
        if meta.len() > MAX_IMPORT_FILE_BYTES {
            return Err("Vault file exceeds maximum allowed size".to_string());
        }
        let raw = fs::read(&target_clone).map_err(|e| format!("Failed to read vault: {e}"))?;
        let envelope: EncryptedVaultFile =
            serde_json::from_slice(&raw).map_err(|_| "Invalid .ckeys vault format".to_string())?;

        let (payload, dek) = decrypt_vault(
            &envelope,
            &passphrase,
            pepper.as_ref().map(|v| v.as_slice()),
        )
        .map_err(|e| e.to_string())?;
        Ok::<_, String>((envelope, payload, dek))
    })
    .await
    .map_err(|e| format!("Vault unlock task failed: {e}"))??;

    {
        let mut g = state
            .session
            .lock()
            .map_err(|_| "State lock poisoned".to_string())?;
        *g = Some(UnlockedKeysSession {
            path: target.clone(),
            envelope,
            dek,
            payload,
        });
    }
    state.touch();
    keys_vault_status(app, state, Some(target.to_string_lossy().into_owned()))
}

#[tauri::command]
pub fn keys_lock_vault(state: State<'_, KeysSharedState>) -> bool {
    state.lock_and_zeroize()
}

#[tauri::command]
pub fn keys_set_autolock_secs(state: State<'_, KeysSharedState>, secs: u64) -> Result<u64, String> {
    let clamped = secs.min(3600);
    let mut g = state
        .autolock_secs
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    *g = clamped;
    state.touch();
    Ok(clamped)
}

#[tauri::command]
pub fn keys_set_clock_offset(
    state: State<'_, KeysSharedState>,
    offset_secs: i64,
) -> Result<i64, String> {
    let clamped = offset_secs.clamp(-300, 300);
    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    sess.payload.clock_offset_secs = clamped;
    persist_session(sess)?;
    state.touch();
    Ok(clamped)
}

#[tauri::command]
pub fn keys_change_passphrase(
    state: State<'_, KeysSharedState>,
    current_passphrase: String,
    new_passphrase: String,
    profile: Option<KdfProfile>,
    current_pepper_b64: Option<String>,
    new_pepper_b64: Option<String>,
) -> Result<(), String> {
    let cur_pepper = decode_device_pepper(current_pepper_b64)?;
    let next_pepper = decode_device_pepper(new_pepper_b64)?;

    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;

    // Verify current passphrase against on-disk envelope before rotating credentials
    let _ = decrypt_vault(
        &sess.envelope,
        &current_passphrase,
        cur_pepper.as_ref().map(|v| v.as_slice()),
    )
    .map_err(|e| e.to_string())?;

    let next_profile = profile.unwrap_or(KdfProfile::Standard);
    let next_env = encrypt_vault(
        &sess.payload,
        &new_passphrase,
        next_profile,
        next_pepper.as_ref().map(|v| v.as_slice()),
    )
    .map_err(|e| e.to_string())?;

    let (_, next_dek) = decrypt_vault(
        &next_env,
        &new_passphrase,
        next_pepper.as_ref().map(|v| v.as_slice()),
    )
    .map_err(|e| e.to_string())?;

    let bytes = serde_json::to_vec_pretty(&next_env)
        .map_err(|_| "Failed to serialize rotated vault".to_string())?;
    write_atomic(&sess.path, &bytes)?;
    sess.envelope = next_env;
    sess.dek = next_dek;
    state.touch();
    Ok(())
}

#[tauri::command]
pub fn keys_list_codes(
    state: State<'_, KeysSharedState>,
    travel_only: Option<bool>,
    search: Option<String>,
) -> Result<Vec<LiveOtpEntryView>, String> {
    let g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_ref().ok_or("CipherKeys vault is locked".to_string())?;

    let now = Utc::now().timestamp() + sess.payload.clock_offset_secs;
    let only_travel = travel_only.unwrap_or(false);
    let q = search.unwrap_or_default().trim().to_lowercase();

    let mut views = Vec::new();
    for e in &sess.payload.entries {
        if only_travel && !e.travel {
            continue;
        }
        if !q.is_empty() {
            let hay = format!("{} {} {} {}", e.issuer, e.account, e.group, e.note).to_lowercase();
            if !hay.contains(&q) {
                continue;
            }
        }
        let live = generate_live_code(
            e.secret.as_str(),
            e.otp_type,
            e.algorithm,
            e.digits,
            e.period,
            e.counter,
            now,
        )
        .map_err(|err| err.to_string())?;

        views.push(LiveOtpEntryView {
            id: e.id.clone(),
            issuer: e.issuer.clone(),
            account: e.account.clone(),
            otp_type: e.otp_type,
            algorithm: e.algorithm,
            digits: e.digits,
            period: e.period,
            counter: e.counter,
            group: e.group.clone(),
            note: e.note.clone(),
            travel: e.travel,
            favorite: e.favorite,
            color: e.color.clone(),
            code: live.code,
            next_code: live.next_code,
            remaining_secs: live.remaining_secs,
        });
    }

    views.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| b.travel.cmp(&a.travel))
            .then_with(|| a.issuer.to_lowercase().cmp(&b.issuer.to_lowercase()))
    });

    Ok(views)
}

#[tauri::command]
pub fn keys_upsert_entry(
    state: State<'_, KeysSharedState>,
    input: UpsertOtpEntryInput,
) -> Result<String, String> {
    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let now = Utc::now().to_rfc3339();

    let digits = if input.otp_type == OtpType::Steam {
        5
    } else {
        input.digits.clamp(6, 8)
    };
    let period = if input.otp_type == OtpType::Hotp {
        30
    } else {
        input.period.clamp(5, 300)
    };

    if let Some(existing_id) = input.id.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Some(entry) = sess
            .payload
            .entries
            .iter_mut()
            .find(|e| e.id == existing_id)
        {
            if let Some(raw_sec) = input.secret.as_deref().filter(|s| !s.trim().is_empty()) {
                entry.secret = normalize_and_validate_base32(raw_sec).map_err(|e| e.to_string())?;
            }
            entry.issuer = input.issuer.trim().to_string();
            entry.account = input.account.trim().to_string();
            entry.otp_type = input.otp_type;
            entry.algorithm = input.algorithm;
            entry.digits = digits;
            entry.period = period;
            entry.counter = input.counter;
            entry.group = input.group.trim().to_string();
            entry.note = input.note.trim().to_string();
            entry.travel = input.travel;
            entry.favorite = input.favorite;
            entry.color = input.color;
            entry.updated_at = now;
            let id = entry.id.clone();
            persist_session(sess)?;
            state.touch();
            return Ok(id);
        }
    }

    let raw_secret = input
        .secret
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or("Base32 secret is required".to_string())?;
    let secret = normalize_and_validate_base32(raw_secret).map_err(|e| e.to_string())?;
    let id = Uuid::new_v4().to_string();

    sess.payload.entries.push(OtpEntry {
        id: id.clone(),
        issuer: if input.issuer.trim().is_empty() {
            input.account.trim().to_string()
        } else {
            input.issuer.trim().to_string()
        },
        account: input.account.trim().to_string(),
        secret,
        otp_type: input.otp_type,
        algorithm: input.algorithm,
        digits,
        period,
        counter: input.counter,
        group: input.group.trim().to_string(),
        note: input.note.trim().to_string(),
        travel: input.travel,
        favorite: input.favorite,
        color: input.color,
        created_at: now.clone(),
        updated_at: now,
    });

    persist_session(sess)?;
    state.touch();
    Ok(id)
}

#[tauri::command]
pub fn keys_delete_entry(state: State<'_, KeysSharedState>, id: String) -> Result<(), String> {
    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let before = sess.payload.entries.len();
    sess.payload.entries.retain(|e| e.id != id);
    if sess.payload.entries.len() == before {
        return Err("Entry not found".to_string());
    }
    persist_session(sess)?;
    state.touch();
    Ok(())
}

#[tauri::command]
pub fn keys_toggle_travel(state: State<'_, KeysSharedState>, id: String) -> Result<bool, String> {
    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let entry = sess
        .payload
        .entries
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or("Entry not found".to_string())?;
    entry.travel = !entry.travel;
    entry.updated_at = Utc::now().to_rfc3339();
    let next = entry.travel;
    persist_session(sess)?;
    state.touch();
    Ok(next)
}

#[tauri::command]
pub fn keys_toggle_favorite(state: State<'_, KeysSharedState>, id: String) -> Result<bool, String> {
    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let entry = sess
        .payload
        .entries
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or("Entry not found".to_string())?;
    entry.favorite = !entry.favorite;
    entry.updated_at = Utc::now().to_rfc3339();
    let next = entry.favorite;
    persist_session(sess)?;
    state.touch();
    Ok(next)
}

#[tauri::command]
pub fn keys_increment_hotp(
    state: State<'_, KeysSharedState>,
    id: String,
) -> Result<String, String> {
    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let entry = sess
        .payload
        .entries
        .iter_mut()
        .find(|e| e.id == id)
        .ok_or("Entry not found".to_string())?;
    if entry.otp_type != OtpType::Hotp {
        return Err("Counter increment is only valid for HOTP entries".to_string());
    }
    entry.counter = entry.counter.saturating_add(1);
    entry.updated_at = Utc::now().to_rfc3339();
    let live = generate_live_code(
        entry.secret.as_str(),
        entry.otp_type,
        entry.algorithm,
        entry.digits,
        entry.period,
        entry.counter,
        0,
    )
    .map_err(|e| e.to_string())?;
    persist_session(sess)?;
    state.touch();
    Ok(live.code)
}

#[tauri::command]
pub fn keys_reveal_otpauth_uri(
    state: State<'_, KeysSharedState>,
    id: String,
) -> Result<String, String> {
    let g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_ref().ok_or("CipherKeys vault is locked".to_string())?;
    let entry = sess
        .payload
        .entries
        .iter()
        .find(|e| e.id == id)
        .ok_or("Entry not found".to_string())?;
    let parsed = ParsedOtpAccount {
        issuer: entry.issuer.clone(),
        account: entry.account.clone(),
        secret: entry.secret.clone(),
        otp_type: entry.otp_type,
        algorithm: entry.algorithm,
        digits: entry.digits,
        period: entry.period,
        counter: entry.counter,
    };
    state.touch();
    Ok(build_otpauth_uri(&parsed).to_string())
}

fn merge_accounts(
    payload: &mut VaultPayload,
    incoming: Vec<(ParsedOtpAccount, String, String, bool, bool)>,
) -> (usize, usize) {
    let now = Utc::now().to_rfc3339();
    let mut imported = 0usize;
    let mut skipped = 0usize;

    for (acc, group, note, favorite, travel) in incoming {
        let duplicate = payload.entries.iter().any(|e| {
            e.secret.as_str() == acc.secret.as_str()
                && e.issuer.eq_ignore_ascii_case(&acc.issuer)
                && e.account.eq_ignore_ascii_case(&acc.account)
        });
        if duplicate {
            skipped += 1;
            continue;
        }
        payload.entries.push(OtpEntry {
            id: Uuid::new_v4().to_string(),
            issuer: acc.issuer,
            account: acc.account,
            secret: acc.secret,
            otp_type: acc.otp_type,
            algorithm: acc.algorithm,
            digits: acc.digits,
            period: acc.period,
            counter: acc.counter,
            group,
            note,
            travel,
            favorite,
            color: None,
            created_at: now.clone(),
            updated_at: now.clone(),
        });
        imported += 1;
    }

    (imported, skipped)
}

#[tauri::command]
pub fn keys_import_uri_text(
    state: State<'_, KeysSharedState>,
    text: String,
    mark_travel: Option<bool>,
) -> Result<ImportSummary, String> {
    let accounts = parse_otp_text_batch(&text).map_err(|e| e.to_string())?;
    let is_travel = mark_travel.unwrap_or(false);
    let source_format = if text.contains("otpauth-migration://") {
        "Google Authenticator Migration QR".to_string()
    } else {
        "otpauth:// URI".to_string()
    };

    let incoming: Vec<_> = accounts
        .into_iter()
        .map(|a| (a, String::new(), String::new(), false, is_travel))
        .collect();

    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let (imported, skipped) = merge_accounts(&mut sess.payload, incoming);
    if imported > 0 {
        persist_session(sess)?;
    }
    state.touch();
    Ok(ImportSummary {
        imported,
        skipped,
        source_format,
    })
}

type ImportedAccountTuple = (ParsedOtpAccount, String, String, bool, bool);

fn parse_import_raw_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
    device_pepper: Option<&[u8]>,
    default_travel: bool,
) -> Result<(Vec<ImportedAccountTuple>, String), String> {
    if is_ckeys_vault(raw) {
        let env: EncryptedVaultFile =
            serde_json::from_slice(raw).map_err(|_| "Malformed .ckeys file".to_string())?;
        let pass = passphrase
            .filter(|s| !s.is_empty())
            .ok_or("Passphrase required to decrypt .ckeys backup".to_string())?;
        let (dec, _) = decrypt_vault(&env, pass, device_pepper).map_err(|e| e.to_string())?;
        let list = dec
            .entries
            .iter()
            .map(|e| {
                (
                    ParsedOtpAccount {
                        issuer: e.issuer.clone(),
                        account: e.account.clone(),
                        secret: e.secret.clone(),
                        otp_type: e.otp_type,
                        algorithm: e.algorithm,
                        digits: e.digits,
                        period: e.period,
                        counter: e.counter,
                    },
                    e.group.clone(),
                    e.note.clone(),
                    e.favorite,
                    e.travel || default_travel,
                )
            })
            .collect();
        Ok((list, "CipherKeys Encrypted Vault (.ckeys)".to_string()))
    } else if is_aegis_json(raw) {
        let accounts = import_aegis_json(raw, passphrase).map_err(|e| e.to_string())?;
        let list = accounts
            .into_iter()
            .map(|(acc, group, note, fav)| {
                let is_tr = default_travel || group.eq_ignore_ascii_case("Travel");
                (acc, group, note, fav, is_tr)
            })
            .collect();
        Ok((list, "Aegis Vault JSON".to_string()))
    } else if let Ok(twofas) = import_twofas_json(raw) {
        let list = twofas
            .into_iter()
            .map(|(acc, group, note, fav)| (acc, group, note, fav, default_travel))
            .collect();
        Ok((list, "2FAS Backup JSON".to_string()))
    } else {
        let text = String::from_utf8_lossy(raw);
        let accounts = parse_otp_text_batch(&text).map_err(|e| e.to_string())?;
        let list = accounts
            .into_iter()
            .map(|a| (a, String::new(), String::new(), false, default_travel))
            .collect();
        Ok((list, "otpauth:// Text Backup".to_string()))
    }
}

#[tauri::command]
pub async fn keys_import_bytes(
    state: State<'_, KeysSharedState>,
    bytes_b64: String,
    passphrase: Option<String>,
    device_pepper_b64: Option<String>,
    mark_travel: Option<bool>,
) -> Result<ImportSummary, String> {
    if bytes_b64.len() as u64 > (MAX_IMPORT_FILE_BYTES * 4) / 3 + 16 {
        return Err("Import file exceeds 16 MiB safety limit".to_string());
    }
    let pepper = decode_device_pepper(device_pepper_b64)?;
    let default_travel = mark_travel.unwrap_or(false);

    let (incoming, source_format) = tauri::async_runtime::spawn_blocking(move || {
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(bytes_b64.trim())
                .map_err(|_| "Invalid base64 import payload".to_string())?,
        );
        if raw.len() as u64 > MAX_IMPORT_FILE_BYTES {
            return Err("Import file exceeds 16 MiB safety limit".to_string());
        }
        parse_import_raw_bytes(
            &raw,
            passphrase.as_deref(),
            pepper.as_ref().map(|v| v.as_slice()),
            default_travel,
        )
    })
    .await
    .map_err(|e| format!("Import task failed: {e}"))??;

    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let (imported, skipped) = merge_accounts(&mut sess.payload, incoming);
    if imported > 0 {
        persist_session(sess)?;
    }
    state.touch();

    Ok(ImportSummary {
        imported,
        skipped,
        source_format,
    })
}

#[tauri::command]
pub async fn keys_import_file(
    app: AppHandle,
    state: State<'_, KeysSharedState>,
    path: String,
    passphrase: Option<String>,
    device_pepper_b64: Option<String>,
    mark_travel: Option<bool>,
) -> Result<ImportSummary, String> {
    let target = resolve_io_path(&app, &path)?;
    let pepper = decode_device_pepper(device_pepper_b64)?;
    let default_travel = mark_travel.unwrap_or(false);

    let (incoming, source_format) = tauri::async_runtime::spawn_blocking(move || {
        let _guard = StagedFileGuard::for_path(&target);
        path_guard::reject_symlink(&target)?;

        let meta = fs::metadata(&target).map_err(|_| "Import file not found".to_string())?;
        if meta.len() > MAX_IMPORT_FILE_BYTES {
            return Err("Import file exceeds 16 MiB safety limit".to_string());
        }
        let raw =
            Zeroizing::new(fs::read(&target).map_err(|e| format!("Failed to read file: {e}"))?);
        parse_import_raw_bytes(
            &raw,
            passphrase.as_deref(),
            pepper.as_ref().map(|v| v.as_slice()),
            default_travel,
        )
    })
    .await
    .map_err(|e| format!("Import task failed: {e}"))??;

    let mut g = state
        .session
        .lock()
        .map_err(|_| "State lock poisoned".to_string())?;
    let sess = g.as_mut().ok_or("CipherKeys vault is locked".to_string())?;
    let (imported, skipped) = merge_accounts(&mut sess.payload, incoming);
    if imported > 0 {
        persist_session(sess)?;
    }
    state.touch();

    Ok(ImportSummary {
        imported,
        skipped,
        source_format,
    })
}

fn write_export_with_fallback(
    app: &AppHandle,
    preferred: &Path,
    default_name: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    match write_atomic(preferred, bytes) {
        Ok(()) => Ok(preferred.to_path_buf()),
        Err(_) => {
            let fallback = default_vault_dir(app).join("exports").join(default_name);
            write_atomic(&fallback, bytes)?;
            Ok(fallback)
        }
    }
}

#[tauri::command]
pub async fn keys_export_ckeys(
    app: AppHandle,
    state: State<'_, KeysSharedState>,
    dest_path: Option<String>,
    export_passphrase: String,
    profile: Option<KdfProfile>,
    travel_only: bool,
) -> Result<ExportSummary, String> {
    let payload = {
        let g = state
            .session
            .lock()
            .map_err(|_| "State lock poisoned".to_string())?;
        let sess = g.as_ref().ok_or("CipherKeys vault is locked".to_string())?;
        if travel_only {
            sess.payload.travel_only_clone(None)
        } else {
            sess.payload.clone()
        }
    };
    if payload.entries.is_empty() {
        return Err(if travel_only {
            "No accounts are marked for Travel Mode yet".to_string()
        } else {
            "Vault has no accounts to export".to_string()
        });
    }

    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let default_name = if travel_only {
        format!("CipherKeys_Travel_{stamp}.ckeys")
    } else {
        format!("CipherKeys_Backup_{stamp}.ckeys")
    };
    let preferred = match dest_path {
        Some(p) if !p.trim().is_empty() => resolve_io_path(&app, &p)?,
        _ => default_export_dir(&app).join(&default_name),
    };
    let entry_count = payload.entries.len();
    let app_clone = app.clone();
    let name_clone = default_name.clone();

    let (saved_path, encrypted_content) = tauri::async_runtime::spawn_blocking(move || {
        // Portable encrypted backups NEVER bind to a single device keystore so they can be restored anywhere.
        let env = encrypt_vault(
            &payload,
            &export_passphrase,
            profile.unwrap_or(KdfProfile::Standard),
            None,
        )
        .map_err(|e| e.to_string())?;
        let encrypted_content = serde_json::to_string_pretty(&env)
            .map_err(|_| "Failed to serialize backup".to_string())?;
        let saved = write_export_with_fallback(
            &app_clone,
            &preferred,
            &name_clone,
            encrypted_content.as_bytes(),
        )?;
        Ok::<_, String>((saved, encrypted_content))
    })
    .await
    .map_err(|e| format!("Export task failed: {e}"))??;

    state.touch();

    Ok(ExportSummary {
        path: saved_path.to_string_lossy().into_owned(),
        file_name: default_name,
        entry_count,
        travel_only,
        format: "CipherKeys Encrypted (.ckeys · Argon2id + XChaCha20-Poly1305)".to_string(),
        encrypted_content,
    })
}

#[tauri::command]
pub async fn keys_export_aegis_encrypted(
    app: AppHandle,
    state: State<'_, KeysSharedState>,
    dest_path: Option<String>,
    export_passphrase: String,
    travel_only: bool,
) -> Result<ExportSummary, String> {
    let entries: Vec<OtpEntry> = {
        let g = state
            .session
            .lock()
            .map_err(|_| "State lock poisoned".to_string())?;
        let sess = g.as_ref().ok_or("CipherKeys vault is locked".to_string())?;
        if travel_only {
            sess.payload
                .entries
                .iter()
                .filter(|e| e.travel)
                .cloned()
                .collect()
        } else {
            sess.payload.entries.clone()
        }
    };

    if entries.is_empty() {
        return Err(if travel_only {
            "No accounts are marked for Travel Mode yet".to_string()
        } else {
            "Vault has no accounts to export".to_string()
        });
    }

    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let default_name = if travel_only {
        format!("CipherKeys_AegisCompat_Travel_{stamp}.json")
    } else {
        format!("CipherKeys_AegisCompat_{stamp}.json")
    };
    let preferred = match dest_path {
        Some(p) if !p.trim().is_empty() => resolve_io_path(&app, &p)?,
        _ => default_export_dir(&app).join(&default_name),
    };
    let entry_count = entries.len();
    let app_clone = app.clone();
    let name_clone = default_name.clone();

    let (saved_path, encrypted_content) = tauri::async_runtime::spawn_blocking(move || {
        let bytes =
            export_aegis_encrypted_json(&entries, &export_passphrase).map_err(|e| e.to_string())?;
        let encrypted_content = String::from_utf8_lossy(&bytes).into_owned();
        let saved = write_export_with_fallback(&app_clone, &preferred, &name_clone, &bytes)?;
        Ok::<_, String>((saved, encrypted_content))
    })
    .await
    .map_err(|e| format!("Aegis export task failed: {e}"))??;

    state.touch();

    Ok(ExportSummary {
        path: saved_path.to_string_lossy().into_owned(),
        file_name: default_name,
        entry_count,
        travel_only,
        format: "Aegis-Compatible Encrypted JSON (scrypt + AES-256-GCM)".to_string(),
        encrypted_content,
    })
}

#[tauri::command]
pub async fn keys_verify_backup_bytes(
    bytes_b64: String,
    passphrase: String,
    device_pepper_b64: Option<String>,
) -> Result<BackupVerificationReport, String> {
    if bytes_b64.len() as u64 > (MAX_IMPORT_FILE_BYTES * 4) / 3 + 16 {
        return Err("Backup file exceeds 16 MiB safety limit".to_string());
    }
    let pepper = decode_device_pepper(device_pepper_b64)?;
    tauri::async_runtime::spawn_blocking(move || {
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(bytes_b64.trim())
                .map_err(|_| "Invalid base64 backup payload".to_string())?,
        );
        if raw.len() as u64 > MAX_IMPORT_FILE_BYTES {
            return Err("Backup file exceeds 16 MiB safety limit".to_string());
        }
        verify_backup_bytes(&raw, &passphrase, pepper.as_ref().map(|v| v.as_slice()))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Backup verification task failed: {e}"))?
}

#[tauri::command]
pub async fn keys_verify_backup_file(
    app: AppHandle,
    path: String,
    passphrase: String,
    device_pepper_b64: Option<String>,
) -> Result<BackupVerificationReport, String> {
    let target = resolve_io_path(&app, &path)?;
    let pepper = decode_device_pepper(device_pepper_b64)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = StagedFileGuard::for_path(&target);
        path_guard::reject_symlink(&target)?;

        let meta = fs::metadata(&target).map_err(|_| "Backup file not found".to_string())?;
        if meta.len() > MAX_IMPORT_FILE_BYTES {
            return Err("Backup file exceeds 16 MiB safety limit".to_string());
        }
        let raw =
            Zeroizing::new(fs::read(&target).map_err(|e| format!("Failed to read backup: {e}"))?);
        verify_backup_bytes(&raw, &passphrase, pepper.as_ref().map(|v| v.as_slice()))
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Backup verification task failed: {e}"))?
}
