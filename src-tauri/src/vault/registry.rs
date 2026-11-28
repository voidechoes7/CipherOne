use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const APP_DIR_NAME: &str = "cipherone";
const MODULE_DIR_NAME: &str = "ciphervault";
const VAULTS_FILE: &str = "vaults.json";
const SETTINGS_FILE: &str = "settings.json";

static APP_CONFIG_DIR: OnceLock<PathBuf> = OnceLock::new();
static APP_STORAGE_ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Initialize the platform-guaranteed writable directories from Tauri's `PathResolver`.
///
/// - `config_dir`: private app config (`vaults.json`, `settings.json`).
/// - `storage_root`: user-accessible storage root (on iOS, `Documents/CipherVault`,
///   directly visible inside the iOS Files app under **On My iPhone → CipherOne**).
pub fn init_storage_dirs(config_dir: PathBuf, storage_root: PathBuf) {
    let _ = APP_CONFIG_DIR.set(config_dir);
    let _ = APP_STORAGE_ROOT.set(storage_root);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownVault {
    pub id: String,
    pub name: String,
    pub path: String,
}

fn default_true() -> bool {
    true
}

fn default_clipboard_clear() -> u32 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: String,
    pub auto_lock_minutes: u32,
    #[serde(default)]
    pub hide_recent_vaults: bool,
    #[serde(default)]
    pub hide_vault_paths: bool,
    #[serde(default = "default_true")]
    pub secure_wipe_originals: bool,
    #[serde(default = "default_true")]
    pub confirm_before_move: bool,
    #[serde(default = "default_clipboard_clear")]
    pub clipboard_clear_seconds: u32,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "neon-cyber".to_string(),
            auto_lock_minutes: 10,
            hide_recent_vaults: false,
            hide_vault_paths: false,
            secure_wipe_originals: true,
            confirm_before_move: true,
            clipboard_clear_seconds: 30,
        }
    }
}

pub fn cfg_dir() -> Result<PathBuf, String> {
    let dir = if let Some(base) = APP_CONFIG_DIR.get() {
        base.clone()
    } else {
        let base =
            dirs::config_dir().ok_or_else(|| "unable to locate config directory".to_string())?;
        base.join(APP_DIR_NAME).join(MODULE_DIR_NAME)
    };
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

pub fn storage_root() -> Result<PathBuf, String> {
    let dir = if let Some(root) = APP_STORAGE_ROOT.get() {
        root.clone()
    } else {
        cfg_dir()?
    };
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

pub fn default_vaults_root() -> Result<PathBuf, String> {
    let dir = storage_root()?.join("vaults");
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

pub fn default_exports_root() -> Result<PathBuf, String> {
    let dir = storage_root()?.join("exports");
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

pub fn default_archives_root() -> Result<PathBuf, String> {
    let dir = storage_root()?.join("archives");
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

/// On iOS, reinstalling or updating an IPA assigns a new sandbox container UUID
/// (`/private/var/mobile/Containers/Data/Application/<NEW-UUID>/Documents/CipherVault/...`).
/// If a stored vault path no longer exists and matches the old container layout,
/// rebase its suffix onto the active `storage_root()` so vaults remain accessible.
fn relocate_ios_container_path(stored: &str) -> String {
    let p = Path::new(stored);
    if p.exists() {
        return stored.to_string();
    }
    if let Ok(active_root) = storage_root() {
        const MARKER: &str = "/Documents/CipherVault/";
        if let Some(idx) = stored.find(MARKER) {
            let suffix = &stored[idx + MARKER.len()..];
            let candidate = active_root.join(suffix);
            if candidate.exists() {
                return candidate.to_string_lossy().to_string();
            }
        }
    }
    stored.to_string()
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| e.to_string())
}

pub fn write_json<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    cvz_core::fsio::atomic_write_bytes(path, &bytes).map_err(|e| e.to_string())
}

pub fn load() -> Vec<KnownVault> {
    let Ok(dir) = cfg_dir() else {
        return Vec::new();
    };
    let mut vaults: Vec<KnownVault> = read_json(&dir.join(VAULTS_FILE)).unwrap_or_default();
    let mut changed = false;
    for v in &mut vaults {
        let relocated = relocate_ios_container_path(&v.path);
        if relocated != v.path {
            v.path = relocated;
            changed = true;
        }
    }
    if changed {
        let _ = save(&vaults);
    }
    vaults
}

pub fn save(vaults: &[KnownVault]) -> Result<(), String> {
    let dir = cfg_dir()?;
    write_json(&dir.join(VAULTS_FILE), vaults)
}

pub fn add(name: String, path: String) -> Result<KnownVault, String> {
    let mut vaults = load();
    if let Some(existing) = vaults.iter().find(|v| v.path == path) {
        return Ok(existing.clone());
    }
    let entry = KnownVault {
        id: uuid::Uuid::new_v4().to_string(),
        name,
        path,
    };
    vaults.push(entry.clone());
    save(&vaults)?;
    Ok(entry)
}

pub fn find(id: &str) -> Option<KnownVault> {
    load().into_iter().find(|v| v.id == id)
}

pub fn remove(id: &str) -> Result<bool, String> {
    let mut vaults = load();
    let before = vaults.len();
    vaults.retain(|v| v.id != id);
    if vaults.len() != before {
        save(&vaults)?;
        return Ok(true);
    }
    Ok(false)
}

pub fn clear_all() -> Result<usize, String> {
    let vaults = load();
    let count = vaults.len();
    if count > 0 {
        save(&[])?;
    }
    Ok(count)
}

pub fn safe_folder_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Vault")
        .to_string()
}

pub fn load_settings() -> AppSettings {
    let Ok(dir) = cfg_dir() else {
        return AppSettings::default();
    };
    read_json(&dir.join(SETTINGS_FILE)).unwrap_or_default()
}

pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    let dir = cfg_dir()?;
    write_json(&dir.join(SETTINGS_FILE), settings)
}
