//! Automated Encrypted Backup & Incremental Sync Engine for CipherVault.
//!
//! Cross-platform (iOS, Android, Windows, Linux) zero-knowledge backup profiles:
//! - `VaultMirror`: Incrementally encrypts new/modified files from any local folder
//!   (including iOS security-scoped folders) directly into an unlocked CVZ vault.
//!   Tracks incremental state via SHA-256 hashed relative paths so NO plaintext
//!   filenames are ever persisted in profile metadata.
//! - `EncryptedSnapshot`: Compresses a local folder into a RAII temp ZIP and
//!   encrypts it atomically as a cloud-ready `.zip.cvxenc` file in any destination folder.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cvz_core::{Argon2Params, CipherSuite, Vault};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::{archive, registry};

const BACKUP_PROFILES_FILE: &str = "backup_profiles.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupMode {
    VaultMirror,
    EncryptedSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    pub size: u64,
    pub modified_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupProfile {
    pub id: String,
    pub name: String,
    pub mode: BackupMode,
    pub source_folder: String,
    /// Target vault ID when `mode == VaultMirror`.
    pub target_vault_id: Option<String>,
    /// Target directory inside the vault (e.g. "/Backups/Photos") when `mode == VaultMirror`.
    pub target_vault_dir: String,
    /// Destination local/cloud-synced folder when `mode == EncryptedSnapshot`.
    pub snapshot_output_dir: Option<String>,
    /// Automatically run incremental sync whenever the target vault is unlocked.
    pub auto_run_on_unlock: bool,
    /// Recommended backup interval in hours (0 = manual only, 24 = daily, 168 = weekly).
    pub schedule_interval_hours: u32,
    pub last_run_epoch_secs: Option<u64>,
    pub last_files_synced: u64,
    pub last_files_skipped: u64,
    pub last_bytes_synced: u64,
    pub last_output_path: Option<String>,
    /// Zero-knowledge incremental manifest: `hex(SHA-256(profile_id || "\0" || rel_path)) -> FileStamp`.
    #[serde(default)]
    pub manifest: HashMap<String, FileStamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupProfileInput {
    pub id: Option<String>,
    pub name: String,
    pub mode: BackupMode,
    pub source_folder: String,
    pub target_vault_id: Option<String>,
    pub target_vault_dir: String,
    pub snapshot_output_dir: Option<String>,
    pub auto_run_on_unlock: bool,
    pub schedule_interval_hours: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupProfileSummary {
    pub id: String,
    pub name: String,
    pub mode: BackupMode,
    pub source_folder: String,
    pub target_vault_id: Option<String>,
    pub target_vault_dir: String,
    pub snapshot_output_dir: Option<String>,
    pub auto_run_on_unlock: bool,
    pub schedule_interval_hours: u32,
    pub last_run_epoch_secs: Option<u64>,
    pub last_files_synced: u64,
    pub last_files_skipped: u64,
    pub last_bytes_synced: u64,
    pub last_output_path: Option<String>,
    pub tracked_files: usize,
    pub is_due: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRunResult {
    pub profile_id: String,
    pub profile_name: String,
    pub mode: BackupMode,
    pub files_synced: u64,
    pub files_skipped: u64,
    pub bytes_synced: u64,
    pub output_path: Option<String>,
    pub ran_at_epoch_secs: u64,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn file_modified_ms(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hash_manifest_key(profile_id: &str, rel_path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(rel_path.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn is_profile_due(profile: &BackupProfile, now_secs: u64) -> bool {
    if profile.schedule_interval_hours == 0 {
        return false;
    }
    let interval_secs = u64::from(profile.schedule_interval_hours).saturating_mul(3600);
    match profile.last_run_epoch_secs {
        None => true,
        Some(last) => now_secs.saturating_sub(last) >= interval_secs,
    }
}

impl BackupProfile {
    pub fn to_summary(&self) -> BackupProfileSummary {
        let now = now_epoch_secs();
        BackupProfileSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            mode: self.mode,
            source_folder: self.source_folder.clone(),
            target_vault_id: self.target_vault_id.clone(),
            target_vault_dir: self.target_vault_dir.clone(),
            snapshot_output_dir: self.snapshot_output_dir.clone(),
            auto_run_on_unlock: self.auto_run_on_unlock,
            schedule_interval_hours: self.schedule_interval_hours,
            last_run_epoch_secs: self.last_run_epoch_secs,
            last_files_synced: self.last_files_synced,
            last_files_skipped: self.last_files_skipped,
            last_bytes_synced: self.last_bytes_synced,
            last_output_path: self.last_output_path.clone(),
            tracked_files: self.manifest.len(),
            is_due: is_profile_due(self, now),
        }
    }
}

pub fn load_profiles() -> Vec<BackupProfile> {
    let Ok(dir) = registry::cfg_dir() else {
        return Vec::new();
    };
    registry::read_json(&dir.join(BACKUP_PROFILES_FILE)).unwrap_or_default()
}

pub fn save_profiles(profiles: &[BackupProfile]) -> Result<(), String> {
    let dir = registry::cfg_dir()?;
    registry::write_json(&dir.join(BACKUP_PROFILES_FILE), profiles)
}

pub fn upsert_profile(input: BackupProfileInput) -> Result<BackupProfileSummary, String> {
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err("Backup profile name cannot be empty".to_string());
    }
    let source = input.source_folder.trim().to_string();
    if source.is_empty() {
        return Err("Source folder is required".to_string());
    }
    if input.mode == BackupMode::VaultMirror
        && input
            .target_vault_id
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return Err("Select a target CipherVault for incremental mirror sync".to_string());
    }

    let clean_vdir = {
        let trimmed = input.target_vault_dir.trim();
        if trimmed.is_empty() {
            "/Backups".to_string()
        } else if trimmed.starts_with('/') {
            trimmed.trim_end_matches('/').to_string()
        } else {
            format!("/{}", trimmed.trim_end_matches('/'))
        }
    };
    let clean_vdir = if clean_vdir.is_empty() {
        "/".to_string()
    } else {
        clean_vdir
    };

    let mut profiles = load_profiles();
    if let Some(ref existing_id) = input.id {
        if let Some(existing) = profiles.iter_mut().find(|p| &p.id == existing_id) {
            let source_changed = existing.source_folder != source
                || existing.target_vault_id != input.target_vault_id
                || existing.target_vault_dir != clean_vdir;
            existing.name = name;
            existing.mode = input.mode;
            existing.source_folder = source;
            existing.target_vault_id = input.target_vault_id;
            existing.target_vault_dir = clean_vdir;
            existing.snapshot_output_dir = input.snapshot_output_dir;
            existing.auto_run_on_unlock = input.auto_run_on_unlock;
            existing.schedule_interval_hours = input.schedule_interval_hours;
            if source_changed {
                existing.manifest.clear();
            }
            let summary = existing.to_summary();
            save_profiles(&profiles)?;
            return Ok(summary);
        }
    }

    let profile = BackupProfile {
        id: uuid::Uuid::new_v4().to_string(),
        name,
        mode: input.mode,
        source_folder: source,
        target_vault_id: input.target_vault_id,
        target_vault_dir: clean_vdir,
        snapshot_output_dir: input.snapshot_output_dir,
        auto_run_on_unlock: input.auto_run_on_unlock,
        schedule_interval_hours: input.schedule_interval_hours,
        last_run_epoch_secs: None,
        last_files_synced: 0,
        last_files_skipped: 0,
        last_bytes_synced: 0,
        last_output_path: None,
        manifest: HashMap::new(),
    };
    let summary = profile.to_summary();
    profiles.push(profile);
    save_profiles(&profiles)?;
    Ok(summary)
}

pub fn delete_profile(profile_id: &str) -> Result<bool, String> {
    let mut profiles = load_profiles();
    let before = profiles.len();
    profiles.retain(|p| p.id != profile_id);
    if profiles.len() != before {
        save_profiles(&profiles)?;
        return Ok(true);
    }
    Ok(false)
}

fn ensure_vault_dir_chain(vault: &Vault, target_dir: &str) -> Result<(), String> {
    let clean = target_dir.trim_matches('/');
    if clean.is_empty() {
        return Ok(());
    }
    let mut acc = String::new();
    for segment in clean.split('/').filter(|s| !s.is_empty()) {
        acc.push('/');
        acc.push_str(segment);
        match vault.create_dir(&acc) {
            Ok(()) | Err(cvz_core::VaultError::AlreadyExists) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// Incrementally encrypts all new or modified files from `source_root` into `vault`
/// under `target_vault_dir`, updating `manifest` in place with hashed path keys.
pub fn run_vault_mirror_sync(
    profile_id: &str,
    source_root: &Path,
    vault: &Vault,
    target_vault_dir: &str,
    manifest: &mut HashMap<String, FileStamp>,
) -> Result<(u64, u64, u64), String> {
    let root_meta = fs::symlink_metadata(source_root)
        .map_err(|e| format!("Cannot access backup source folder: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err("Backup source must be a real directory (not a symlink or file)".to_string());
    }

    ensure_vault_dir_chain(vault, target_vault_dir)?;
    let vault_base = target_vault_dir.trim_end_matches('/');

    let mut files_synced = 0u64;
    let mut files_skipped = 0u64;
    let mut bytes_synced = 0u64;
    let mut next_manifest = HashMap::new();

    #[allow(clippy::too_many_arguments)]
    fn walk_sync(
        profile_id: &str,
        vault: &Vault,
        disk_dir: &Path,
        rel_prefix: &str,
        vault_parent: &str,
        old_manifest: &HashMap<String, FileStamp>,
        next_manifest: &mut HashMap<String, FileStamp>,
        files_synced: &mut u64,
        files_skipped: &mut u64,
        bytes_synced: &mut u64,
    ) -> Result<(), String> {
        let entries = fs::read_dir(disk_dir).map_err(|e| format!("Failed reading folder: {e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.is_empty() || name == "." || name == ".." || name == ".DS_Store" {
                continue;
            }
            let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let rel_path = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let vault_target = if vault_parent.is_empty() || vault_parent == "/" {
                format!("/{name}")
            } else {
                format!("{vault_parent}/{name}")
            };

            if meta.is_dir() {
                match vault.create_dir(&vault_target) {
                    Ok(()) | Err(cvz_core::VaultError::AlreadyExists) => {}
                    Err(e) => return Err(e.to_string()),
                }
                walk_sync(
                    profile_id,
                    vault,
                    &path,
                    &rel_path,
                    &vault_target,
                    old_manifest,
                    next_manifest,
                    files_synced,
                    files_skipped,
                    bytes_synced,
                )?;
            } else if meta.is_file() {
                let stamp = FileStamp {
                    size: meta.len(),
                    modified_ms: file_modified_ms(&meta),
                };
                let key = hash_manifest_key(profile_id, &rel_path);
                if old_manifest.get(&key) == Some(&stamp) {
                    *files_skipped += 1;
                    next_manifest.insert(key, stamp);
                    continue;
                }
                let written = vault
                    .import_file(&path, &vault_target, None)
                    .map_err(|e| e.to_string())?;
                *files_synced += 1;
                *bytes_synced = bytes_synced.saturating_add(written);
                next_manifest.insert(key, stamp);
            }
        }
        Ok(())
    }

    walk_sync(
        profile_id,
        vault,
        source_root,
        "",
        vault_base,
        manifest,
        &mut next_manifest,
        &mut files_synced,
        &mut files_skipped,
        &mut bytes_synced,
    )?;

    *manifest = next_manifest;
    Ok((files_synced, files_skipped, bytes_synced))
}

/// Compresses `source_root` into a RAII temp `.zip` and encrypts it into a timestamped
/// `.zip.cvxenc` file inside `output_dir` (100% ciphertext, cloud-sync ready).
pub fn run_encrypted_snapshot(
    profile_name: &str,
    source_root: &Path,
    output_dir: &Path,
    password: &str,
    suite: CipherSuite,
    params: Argon2Params,
) -> Result<(PathBuf, u64), String> {
    let root_meta = fs::symlink_metadata(source_root)
        .map_err(|e| format!("Cannot access snapshot source folder: {e}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err("Snapshot source must be a real directory".to_string());
    }
    fs::create_dir_all(output_dir)
        .map_err(|e| format!("Cannot create snapshot output directory: {e}"))?;

    let safe_slug: String = profile_name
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
    let slug = if safe_slug.is_empty() {
        "backup".to_string()
    } else {
        safe_slug
    };
    let ts = now_epoch_secs();
    let out_file = output_dir.join(format!("{slug}-{ts}.zip.cvxenc"));

    let tmp_dir = TempDir::new().map_err(|e| e.to_string())?;
    let tmp_zip = tmp_dir.path().join("snapshot.zip");
    archive::zip_paths_to_file(&[source_root.to_path_buf()], &tmp_zip)?;
    let encrypted_bytes =
        cvz_core::standalone::encrypt_standalone_file(&tmp_zip, &out_file, password, suite, params)
            .map_err(|e| e.to_string())?;

    Ok((out_file, encrypted_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_vault_mirror_syncs_only_changed_files_and_hashes_manifest() {
        let tmp = TempDir::new().unwrap();
        let vault_root = tmp.path().join("vault");
        let src_dir = tmp.path().join("iphone_docs");
        fs::create_dir_all(src_dir.join("receipts")).unwrap();
        fs::write(src_dir.join("note.txt"), b"hello-synthetic-backup-v1").unwrap();
        fs::write(src_dir.join("receipts/inv.txt"), b"invoice-synthetic-001").unwrap();

        let params = Argon2Params {
            m_cost: 65_536,
            t_cost: 2,
            p_cost: 1,
        };
        let (vault, _) = Vault::create(
            &vault_root,
            "Synthetic-Strong-Pass-2026!",
            CipherSuite::XChaCha20Poly1305,
            params,
        )
        .unwrap();

        let mut manifest = HashMap::new();
        let (synced1, skipped1, bytes1) = run_vault_mirror_sync(
            "prof-1",
            &src_dir,
            &vault,
            "/AutoBackups/Docs",
            &mut manifest,
        )
        .unwrap();
        assert_eq!(synced1, 2);
        assert_eq!(skipped1, 0);
        assert_eq!(bytes1, 25 + 21);
        assert_eq!(manifest.len(), 2);

        // Zero-knowledge check: no plaintext filename appears in manifest keys
        for k in manifest.keys() {
            assert_eq!(k.len(), 64);
            assert!(!k.contains("note"));
            assert!(!k.contains("receipts"));
        }

        // Second run with no changes -> skips everything!
        let (synced2, skipped2, bytes2) = run_vault_mirror_sync(
            "prof-1",
            &src_dir,
            &vault,
            "/AutoBackups/Docs",
            &mut manifest,
        )
        .unwrap();
        assert_eq!(synced2, 0);
        assert_eq!(skipped2, 2);
        assert_eq!(bytes2, 0);

        // Modify 1 file -> syncs ONLY that file!
        fs::write(
            src_dir.join("note.txt"),
            b"hello-synthetic-backup-v2-longer",
        )
        .unwrap();
        let (synced3, skipped3, _) = run_vault_mirror_sync(
            "prof-1",
            &src_dir,
            &vault,
            "/AutoBackups/Docs",
            &mut manifest,
        )
        .unwrap();
        assert_eq!(synced3, 1);
        assert_eq!(skipped3, 1);
    }

    #[test]
    fn encrypted_snapshot_roundtrip_creates_valid_cloud_ready_cvxenc() {
        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("photos_folder");
        let out_dir = tmp.path().join("icloud_ready");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("sample.txt"),
            b"synthetic-cloud-snapshot-payload",
        )
        .unwrap();

        let params = Argon2Params {
            m_cost: 65_536,
            t_cost: 2,
            p_cost: 1,
        };
        let (snap_path, bytes) = run_encrypted_snapshot(
            "Daily Photos",
            &src_dir,
            &out_dir,
            "Snapshot-Passphrase-2026!",
            CipherSuite::Aes256Gcm,
            params,
        )
        .unwrap();
        assert!(snap_path.exists());
        assert!(bytes > 0);

        let dec_zip = tmp.path().join("decrypted.zip");
        cvz_core::standalone::decrypt_standalone_file(
            &snap_path,
            &dec_zip,
            "Snapshot-Passphrase-2026!",
        )
        .unwrap();
        let restored = tmp.path().join("restored");
        archive::extract_archive_auto(&dec_zip, &restored, None).unwrap();
        assert_eq!(
            fs::read(restored.join("photos_folder/sample.txt")).unwrap(),
            b"synthetic-cloud-snapshot-payload"
        );
    }
}
