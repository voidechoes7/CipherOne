//! Centralized cross-module path security guard for CipherOne IPC commands.
//!
//! Enforces strict isolation boundaries across all 5 modules sharing the Tauri 2 WebView:
//! - Rejects NUL bytes and `..` (`Component::ParentDir`) traversal.
//! - Rejects symbolic links on write/read sensitive targets and symlink chains.
//! - Blocks any cross-module access into private cryptographic keystores
//!   (`cipherpass/.keystore` and `ciphersign/identities`), both lexically and via canonical ancestor.
//! - Provides RAII zero-overwrite cleanup for temporary iOS `cipherone_picked/` staged copies.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use tauri::{AppHandle, Manager};

/// Pure core validator (testable without an `AppHandle`).
pub fn validate_path_against_forbidden_dirs(
    path: &Path,
    forbidden_dirs: &[PathBuf],
) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err("File path contains invalid NUL byte".to_string());
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("Path traversal ('..') components are forbidden".to_string());
        }
    }

    for forbidden in forbidden_dirs {
        // Lexical containment check
        if path == forbidden || path.starts_with(forbidden) {
            return Err(
                "Cross-module access to private cryptographic keystore is forbidden".to_string(),
            );
        }

        // Canonical containment check (blocks symlink escapes into private keystores)
        if let Ok(canon_forbidden) = fs::canonicalize(forbidden) {
            if let Ok(canon_target) = fs::canonicalize(path) {
                if canon_target == canon_forbidden || canon_target.starts_with(&canon_forbidden) {
                    return Err(
                        "Cross-module access to private cryptographic keystore is forbidden"
                            .to_string(),
                    );
                }
            } else {
                // Walk up to nearest existing ancestor
                let mut ancestor = path.parent();
                while let Some(anc) = ancestor {
                    if anc.exists() {
                        if let Ok(canon_anc) = fs::canonicalize(anc) {
                            if canon_anc == canon_forbidden
                                || canon_anc.starts_with(&canon_forbidden)
                            {
                                return Err(
                                    "Cross-module access to private cryptographic keystore is forbidden"
                                        .to_string(),
                                );
                            }
                        }
                        break;
                    }
                    ancestor = anc.parent();
                }
            }
        }
    }

    Ok(())
}

/// Resolve the list of internal cryptographic keystore directories that must never be
/// accessed by cross-module user I/O commands (`vault/*`, `sign/*`, `kit/*`, `pass/*`).
pub fn protected_keystore_dirs(app: &AppHandle) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(base) = app
        .path()
        .app_local_data_dir()
        .or_else(|_| app.path().app_data_dir())
    {
        dirs.push(base.join("cipherpass").join(".keystore"));
        dirs.push(base.join("ciphersign").join("identities"));
    }
    dirs
}

/// Validate a user-supplied filesystem path against traversal, NUL bytes, and cross-module keystores.
pub fn validate_user_io_path(app: &AppHandle, path: &Path) -> Result<(), String> {
    let forbidden = protected_keystore_dirs(app);
    validate_path_against_forbidden_dirs(path, &forbidden)
}

/// Reject if `path` itself is a symbolic link.
pub fn reject_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("Symbolic links are forbidden for this operation".to_string());
        }
    }
    Ok(())
}

/// Reject if any component between `base_dir` and `target` (inclusive) is a symbolic link.
pub fn reject_symlink_chain(base_dir: &Path, target: &Path) -> Result<(), String> {
    let rel = target
        .strip_prefix(base_dir)
        .map_err(|_| "Target path escapes destination directory".to_string())?;
    let mut cur = base_dir.to_path_buf();
    reject_symlink(&cur)?;
    for comp in rel.components() {
        cur.push(comp);
        if cur.exists() || fs::symlink_metadata(&cur).is_ok() {
            reject_symlink(&cur)?;
        }
    }
    Ok(())
}

/// Overwrite a file with zeros (capped at 32 MiB) before unlinking it.
pub fn secure_zero_unlink(path: &Path) {
    if reject_symlink(path).is_err() || !path.is_file() {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len().min(32 * 1024 * 1024) as usize;
        if len > 0 {
            if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; len.min(1024 * 1024)];
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if f.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = f.sync_all();
            }
        }
    }
    let _ = fs::remove_file(path);
}

/// Returns true ONLY if `path` resides inside our temporary `cipherone_picked` iOS staging dir.
pub fn is_ios_picked_staging_path(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::Normal(part) if part == "cipherone_picked"))
}

/// RAII guard that securely wipes an iOS `cipherone_picked/` temporary staged copy on drop,
/// while never touching real user files outside `cipherone_picked/`.
pub struct StagedFileGuard {
    path: Option<PathBuf>,
}

impl StagedFileGuard {
    pub fn for_path(path: &Path) -> Self {
        if is_ios_picked_staging_path(path) {
            Self {
                path: Some(path.to_path_buf()),
            }
        } else {
            Self { path: None }
        }
    }

    pub fn none() -> Self {
        Self { path: None }
    }
}

impl Drop for StagedFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            secure_zero_unlink(p);
            if let Some(parent) = p.parent() {
                if is_ios_picked_staging_path(parent) {
                    let _ = fs::remove_dir(parent);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn blocks_traversal_nul_and_cross_module_keystores() {
        let tmp = TempDir::new().unwrap();
        let pass_ks = tmp.path().join("cipherpass").join(".keystore");
        let sign_ids = tmp.path().join("ciphersign").join("identities");
        let user_dir = tmp.path().join("user_docs");
        fs::create_dir_all(&pass_ks).unwrap();
        fs::create_dir_all(&sign_ids).unwrap();
        fs::create_dir_all(&user_dir).unwrap();

        let forbidden = vec![pass_ks.clone(), sign_ids.clone()];

        // Traversal and NUL blocked
        assert!(validate_path_against_forbidden_dirs(
            Path::new("/tmp/a/../etc/passwd"),
            &forbidden
        )
        .is_err());
        assert!(
            validate_path_against_forbidden_dirs(Path::new("/tmp/bad\0name"), &forbidden).is_err()
        );

        // Cross-module keystore access blocked
        assert!(
            validate_path_against_forbidden_dirs(&pass_ks.join("abc.bio"), &forbidden).is_err()
        );
        assert!(
            validate_path_against_forbidden_dirs(&sign_ids.join("id.csignkey"), &forbidden)
                .is_err()
        );

        // Normal user document path allowed
        assert!(
            validate_path_against_forbidden_dirs(&user_dir.join("report.pdf"), &forbidden).is_ok()
        );
    }

    #[test]
    fn staged_file_guard_wipes_only_cipherone_picked_paths() {
        let tmp = TempDir::new().unwrap();
        let user_file = tmp.path().join("keep_me.txt");
        fs::write(&user_file, b"synthetic-user-file").unwrap();

        let staged_dir = tmp.path().join("cipherone_picked").join("batch1");
        fs::create_dir_all(&staged_dir).unwrap();
        let staged_file = staged_dir.join("temp_copy.bin");
        fs::write(&staged_file, b"synthetic-staged-secret").unwrap();

        {
            let _g1 = StagedFileGuard::for_path(&user_file);
            let _g2 = StagedFileGuard::for_path(&staged_file);
        }

        // User file must remain intact; staged copy must be gone
        assert!(user_file.exists());
        assert!(!staged_file.exists());
    }
}
