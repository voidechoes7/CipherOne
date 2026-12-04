//! Pure-Rust cross-platform ZIP, 7z (with 7-Zip-compatible split volumes `.001/.002/...`),
//! and RAR (RAR 1.3–4.x / RAR5 / RAR7, encrypted & multi-volume) archive support for CipherVault.
//!
//! Works identically across iOS, Android, Windows, and Linux with zero C dependencies
//! and strict Zip-Slip / path-traversal / symlink / size-bomb protection + atomic output writes.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use cvz_core::{EntryKind, Vault};
use serde::{Deserialize, Serialize};
use tempfile::{NamedTempFile, TempDir};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MAX_EXTRACTED_FILES: usize = 20_000;
const MAX_EXTRACTED_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB safety cap
const MAX_COMBINED_VOLUME_BYTES: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB max combined input volumes
pub const MIN_SPLIT_VOLUME_BYTES: u64 = 64 * 1024; // 64 KiB floor (UI recommends >= 1 MiB)
pub const MAX_SPLIT_VOLUMES: usize = 1_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveCreateResult {
    pub primary_path: String,
    pub volume_paths: Vec<String>,
    pub volume_count: usize,
    pub total_bytes: u64,
}

/// Sanitize a relative archive entry path to prevent Zip-Slip / directory traversal.
pub fn sanitize_archive_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("Archive entry contains invalid NUL byte".to_string());
    }
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Unsafe path in archive rejected: {raw}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err("Archive entry resolved to empty path".to_string());
    }
    Ok(clean)
}

fn finish_atomic_file(tmp: NamedTempFile, dst: &Path) -> Result<u64, String> {
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create destination dir: {e}"))?;
        }
    }
    let persisted = tmp
        .persist(dst)
        .map_err(|e| format!("Failed to persist archive atomically: {}", e.error))?;
    let size = persisted.metadata().map(|m| m.len()).unwrap_or(0);
    Ok(size)
}

/// Persist a completed temporary archive either as a single file (when `volume_size_bytes` is `None`/0)
/// or split atomically into 7-Zip-compatible sequential volumes (`<dst>.001`, `<dst>.002`, ...).
fn persist_or_split_archive(
    mut tmp: NamedTempFile,
    dst: &Path,
    volume_size_bytes: Option<u64>,
) -> Result<ArchiveCreateResult, String> {
    let Some(vol_size) = volume_size_bytes.filter(|&v| v > 0) else {
        let size = finish_atomic_file(tmp, dst)?;
        let p = dst.to_string_lossy().to_string();
        return Ok(ArchiveCreateResult {
            primary_path: p.clone(),
            volume_paths: vec![p],
            volume_count: 1,
            total_bytes: size,
        });
    };

    if vol_size < MIN_SPLIT_VOLUME_BYTES {
        return Err(format!(
            "Volume size too small (minimum {} KiB)",
            MIN_SPLIT_VOLUME_BYTES / 1024
        ));
    }

    let src_file = tmp.as_file_mut();
    src_file
        .flush()
        .map_err(|e| format!("Failed flushing temp archive: {e}"))?;
    let total_len = src_file
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("Failed measuring archive size: {e}"))?;
    src_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("Failed rewinding temp archive: {e}"))?;

    // If the entire archive fits inside one volume, still persist cleanly as a single file
    // (no pointless .001 wrapper when only 1 part is needed).
    if total_len <= vol_size {
        let size = finish_atomic_file(tmp, dst)?;
        let p = dst.to_string_lossy().to_string();
        return Ok(ArchiveCreateResult {
            primary_path: p.clone(),
            volume_paths: vec![p],
            volume_count: 1,
            total_bytes: size,
        });
    }

    let num_parts = total_len.div_ceil(vol_size) as usize;
    if num_parts > MAX_SPLIT_VOLUMES {
        return Err(format!(
            "Split would produce {num_parts} volumes (limit is {MAX_SPLIT_VOLUMES}). Choose a larger volume size."
        ));
    }

    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("Failed to create destination dir: {e}"))?;
    let base_name = dst
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Invalid destination archive filename".to_string())?;
    let pad_width = if num_parts >= 1000 { 4 } else { 3 };

    let mut created_paths: Vec<PathBuf> = Vec::with_capacity(num_parts);
    let mut buf = vec![0u8; 256 * 1024];
    let mut remaining_total = total_len;

    for idx in 1..=num_parts {
        let part_name = format!("{base_name}.{idx:0width$}", width = pad_width);
        let part_path = parent.join(&part_name);
        if let Err(err) = crate::path_guard::reject_symlink(&part_path) {
            for p in &created_paths {
                let _ = fs::remove_file(p);
            }
            return Err(err);
        }

        let mut part_tmp = match NamedTempFile::new_in(parent) {
            Ok(t) => t,
            Err(e) => {
                for p in &created_paths {
                    let _ = fs::remove_file(p);
                }
                return Err(format!("Failed to create temp volume part: {e}"));
            }
        };

        let mut left_in_part = vol_size.min(remaining_total);
        while left_in_part > 0 {
            let to_read = (buf.len() as u64).min(left_in_part) as usize;
            let n = match src_file.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    for p in &created_paths {
                        let _ = fs::remove_file(p);
                    }
                    return Err(format!("Failed reading archive during split: {e}"));
                }
            };
            if let Err(e) = part_tmp.as_file_mut().write_all(&buf[..n]) {
                for p in &created_paths {
                    let _ = fs::remove_file(p);
                }
                return Err(format!("Failed writing volume part {idx}: {e}"));
            }
            left_in_part -= n as u64;
            remaining_total -= n as u64;
        }

        if let Err(e) = part_tmp.as_file().sync_all() {
            for p in &created_paths {
                let _ = fs::remove_file(p);
            }
            return Err(format!("Failed syncing volume part {idx}: {e}"));
        }

        match part_tmp.persist(&part_path) {
            Ok(_) => created_paths.push(part_path),
            Err(e) => {
                for p in &created_paths {
                    let _ = fs::remove_file(p);
                }
                return Err(format!("Failed persisting volume part {idx}: {}", e.error));
            }
        }
    }

    // RAII temp source archive is deleted on drop here.
    drop(tmp);

    let volume_paths: Vec<String> = created_paths
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let primary_path = volume_paths
        .first()
        .cloned()
        .unwrap_or_else(|| dst.to_string_lossy().to_string());

    Ok(ArchiveCreateResult {
        primary_path,
        volume_count: volume_paths.len(),
        volume_paths,
        total_bytes: total_len,
    })
}

fn add_fs_dir_recursive<W: Write + io::Seek>(
    writer: &mut ZipWriter<W>,
    src_dir: &Path,
    prefix: &str,
    options: zip::write::FileOptions<'_, ()>,
) -> Result<(), String> {
    let entries = fs::read_dir(src_dir).map_err(|e| format!("Failed to read folder: {e}"))?;
    let mut has_children = false;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        if file_name.is_empty() || file_name == "." || file_name == ".." {
            continue;
        }
        has_children = true;
        let zip_name = if prefix.is_empty() {
            file_name
        } else {
            format!("{prefix}/{file_name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            writer
                .add_directory(format!("{zip_name}/"), options)
                .map_err(|e| e.to_string())?;
            add_fs_dir_recursive(writer, &path, &zip_name, options)?;
        } else if meta.is_file() {
            writer
                .start_file(&zip_name, options)
                .map_err(|e| e.to_string())?;
            let mut f = File::open(&path).map_err(|e| e.to_string())?;
            io::copy(&mut f, writer).map_err(|e| e.to_string())?;
        }
    }
    if !has_children && !prefix.is_empty() {
        let _ = writer.add_directory(format!("{prefix}/"), options);
    }
    Ok(())
}

/// Compress one or more local files/folders into an atomically written `.zip` archive
/// (optionally encrypted with WinZip AE-2 AES-256 and optionally split into `.zip.001/.002/...` volumes).
pub fn zip_paths_to_volumes_with_password(
    src_paths: &[PathBuf],
    dst_zip: &Path,
    password: Option<&str>,
    volume_size_bytes: Option<u64>,
) -> Result<ArchiveCreateResult, String> {
    if src_paths.is_empty() {
        return Err("No source files or folders selected to compress".to_string());
    }
    let parent = dst_zip
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let tmp = NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    let options = match password.filter(|p| !p.is_empty()) {
        Some(pw) => SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .with_aes_encryption(zip::AesMode::Aes256, pw),
        None => SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
    };

    {
        let mut writer = ZipWriter::new(tmp.as_file());
        for src in src_paths {
            let meta = fs::symlink_metadata(src)
                .map_err(|e| format!("Cannot read source '{}': {e}", src.display()))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = src
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("item")
                .to_string();

            if meta.is_dir() {
                writer
                    .add_directory(format!("{name}/"), options)
                    .map_err(|e| e.to_string())?;
                add_fs_dir_recursive(&mut writer, src, &name, options)?;
            } else if meta.is_file() {
                writer
                    .start_file(&name, options)
                    .map_err(|e| e.to_string())?;
                let mut f = File::open(src).map_err(|e| e.to_string())?;
                io::copy(&mut f, &mut writer).map_err(|e| e.to_string())?;
            }
        }
        writer.finish().map_err(|e| e.to_string())?;
    }

    persist_or_split_archive(tmp, dst_zip, volume_size_bytes)
}

/// Compress one or more local files/folders into an atomically written `.zip` archive
/// (unencrypted when `password` is `None`/empty, or standard WinZip AE-2 AES-256 when provided).
pub fn zip_paths_to_file_with_password(
    src_paths: &[PathBuf],
    dst_zip: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    Ok(zip_paths_to_volumes_with_password(src_paths, dst_zip, password, None)?.total_bytes)
}

/// Compress one or more local files/folders into an atomically written unencrypted `.zip` archive.
pub fn zip_paths_to_file(src_paths: &[PathBuf], dst_zip: &Path) -> Result<u64, String> {
    zip_paths_to_file_with_password(src_paths, dst_zip, None)
}

fn copy_tree_no_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("Cannot read source '{}': {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            copy_tree_no_symlinks(&entry.path(), &dst.join(name))?;
        }
    } else if meta.is_file() {
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        fs::copy(src, dst).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Compress one or more local files/folders into an atomically written `.7z` archive
/// (optionally encrypted with AES-256 + encrypted headers and optionally split into `.7z.001/.002/...` volumes).
pub fn sevenz_paths_to_volumes_with_password(
    src_paths: &[PathBuf],
    dst_7z: &Path,
    password: Option<&str>,
    volume_size_bytes: Option<u64>,
) -> Result<ArchiveCreateResult, String> {
    if src_paths.is_empty() {
        return Err("No source files or folders selected to compress".to_string());
    }
    let parent = dst_7z
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    // Stage into a private RAII TempDir (skipping symlinks) so multi-file & folder names
    // are preserved identically inside the .7z archive and automatically cleaned up on drop.
    let stage = TempDir::new_in(parent).map_err(|e| e.to_string())?;
    for src in src_paths {
        let name = src
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("item");
        copy_tree_no_symlinks(src, &stage.path().join(name))?;
    }

    let tmp = NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    {
        let out_file = tmp.as_file().try_clone().map_err(|e| e.to_string())?;
        if let Some(pw) = password.filter(|p| !p.is_empty()) {
            sevenz_rust::compress_encypted(stage.path(), out_file, sevenz_rust::Password::from(pw))
                .map_err(|e| format!("Failed creating encrypted 7z archive: {e}"))?;
        } else {
            sevenz_rust::compress(stage.path(), out_file)
                .map_err(|e| format!("Failed creating 7z archive: {e}"))?;
        }
    }
    drop(stage);

    persist_or_split_archive(tmp, dst_7z, volume_size_bytes)
}

/// Compress one or more local files/folders into an atomically written `.7z` archive
/// (LZMA2 unencrypted when `password` is `None`/empty, or standard 7z AES-256 + encrypted headers when provided).
pub fn sevenz_paths_to_file_with_password(
    src_paths: &[PathBuf],
    dst_7z: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    Ok(sevenz_paths_to_volumes_with_password(src_paths, dst_7z, password, None)?.total_bytes)
}

fn export_vault_dir_into_zip<W: Write + io::Seek>(
    vault: &Vault,
    vault_dir: &str,
    prefix: &str,
    writer: &mut ZipWriter<W>,
    options: SimpleFileOptions,
    scratch: &Path,
) -> Result<(), String> {
    let entries = vault.list_dir(vault_dir).map_err(|e| e.to_string())?;
    for entry in entries {
        match entry.kind {
            EntryKind::Directory => {
                let zip_dir = if prefix.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{prefix}/{}", entry.name)
                };
                writer
                    .add_directory(format!("{zip_dir}/"), options)
                    .map_err(|e| e.to_string())?;
                export_vault_dir_into_zip(vault, &entry.path, &zip_dir, writer, options, scratch)?;
            }
            EntryKind::File => {
                let zip_name = if prefix.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{prefix}/{}", entry.name)
                };
                let tmp_item = scratch.join(format!("item_{}", uuid::Uuid::new_v4().simple()));
                vault
                    .export_file(&entry.path, &tmp_item, None)
                    .map_err(|e| e.to_string())?;
                writer
                    .start_file(&zip_name, options)
                    .map_err(|e| e.to_string())?;
                let copy_res = (|| -> io::Result<()> {
                    let mut f = File::open(&tmp_item)?;
                    io::copy(&mut f, writer)?;
                    Ok(())
                })();
                let _ = fs::remove_file(&tmp_item);
                copy_res.map_err(|e| e.to_string())?;
            }
            EntryKind::Unreadable => {}
        }
    }
    Ok(())
}

/// Export an unlocked vault directory (or `"/"` for the entire vault) directly into an atomic `.zip`.
pub fn export_vault_to_zip(
    vault: &Vault,
    src_vault_dir: &str,
    dst_zip: &Path,
) -> Result<u64, String> {
    let parent = dst_zip
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let scratch = TempDir::new_in(parent).map_err(|e| e.to_string())?;
    let tmp = NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    {
        let mut writer = ZipWriter::new(tmp.as_file());
        let trimmed = src_vault_dir.trim_matches('/');
        let root_prefix = trimmed.rsplit('/').next().unwrap_or("").to_string();
        if !root_prefix.is_empty() {
            writer
                .add_directory(format!("{root_prefix}/"), options)
                .map_err(|e| e.to_string())?;
        }
        export_vault_dir_into_zip(
            vault,
            src_vault_dir,
            &root_prefix,
            &mut writer,
            options,
            scratch.path(),
        )?;
        writer.finish().map_err(|e| e.to_string())?;
    }

    finish_atomic_file(tmp, dst_zip)
}

/// Extract a `.zip` archive (unencrypted or AES-256/ZipCrypto password-protected) into `dst_dir`
/// with Zip-Slip, symlink, and size-bomb guards.
pub fn extract_zip_to_dir(
    src_zip: &Path,
    dst_dir: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    crate::path_guard::reject_symlink(dst_dir)?;
    fs::create_dir_all(dst_dir).map_err(|e| e.to_string())?;
    let file = File::open(src_zip).map_err(|e| format!("Failed to open ZIP archive: {e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("Invalid ZIP archive: {e}"))?;

    if archive.len() > MAX_EXTRACTED_FILES {
        return Err(format!(
            "Archive contains too many entries ({} > {})",
            archive.len(),
            MAX_EXTRACTED_FILES
        ));
    }

    let pw_opt = password.filter(|p| !p.is_empty());
    let mut total_bytes = 0u64;
    for i in 0..archive.len() {
        let mut entry = if let Some(pw) = pw_opt {
            archive.by_index_decrypt(i, pw.as_bytes()).map_err(|e| {
                format!("Failed to decrypt ZIP entry (invalid password or corrupted archive): {e}")
            })?
        } else {
            match archive.by_index(i) {
                Ok(e) => e,
                Err(zip::result::ZipError::UnsupportedArchive(msg))
                    if msg.to_ascii_lowercase().contains("password") =>
                {
                    return Err(
                        "This ZIP archive is password-protected. Enter the password to decrypt it."
                            .to_string(),
                    );
                }
                Err(e) => return Err(e.to_string()),
            }
        };

        // Block Unix symlink entries (POSIX S_IFMT == S_IFLNK = 0o120000)
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170000) == 0o120000)
        {
            return Err(format!(
                "Unsafe symlink entry in ZIP archive rejected: {}",
                entry.name()
            ));
        }
        let raw_name = entry.name().to_string();
        let rel = sanitize_archive_rel_path(&raw_name)?;
        let out_path = dst_dir.join(rel);
        crate::path_guard::reject_symlink_chain(dst_dir, &out_path)?;

        if entry.is_dir() {
            fs::create_dir_all(&out_path).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        crate::path_guard::reject_symlink_chain(dst_dir, &out_path)?;

        let remaining = MAX_EXTRACTED_TOTAL_BYTES.saturating_sub(total_bytes);
        let mut limited = (&mut entry).take(remaining.saturating_add(1));
        let mut out_file = File::create(&out_path).map_err(|e| e.to_string())?;
        let copied = io::copy(&mut limited, &mut out_file).map_err(|e| {
            let _ = fs::remove_file(&out_path);
            format!("Failed to extract ZIP entry (wrong password or corrupted data): {e}")
        })?;
        if copied > remaining {
            let _ = fs::remove_file(&out_path);
            return Err("ZIP archive exceeds maximum safe uncompressed size (2 GiB)".to_string());
        }
        total_bytes = total_bytes.saturating_add(copied);
    }
    Ok(total_bytes)
}

/// Extract a `.7z` archive (unencrypted or AES-256 password-protected) into `dst_dir`
/// using pure-Rust `sevenz-rust` with Zip-Slip & symlink guards.
pub fn extract_7z_to_dir(
    src_7z: &Path,
    dst_dir: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    crate::path_guard::reject_symlink(dst_dir)?;
    fs::create_dir_all(dst_dir).map_err(|e| e.to_string())?;
    let file = File::open(src_7z).map_err(|e| format!("Failed to open 7z archive: {e}"))?;
    let pwd = match password.filter(|p| !p.is_empty()) {
        Some(pw) => sevenz_rust::Password::from(pw),
        None => sevenz_rust::Password::empty(),
    };
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;

    sevenz_rust::decompress_with_extract_fn_and_password(file, dst_dir, pwd, |entry, reader, _| {
        file_count += 1;
        if file_count > MAX_EXTRACTED_FILES {
            return Err(sevenz_rust::Error::other(
                "Archive contains too many entries",
            ));
        }
        let raw_name = entry.name();
        if entry.is_directory() && (raw_name.is_empty() || raw_name == "." || raw_name == "./") {
            return Ok(true);
        }
        let rel = sanitize_archive_rel_path(raw_name)
            .map_err(|_| sevenz_rust::Error::other("Unsafe archive entry path blocked"))?;
        let out_path = dst_dir.join(rel);
        crate::path_guard::reject_symlink_chain(dst_dir, &out_path).map_err(|_| {
            sevenz_rust::Error::other("Symlink component blocked during extraction")
        })?;
        if entry.is_directory() {
            fs::create_dir_all(&out_path)?;
            return Ok(true);
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        crate::path_guard::reject_symlink_chain(dst_dir, &out_path).map_err(|_| {
            sevenz_rust::Error::other("Symlink component blocked during extraction")
        })?;
        let remaining = MAX_EXTRACTED_TOTAL_BYTES.saturating_sub(total_bytes);
        let mut limited = reader.take(remaining.saturating_add(1));
        let mut out_file = File::create(&out_path)?;
        let copied = io::copy(&mut limited, &mut out_file)?;
        if copied > remaining {
            let _ = fs::remove_file(&out_path);
            return Err(sevenz_rust::Error::other(
                "7z archive exceeds maximum safe uncompressed size (2 GiB)",
            ));
        }
        total_bytes = total_bytes.saturating_add(copied);
        Ok(true)
    })
    .map_err(|e| format!("Failed to extract 7z archive (check password if encrypted): {e}"))?;

    Ok(total_bytes)
}

/// Extract a `.rar` archive (RAR 1.3–4.x, RAR5, RAR7 — plain, encrypted, `-hp` encrypted headers,
/// or multi-volume `.part1.rar` / `.r00`) using pure-Rust `rar-rs` with Zip-Slip, symlink, and 2 GiB bomb guards.
pub fn extract_rar_to_dir(
    src_rar: &Path,
    dst_dir: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    crate::path_guard::reject_symlink(dst_dir)?;
    fs::create_dir_all(dst_dir).map_err(|e| e.to_string())?;

    let mut open_opts = rar_rs::OpenOptions::new().max_kdf_strength(20);
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        open_opts = open_opts.password(pw);
    }

    let mut reader = rar_rs::ArchiveReader::open_with(src_rar, open_opts).map_err(|e| {
        format!("Failed to open RAR archive (check password or ensure all volume parts are present): {e}")
    })?;

    let entry_count = reader.entries().count();
    if entry_count > MAX_EXTRACTED_FILES {
        return Err(format!(
            "RAR archive contains too many entries ({entry_count} > {MAX_EXTRACTED_FILES})"
        ));
    }

    let extract_opts = rar_rs::ExtractOptions {
        safe_paths: true,
        skip_links: true,
        allow_unsafe_links: false,
        keep_broken: false,
        max_unpacked_bytes: Some(MAX_EXTRACTED_TOTAL_BYTES),
        max_total_unpacked_bytes: Some(MAX_EXTRACTED_TOTAL_BYTES),
        max_kdf_strength: 20,
        ..Default::default()
    };

    let report = reader
        .extract_all_with_options(dst_dir, extract_opts)
        .map_err(|e| {
            format!("Failed to decrypt/extract RAR archive (wrong password, missing volume, or corrupted data): {e}")
        })?;

    let mut total_bytes = 0u64;
    for path in report.written() {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
    }
    Ok(total_bytes)
}

/// Detect a 7-Zip numeric split suffix (`.001`, `.002`, ..., `.0001`) and return `(base_name, part_number, width)`.
fn parse_numeric_split_suffix(file_name: &str) -> Option<(String, usize, usize)> {
    let (base, ext) = file_name.rsplit_once('.')?;
    if base.is_empty() || ext.len() < 3 || !ext.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let idx = ext.parse::<usize>().ok()?;
    if idx == 0 {
        return None;
    }
    Some((base.to_string(), idx, ext.len()))
}

fn collect_sibling_numeric_volumes(any_part: &Path) -> Result<Option<Vec<PathBuf>>, String> {
    let Some(file_name) = any_part.file_name().and_then(|s| s.to_str()) else {
        return Ok(None);
    };
    let Some((base, picked_idx, width)) = parse_numeric_split_suffix(file_name) else {
        return Ok(None);
    };
    let parent = any_part
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let first_path = parent.join(format!("{base}.{:0width$}", 1, width = width));
    if !first_path.exists() {
        return Err(format!(
            "Missing first split volume '{base}.{:0width$}' in the same folder. Place all volumes together or select all volume parts.",
            1,
            width = width
        ));
    }

    let mut parts = Vec::new();
    for idx in 1..=MAX_SPLIT_VOLUMES {
        let candidate = parent.join(format!("{base}.{idx:0width$}", width = width));
        if candidate.exists() {
            parts.push(candidate);
        } else {
            if idx <= picked_idx {
                return Err(format!(
                    "Missing split volume '{base}.{idx:0width$}' — all sequential parts are required to decrypt/extract.",
                    width = width
                ));
            }
            break;
        }
    }
    Ok(Some(parts))
}

fn reassemble_volumes_to_temp(
    parts: &[PathBuf],
    scratch_dir: &Path,
) -> Result<NamedTempFile, String> {
    let mut tmp = NamedTempFile::new_in(scratch_dir)
        .map_err(|e| format!("Failed creating temp reassembly file: {e}"))?;
    let mut total = 0u64;
    let mut buf = vec![0u8; 256 * 1024];

    for part in parts {
        crate::path_guard::reject_symlink(part)?;
        let mut f = File::open(part)
            .map_err(|e| format!("Failed opening volume '{}': {e}", part.display()))?;
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("Failed reading volume '{}': {e}", part.display()))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_COMBINED_VOLUME_BYTES {
                return Err("Combined archive volumes exceed 8 GiB safety limit".to_string());
            }
            tmp.as_file_mut()
                .write_all(&buf[..n])
                .map_err(|e| format!("Failed writing reassembled archive: {e}"))?;
        }
    }
    tmp.as_file_mut()
        .flush()
        .map_err(|e| format!("Failed flushing reassembled archive: {e}"))?;
    tmp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("Failed rewinding reassembled archive: {e}"))?;
    Ok(tmp)
}

fn extract_single_file_by_magic(
    src_archive: &Path,
    dst_dir: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    let ext = src_archive
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if ext == "7z" {
        return extract_7z_to_dir(src_archive, dst_dir, password);
    }
    if ext == "zip" {
        return extract_zip_to_dir(src_archive, dst_dir, password);
    }
    if ext == "rar"
        || (ext.starts_with('r') && ext.len() == 3 && ext[1..].chars().all(|c| c.is_ascii_digit()))
    {
        return extract_rar_to_dir(src_archive, dst_dir, password);
    }

    // Fallback: inspect magic bytes
    let mut header = [0u8; 8];
    let mut f = File::open(src_archive).map_err(|e| format!("Failed to open archive: {e}"))?;
    let n = f.read(&mut header).map_err(|e| e.to_string())?;
    if n >= 6 && header[..6] == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        extract_7z_to_dir(src_archive, dst_dir, password)
    } else if n >= 2 && header[0] == b'P' && header[1] == b'K' {
        extract_zip_to_dir(src_archive, dst_dir, password)
    } else if n >= 7 && &header[..7] == b"Rar!\x1A\x07\x00"
        || (n >= 8 && &header[..8] == b"Rar!\x1A\x07\x01\x00")
    {
        extract_rar_to_dir(src_archive, dst_dir, password)
    } else {
        Err(
            "Unsupported archive format (expected .zip, .7z, .rar, or split .001/.002 volumes)"
                .to_string(),
        )
    }
}

/// Extract `.zip`, `.7z`, `.rar`, or multi-volume archives (`.7z.001`, `.zip.001`, `.part1.rar`, `.r00`)
/// with optional password, auto-discovering sibling volumes in the same folder.
pub fn extract_archive_auto(
    src_archive: &Path,
    dst_dir: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    if let Some(parts) = collect_sibling_numeric_volumes(src_archive)? {
        let scratch = TempDir::new().map_err(|e| e.to_string())?;
        let reassembled = reassemble_volumes_to_temp(&parts, scratch.path())?;
        return extract_single_file_by_magic(reassembled.path(), dst_dir, password);
    }
    extract_single_file_by_magic(src_archive, dst_dir, password)
}

/// Extract one or more explicitly selected archive volume parts (ideal for mobile Android/iOS SAF
/// where selecting multiple `.001/.002` or `.part1.rar/.part2.rar` files guarantees all parts are readable).
pub fn extract_archive_parts(
    parts: &[PathBuf],
    dst_dir: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
    if parts.is_empty() {
        return Err("No archive file selected".to_string());
    }
    if parts.len() == 1 {
        return extract_archive_auto(&parts[0], dst_dir, password);
    }

    // Check if all selected parts are numeric split volumes (.001, .002, ...)
    let mut parsed_numeric: Vec<(usize, PathBuf)> = Vec::with_capacity(parts.len());
    let mut all_numeric = true;
    for p in parts {
        if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if let Some((_, idx, _)) = parse_numeric_split_suffix(name) {
                parsed_numeric.push((idx, p.clone()));
                continue;
            }
        }
        all_numeric = false;
        break;
    }

    if all_numeric {
        parsed_numeric.sort_by_key(|(idx, _)| *idx);
        for (expected_idx, (actual_idx, _)) in (1..=parsed_numeric.len()).zip(parsed_numeric.iter())
        {
            if *actual_idx != expected_idx {
                return Err(format!(
                    "Missing split volume part #{expected_idx:03} (got #{actual_idx:03}). Select all consecutive parts."
                ));
            }
        }
        let ordered: Vec<PathBuf> = parsed_numeric.into_iter().map(|(_, p)| p).collect();
        let scratch = TempDir::new().map_err(|e| e.to_string())?;
        let reassembled = reassemble_volumes_to_temp(&ordered, scratch.path())?;
        return extract_single_file_by_magic(reassembled.path(), dst_dir, password);
    }

    // Multi-volume RAR set selected explicitly: stage into a single TempDir with original filenames
    // so rar-rs's native volume discovery resolves all parts even if Android/iOS staged them separately.
    let stage = TempDir::new().map_err(|e| e.to_string())?;
    let mut staged_paths = Vec::with_capacity(parts.len());
    for p in parts {
        crate::path_guard::reject_symlink(p)?;
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Invalid volume filename".to_string())?;
        let dst_p = stage.path().join(name);
        fs::copy(p, &dst_p).map_err(|e| format!("Failed staging volume '{name}': {e}"))?;
        staged_paths.push(dst_p);
    }
    staged_paths.sort();

    // Prefer `.part1.rar` / `.part01.rar` or `.rar` as the entry volume for rar-rs
    let first_rar = staged_paths
        .iter()
        .find(|p| {
            let low = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            low.ends_with(".part1.rar")
                || low.ends_with(".part01.rar")
                || low.ends_with(".part001.rar")
        })
        .or_else(|| {
            staged_paths.iter().find(|p| {
                p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("rar"))
            })
        })
        .unwrap_or(&staged_paths[0]);

    extract_single_file_by_magic(first_rar, dst_dir, password)
}

fn import_extracted_dir_into_vault(
    vault: &Vault,
    src_dir: &Path,
    dst_vault_dir: &str,
) -> Result<u64, String> {
    let mut total = 0u64;
    let base = dst_vault_dir.trim_end_matches('/');
    let entries = fs::read_dir(src_dir).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let target = if base.is_empty() {
            format!("/{name}")
        } else {
            format!("{base}/{name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let _ = vault.create_dir(&target);
            total = total.saturating_add(import_extracted_dir_into_vault(vault, &path, &target)?);
        } else if meta.is_file() {
            let written = vault
                .import_file(&path, &target, None)
                .map_err(|e| e.to_string())?;
            total = total.saturating_add(written);
        }
    }
    Ok(total)
}

/// Extract a `.zip`, `.7z`, `.rar`, or split-volume archive into a temporary RAII directory and encrypt all contents into `vault`.
pub fn import_archive_into_vault(
    vault: &Vault,
    src_archive: &Path,
    dst_vault_dir: &str,
) -> Result<u64, String> {
    let tmp_dir = TempDir::new().map_err(|e| e.to_string())?;
    let _ = extract_archive_auto(src_archive, tmp_dir.path(), None)?;
    import_extracted_dir_into_vault(vault, tmp_dir.path(), dst_vault_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_incompressible(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state & 0xFF) as u8);
        }
        out
    }

    #[test]
    fn sanitize_blocks_zip_slip_traversal() {
        assert!(sanitize_archive_rel_path("../evil.txt").is_err());
        assert!(sanitize_archive_rel_path("a/../../evil.txt").is_err());
        assert!(sanitize_archive_rel_path("/etc/passwd").is_err());
        assert!(sanitize_archive_rel_path("folder/file\0.txt").is_err());
        assert_eq!(
            sanitize_archive_rel_path("docs/2026/report.txt").unwrap(),
            PathBuf::from("docs/2026/report.txt")
        );
    }

    #[test]
    fn zip_compress_and_extract_roundtrip() {
        let dir = TempDir::new().unwrap();
        let src_folder = dir.path().join("sample_folder");
        fs::create_dir_all(src_folder.join("sub")).unwrap();
        fs::write(src_folder.join("hello.txt"), b"synthetic-vault-data-123").unwrap();
        fs::write(src_folder.join("sub/nested.bin"), vec![42u8; 4096]).unwrap();

        let archive_path = dir.path().join("bundle.zip");
        let zip_bytes = zip_paths_to_file(&[src_folder], &archive_path).unwrap();
        assert!(zip_bytes > 0);
        assert!(archive_path.exists());

        let out_dir = dir.path().join("restored");
        let extracted = extract_archive_auto(&archive_path, &out_dir, None).unwrap();
        assert_eq!(extracted, 24 + 4096);
        assert_eq!(
            fs::read(out_dir.join("sample_folder/hello.txt")).unwrap(),
            b"synthetic-vault-data-123"
        );
        assert_eq!(
            fs::read(out_dir.join("sample_folder/sub/nested.bin")).unwrap(),
            vec![42u8; 4096]
        );
    }

    #[test]
    fn zip_aes256_encrypted_roundtrip_and_wrong_password_rejected() {
        let dir = TempDir::new().unwrap();
        let src_folder = dir.path().join("secret_docs");
        fs::create_dir_all(&src_folder).unwrap();
        fs::write(src_folder.join("note.txt"), b"encrypted-zip-payload-2026").unwrap();

        let enc_zip = dir.path().join("protected.zip");
        let sz =
            zip_paths_to_file_with_password(&[src_folder], &enc_zip, Some("StrongZipPass2026!"))
                .unwrap();
        assert!(sz > 0);

        let out_no_pw = dir.path().join("out_no_pw");
        assert!(extract_archive_auto(&enc_zip, &out_no_pw, None).is_err());

        let out_bad_pw = dir.path().join("out_bad_pw");
        assert!(extract_archive_auto(&enc_zip, &out_bad_pw, Some("WrongPassword")).is_err());

        let out_ok = dir.path().join("out_ok");
        let extracted =
            extract_archive_auto(&enc_zip, &out_ok, Some("StrongZipPass2026!")).unwrap();
        assert_eq!(extracted, 26);
        assert_eq!(
            fs::read(out_ok.join("secret_docs/note.txt")).unwrap(),
            b"encrypted-zip-payload-2026"
        );
    }

    #[test]
    fn sevenz_plain_and_aes256_encrypted_roundtrip() {
        let dir = TempDir::new().unwrap();
        let src_folder = dir.path().join("archive_7z_src");
        fs::create_dir_all(src_folder.join("nested")).unwrap();
        fs::write(src_folder.join("readme.txt"), b"hello-7z-world").unwrap();
        fs::write(src_folder.join("nested/data.bin"), vec![0xABu8; 2048]).unwrap();

        let plain_7z = dir.path().join("plain.7z");
        let sz_plain =
            sevenz_paths_to_file_with_password(std::slice::from_ref(&src_folder), &plain_7z, None)
                .unwrap();
        assert!(sz_plain > 0);
        let out_plain = dir.path().join("out_plain_7z");
        let ext_plain = extract_archive_auto(&plain_7z, &out_plain, None).unwrap();
        assert_eq!(ext_plain, 14 + 2048);

        let enc_7z = dir.path().join("secret.7z");
        let sz_enc = sevenz_paths_to_file_with_password(
            &[src_folder],
            &enc_7z,
            Some("SevenZStrongPass2026!"),
        )
        .unwrap();
        assert!(sz_enc > 0);

        let out_wrong = dir.path().join("out_wrong_7z");
        assert!(extract_archive_auto(&enc_7z, &out_wrong, Some("BadPassword")).is_err());

        let out_ok = dir.path().join("out_ok_7z");
        let ext_ok = extract_archive_auto(&enc_7z, &out_ok, Some("SevenZStrongPass2026!")).unwrap();
        assert_eq!(ext_ok, 14 + 2048);
        assert_eq!(
            fs::read(out_ok.join("archive_7z_src/nested/data.bin")).unwrap(),
            vec![0xABu8; 2048]
        );
    }

    #[test]
    fn split_volumes_encrypted_zip_and_7z_roundtrip_and_missing_part_error() {
        let dir = TempDir::new().unwrap();
        let payload = synthetic_incompressible(220 * 1024); // ~220 KiB incompressible -> 4 volumes at 64 KiB
        let src_file = dir.path().join("large_synthetic.bin");
        fs::write(&src_file, &payload).unwrap();

        // 1. Encrypted split ZIP (.zip.001 .. .zip.004)
        let zip_base = dir.path().join("split_bundle.zip");
        let zip_res = zip_paths_to_volumes_with_password(
            std::slice::from_ref(&src_file),
            &zip_base,
            Some("SplitZipSecret2026!"),
            Some(MIN_SPLIT_VOLUME_BYTES),
        )
        .unwrap();
        assert!(
            zip_res.volume_count >= 3,
            "expected >=3 volumes, got {}",
            zip_res.volume_count
        );
        assert!(zip_res.primary_path.ends_with(".zip.001"));

        let out_zip = dir.path().join("out_split_zip");
        let extracted = extract_archive_auto(
            Path::new(&zip_res.primary_path),
            &out_zip,
            Some("SplitZipSecret2026!"),
        )
        .unwrap();
        assert_eq!(extracted, payload.len() as u64);
        assert_eq!(
            fs::read(out_zip.join("large_synthetic.bin")).unwrap(),
            payload
        );

        // Wrong password on split ZIP fails
        let out_zip_bad = dir.path().join("out_split_zip_bad");
        assert!(extract_archive_auto(
            Path::new(&zip_res.primary_path),
            &out_zip_bad,
            Some("WrongPass")
        )
        .is_err());

        // 2. Encrypted split 7z (.7z.001 .. .7z.004)
        let sz_base = dir.path().join("split_bundle.7z");
        let sz_res = sevenz_paths_to_volumes_with_password(
            std::slice::from_ref(&src_file),
            &sz_base,
            Some("Split7zSecret2026!"),
            Some(MIN_SPLIT_VOLUME_BYTES),
        )
        .unwrap();
        assert!(sz_res.volume_count >= 3);
        assert!(sz_res.primary_path.ends_with(".7z.001"));

        // Extracting by selecting part .002 auto-discovers .001..N cleanly!
        let out_7z = dir.path().join("out_split_7z");
        let extracted_7z = extract_archive_auto(
            Path::new(&sz_res.volume_paths[1]),
            &out_7z,
            Some("Split7zSecret2026!"),
        )
        .unwrap();
        assert_eq!(extracted_7z, payload.len() as u64);
        assert_eq!(
            fs::read(out_7z.join("large_synthetic.bin")).unwrap(),
            payload
        );

        // Explicit multi-part extraction (mobile SAF mode) also succeeds
        let out_7z_parts = dir.path().join("out_split_7z_parts");
        let part_pbs: Vec<PathBuf> = sz_res
            .volume_paths
            .iter()
            .rev()
            .map(PathBuf::from)
            .collect();
        let extracted_parts =
            extract_archive_parts(&part_pbs, &out_7z_parts, Some("Split7zSecret2026!")).unwrap();
        assert_eq!(extracted_parts, payload.len() as u64);

        // Missing .001 part returns clear error
        fs::remove_file(&sz_res.volume_paths[0]).unwrap();
        let out_missing = dir.path().join("out_missing");
        let err = extract_archive_auto(
            Path::new(&sz_res.volume_paths[1]),
            &out_missing,
            Some("Split7zSecret2026!"),
        )
        .unwrap_err();
        assert!(err.contains("Missing first split volume"));
    }

    #[test]
    fn rar5_encrypted_and_multivolume_decrypt_roundtrip() {
        let dir = TempDir::new().unwrap();
        let payload = synthetic_incompressible(180 * 1024);
        let rar_path = dir.path().join("secret_multi.rar");

        // Build a real encrypted multi-volume RAR5 archive with encrypted headers (-hp)
        let w_opts = rar_rs::WriterOptions::new()
            .password("RarQuantumPass2026!")
            .encrypt_headers(true)
            .volume_size(80 * 1024);
        let mut writer = rar_rs::ArchiveWriter::create_with(&rar_path, w_opts).unwrap();
        writer
            .add_bytes(
                "vault/doc.bin",
                &payload,
                rar_rs::EntryWriteOptions::new().compression_level(rar_rs::CompressionLevel::STORE),
            )
            .unwrap();
        let report = writer.finish().unwrap();
        let first_vol = report.volume_paths().first().unwrap().clone();
        assert!(
            report.volume_paths().len() >= 2,
            "expected multi-volume RAR5"
        );

        // Wrong password fails
        let out_bad = dir.path().join("rar_bad");
        assert!(extract_archive_auto(&first_vol, &out_bad, Some("WrongRarPass")).is_err());

        // Correct password decrypts and reassembles all RAR5 volumes cleanly
        let out_ok = dir.path().join("rar_ok");
        let extracted =
            extract_archive_auto(&first_vol, &out_ok, Some("RarQuantumPass2026!")).unwrap();
        assert_eq!(extracted, payload.len() as u64);
        assert_eq!(fs::read(out_ok.join("vault/doc.bin")).unwrap(), payload);
    }

    #[test]
    fn zip_rejects_unix_symlink_entries() {
        let dir = TempDir::new().unwrap();
        let bad_zip = dir.path().join("evil_symlink.zip");
        {
            let file = File::create(&bad_zip).unwrap();
            let mut writer = ZipWriter::new(file);
            writer
                .add_symlink("escape_link", "/etc/passwd", SimpleFileOptions::default())
                .unwrap();
            writer.finish().unwrap();
        }
        let out_dir = dir.path().join("out");
        let err = extract_zip_to_dir(&bad_zip, &out_dir, None)
            .expect_err("symlink entry must be rejected");
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert!(!out_dir.join("escape_link").exists());
    }
}
