//! Pure-Rust cross-platform ZIP & 7z archive support for CipherVault.
//!
//! Works identically across iOS, Android, Windows, and Linux with zero C dependencies
//! and strict Zip-Slip / path-traversal protection + atomic output writes.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use cvz_core::{EntryKind, Vault};
use tempfile::{NamedTempFile, TempDir};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MAX_EXTRACTED_FILES: usize = 20_000;
const MAX_EXTRACTED_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB safety cap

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
/// (unencrypted when `password` is `None`/empty, or standard WinZip AE-2 AES-256 when provided).
pub fn zip_paths_to_file_with_password(
    src_paths: &[PathBuf],
    dst_zip: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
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

    finish_atomic_file(tmp, dst_zip)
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
/// (LZMA2 unencrypted when `password` is `None`/empty, or standard 7z AES-256 + encrypted headers when provided).
pub fn sevenz_paths_to_file_with_password(
    src_paths: &[PathBuf],
    dst_7z: &Path,
    password: Option<&str>,
) -> Result<u64, String> {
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

    finish_atomic_file(tmp, dst_7z)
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

/// Extract either `.zip` or `.7z` archive (with optional password) based on file extension / magic bytes.
pub fn extract_archive_auto(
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

    // Fallback: inspect magic bytes
    let mut header = [0u8; 6];
    let mut f = File::open(src_archive).map_err(|e| format!("Failed to open archive: {e}"))?;
    let n = f.read(&mut header).map_err(|e| e.to_string())?;
    if n >= 6 && header == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        extract_7z_to_dir(src_archive, dst_dir, password)
    } else if n >= 2 && header[0] == b'P' && header[1] == b'K' {
        extract_zip_to_dir(src_archive, dst_dir, password)
    } else {
        Err("Unsupported archive format (expected .zip or .7z)".to_string())
    }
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

/// Extract a `.zip` or `.7z` archive into a temporary RAII directory and encrypt all contents into `vault`.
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

        // Plain 7z
        let plain_7z = dir.path().join("plain.7z");
        let sz_plain =
            sevenz_paths_to_file_with_password(std::slice::from_ref(&src_folder), &plain_7z, None)
                .unwrap();
        assert!(sz_plain > 0);
        let out_plain = dir.path().join("out_plain_7z");
        let ext_plain = extract_archive_auto(&plain_7z, &out_plain, None).unwrap();
        assert_eq!(ext_plain, 14 + 2048);
        assert_eq!(
            fs::read(out_plain.join("archive_7z_src/readme.txt")).unwrap(),
            b"hello-7z-world"
        );

        // AES-256 encrypted 7z (with encrypted headers)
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
