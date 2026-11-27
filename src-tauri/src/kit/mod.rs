use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use cipherkit_core::{generate_recovery_kit_pdf, GeneratedKitMeta, RecoveryKitRequest};
use serde::Serialize;
use tauri::{AppHandle, Manager};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::path_guard;

#[derive(Debug, Clone, Serialize)]
pub struct KitPreviewResult {
    pub meta: GeneratedKitMeta,
    pub pdf_base64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct KitSavedResult {
    pub saved_path: String,
    pub meta: GeneratedKitMeta,
}

fn resolve_io_path(app: &AppHandle, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Output path cannot be empty".to_string());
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

fn write_atomic(app: &AppHandle, path: &Path, bytes: &[u8]) -> Result<(), String> {
    path_guard::validate_user_io_path(app, path)?;
    path_guard::reject_symlink(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create output folder: {e}"))?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("kit"),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let mut f = File::create(&tmp_path).map_err(|e| format!("Failed to create temp PDF: {e}"))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to write PDF atomically: {e}")
    })?;
    drop(f);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed to finalize PDF file: {e}")
    })
}

fn default_kit_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .document_dir()
        .map(|d| d.join("CipherKit"))
        .or_else(|_| app.path().app_local_data_dir().map(|d| d.join("cipherkit")))
        .map_err(|e| format!("Failed to resolve CipherKit output dir: {e}"))?;
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create CipherKit folder: {e}"))?;
    Ok(dir)
}

#[tauri::command]
pub fn kit_default_output_dir(app: AppHandle) -> Result<String, String> {
    Ok(default_kit_dir(&app)?.to_string_lossy().to_string())
}

#[tauri::command]
pub fn kit_generate_pdf_preview(req: RecoveryKitRequest) -> Result<KitPreviewResult, String> {
    let (bytes, meta) = generate_recovery_kit_pdf(&req).map_err(|e| e.to_string())?;
    let bytes = Zeroizing::new(bytes);
    Ok(KitPreviewResult {
        meta,
        pdf_base64: B64.encode(bytes.as_slice()),
    })
}

#[tauri::command]
pub fn kit_save_pdf(
    app: AppHandle,
    req: RecoveryKitRequest,
    dst_path: Option<String>,
) -> Result<KitSavedResult, String> {
    let (bytes, meta) = generate_recovery_kit_pdf(&req).map_err(|e| e.to_string())?;
    let bytes = Zeroizing::new(bytes);
    let safe_base = req
        .vault_name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string();
    let default_name = if safe_base.is_empty() {
        format!("CipherKit-{}.pdf", meta.document_id)
    } else {
        format!("CipherKit-{}-{}.pdf", safe_base, meta.document_id)
    };

    let dst = match dst_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => {
            let pb = resolve_io_path(&app, custom)?;
            if pb.is_dir() {
                pb.join(&default_name)
            } else if pb
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
            {
                pb
            } else {
                pb.with_extension("pdf")
            }
        }
        None => default_kit_dir(&app)?.join(&default_name),
    };

    write_atomic(&app, &dst, bytes.as_slice())?;
    Ok(KitSavedResult {
        saved_path: dst.to_string_lossy().to_string(),
        meta,
    })
}

/// Securely zero-overwrite and delete a generated `.pdf` file after printing (OPSEC M-02).
#[tauri::command]
pub fn kit_secure_delete_pdf(app: AppHandle, path: String) -> Result<bool, String> {
    let pb = resolve_io_path(&app, &path)?;
    if !pb
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
    {
        return Err("Only .pdf recovery kit files may be securely deleted here".to_string());
    }
    if pb.is_file() {
        path_guard::secure_zero_unlink(&pb);
        Ok(true)
    } else {
        Ok(false)
    }
}
