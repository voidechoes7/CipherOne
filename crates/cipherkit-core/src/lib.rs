#![forbid(unsafe_code)]

use std::fmt;
use std::fmt::Write as _;

use chrono::Utc;
use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_OWNER_CHARS: usize = 120;
pub const MAX_VAULT_NAME_CHARS: usize = 120;
pub const MAX_VAULT_LOCATION_CHARS: usize = 300;
pub const MAX_RECOVERY_KEY_CHARS: usize = 512;
pub const MAX_EMERGENCY_NOTES_CHARS: usize = 2_000;

#[derive(Debug, Error)]
pub enum KitError {
    #[error("Recovery kit title cannot be empty")]
    EmptyTitle,
    #[error("Field `{field}` exceeds maximum allowed length of {max} characters")]
    InputTooLong { field: &'static str, max: usize },
    #[error("QR payload is too large to encode safely (max 900 bytes)")]
    QrPayloadTooLarge,
    #[error("Failed to generate QR matrix: {0}")]
    QrError(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PaperSize {
    Letter,
    A4,
}

impl PaperSize {
    /// Returns `(width_pt, height_pt)` in standard 72 DPI PDF points.
    pub fn dimensions_pt(self) -> (f32, f32) {
        match self {
            PaperSize::Letter => (612.0, 792.0),
            PaperSize::A4 => (595.28, 841.89),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryKitRequest {
    pub title: String,
    pub owner_label: String,
    pub paper_size: PaperSize,
    pub vault_name: String,
    pub vault_location: String,
    pub recovery_key: String,
    pub public_key_or_fingerprint: String,
    pub include_bip39_grid: bool,
    pub include_master_password_box: bool,
    pub include_custody_tracker: bool,
    pub emergency_notes: String,
}

impl fmt::Debug for RecoveryKitRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKitRequest")
            .field("title", &self.title)
            .field("owner_label", &self.owner_label)
            .field("paper_size", &self.paper_size)
            .field("vault_name", &self.vault_name)
            .field("recovery_key", &"[REDACTED]")
            .field("include_bip39_grid", &self.include_bip39_grid)
            .field(
                "include_master_password_box",
                &self.include_master_password_box,
            )
            .field("include_custody_tracker", &self.include_custody_tracker)
            .finish()
    }
}

impl Drop for RecoveryKitRequest {
    fn drop(&mut self) {
        self.recovery_key.zeroize();
        self.emergency_notes.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedKitMeta {
    pub document_id: String,
    pub generated_utc: String,
    pub byte_len: usize,
    pub paper_size: PaperSize,
}

/// Convert UTF-8 text into safe PDF WinAnsiEncoding literal bytes (escapes `(`, `)`, `\`).
fn pdf_escape_winansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        let code = match ch {
            '\r' | '\n' | '\t' => ' ' as u32,
            c if (0x20..=0x7E).contains(&(c as u32)) => c as u32,
            // Common Spanish / Western European characters in WinAnsiEncoding (CP1252)
            '¡' => 0xA1,
            '¿' => 0xBF,
            'Á' => 0xC1,
            'É' => 0xC9,
            'Í' => 0xCD,
            'Ñ' => 0xD1,
            'Ó' => 0xD3,
            'Ú' => 0xDA,
            'Ü' => 0xDC,
            'á' => 0xE1,
            'é' => 0xE9,
            'í' => 0xED,
            'ñ' => 0xF1,
            'ó' => 0xF3,
            'ú' => 0xFA,
            'ü' => 0xFC,
            '·' | '•' => 0xB7,
            '—' | '–' => 0x2D,
            '→' => 0x3E,
            _ => '?' as u32,
        };
        match code {
            0x28 => out.push_str("\\("),
            0x29 => out.push_str("\\)"),
            0x5C => out.push_str("\\\\"),
            0x20..=0x7E => out.push(char::from(code as u8)),
            other => {
                let _ = write!(out, "\\{:03o}", other & 0xFF);
            }
        }
    }
    out
}

fn wrap_lines(text: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for raw_line in text.lines() {
        let mut current = String::new();
        for word in raw_line.split_whitespace() {
            if current.is_empty() {
                if word.chars().count() > max_chars {
                    let mut rest = word;
                    while !rest.is_empty() && lines.len() < max_lines {
                        let chunk: String = rest.chars().take(max_chars).collect();
                        let byte_len = chunk.len();
                        lines.push(chunk);
                        rest = &rest[byte_len..];
                    }
                } else {
                    current.push_str(word);
                }
            } else if current.chars().count() + 1 + word.chars().count() <= max_chars {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(current);
                if lines.len() >= max_lines {
                    return lines;
                }
                current = word.to_string();
            }
        }
        if !current.is_empty() && lines.len() < max_lines {
            lines.push(current);
        }
        if lines.len() >= max_lines {
            break;
        }
    }
    lines
}

#[derive(Clone, Copy)]
struct Rgb(f32, f32, f32);

fn draw_text(stream: &mut String, font: &str, size: f32, x: f32, y: f32, c: Rgb, text: &str) {
    let esc = pdf_escape_winansi(text);
    let _ = writeln!(
        stream,
        "BT /{font} {size:.2} Tf {:.3} {:.3} {:.3} rg 1 0 0 1 {x:.2} {y:.2} Tm ({esc}) Tj ET",
        c.0, c.1, c.2
    );
}

fn draw_rect_fill(stream: &mut String, x: f32, y: f32, w: f32, h: f32, c: Rgb) {
    let _ = writeln!(
        stream,
        "q {:.3} {:.3} {:.3} rg {x:.2} {y:.2} {w:.2} {h:.2} re f Q",
        c.0, c.1, c.2
    );
}

fn draw_rect_stroke(stream: &mut String, x: f32, y: f32, w: f32, h: f32, line_width: f32, c: Rgb) {
    let _ = writeln!(
        stream,
        "q {line_width:.2} w {:.3} {:.3} {:.3} RG {x:.2} {y:.2} {w:.2} {h:.2} re S Q",
        c.0, c.1, c.2
    );
}

fn draw_line(
    stream: &mut String,
    p1: (f32, f32),
    p2: (f32, f32),
    line_width: f32,
    c: Rgb,
    dashed: bool,
) {
    let dash = if dashed { "[2 2] 0 d " } else { "" };
    let _ = writeln!(
        stream,
        "q {dash}{line_width:.2} w {:.3} {:.3} {:.3} RG {:.2} {:.2} m {:.2} {:.2} l S Q",
        c.0, c.1, c.2, p1.0, p1.1, p2.0, p2.1
    );
}

fn draw_vector_qr(
    stream: &mut String,
    payload: &str,
    x: f32,
    y: f32,
    size_pt: f32,
) -> Result<(), KitError> {
    if payload.len() > 900 {
        return Err(KitError::QrPayloadTooLarge);
    }
    let code = QrCode::new(payload.as_bytes()).map_err(|e| KitError::QrError(e.to_string()))?;
    let modules = code.width();
    let quiet = 2usize;
    let total = modules + quiet * 2;
    let cell = size_pt / (total as f32);

    // Crisp white quiet-zone box + border
    draw_rect_fill(stream, x, y, size_pt, size_pt, Rgb(1.0, 1.0, 1.0));
    draw_rect_stroke(stream, x, y, size_pt, size_pt, 0.75, Rgb(0.75, 0.80, 0.86));

    stream.push_str("q 0.04 0.06 0.10 rg\n");
    for row in 0..modules {
        for col in 0..modules {
            if code[(col, row)] == Color::Dark {
                let px = x + ((col + quiet) as f32) * cell;
                let py = y + size_pt - ((row + quiet + 1) as f32) * cell;
                let _ = writeln!(stream, "{px:.2} {py:.2} {cell:.2} {cell:.2} re f");
            }
        }
    }
    stream.push_str("Q\n");
    Ok(())
}

/// Generate a complete, spec-compliant, 100% offline PDF 1.4 Emergency Recovery Kit.
pub fn generate_recovery_kit_pdf(
    req: &RecoveryKitRequest,
) -> Result<(Vec<u8>, GeneratedKitMeta), KitError> {
    let title = req.title.trim();
    if title.is_empty() {
        return Err(KitError::EmptyTitle);
    }
    if title.chars().count() > MAX_TITLE_CHARS {
        return Err(KitError::InputTooLong {
            field: "title",
            max: MAX_TITLE_CHARS,
        });
    }
    if req.owner_label.chars().count() > MAX_OWNER_CHARS {
        return Err(KitError::InputTooLong {
            field: "owner_label",
            max: MAX_OWNER_CHARS,
        });
    }
    if req.vault_name.chars().count() > MAX_VAULT_NAME_CHARS {
        return Err(KitError::InputTooLong {
            field: "vault_name",
            max: MAX_VAULT_NAME_CHARS,
        });
    }
    if req.vault_location.chars().count() > MAX_VAULT_LOCATION_CHARS {
        return Err(KitError::InputTooLong {
            field: "vault_location",
            max: MAX_VAULT_LOCATION_CHARS,
        });
    }
    if req.recovery_key.chars().count() > MAX_RECOVERY_KEY_CHARS {
        return Err(KitError::InputTooLong {
            field: "recovery_key",
            max: MAX_RECOVERY_KEY_CHARS,
        });
    }
    if req.emergency_notes.chars().count() > MAX_EMERGENCY_NOTES_CHARS {
        return Err(KitError::InputTooLong {
            field: "emergency_notes",
            max: MAX_EMERGENCY_NOTES_CHARS,
        });
    }

    let (page_w, page_h) = req.paper_size.dimensions_pt();
    let margin = 36.0_f32;
    let content_w = page_w - margin * 2.0;

    let generated_utc = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let mut id_hasher = Sha256::new();
    id_hasher.update(b"CIPHERKIT-DOC-V1\0");
    id_hasher.update(title.as_bytes());
    id_hasher.update(req.vault_name.as_bytes());
    id_hasher.update(generated_utc.as_bytes());
    let doc_id = format!("CKIT-{}", hex::encode_upper(&id_hasher.finalize()[..6]));

    let mut s = String::with_capacity(16 * 1024);

    // 1. Top Dark Header Banner
    let header_h = 64.0;
    let header_y = page_h - margin - header_h;
    draw_rect_fill(
        &mut s,
        margin,
        header_y,
        content_w,
        header_h,
        Rgb(0.04, 0.07, 0.13),
    );
    draw_rect_fill(
        &mut s,
        margin,
        header_y,
        content_w,
        3.0,
        Rgb(0.02, 0.72, 0.84),
    );
    draw_text(
        &mut s,
        "F2",
        16.0,
        margin + 14.0,
        header_y + 39.0,
        Rgb(1.0, 1.0, 1.0),
        title,
    );
    draw_text(
        &mut s,
        "F1",
        8.5,
        margin + 14.0,
        header_y + 22.0,
        Rgb(0.72, 0.84, 0.92),
        "CIPHERONE COLD-STORAGE EMERGENCY RECOVERY KIT  |  100% OFFLINE  |  STORE IN FIREPROOF SAFE",
    );
    draw_text(
        &mut s,
        "F3",
        8.0,
        margin + 14.0,
        header_y + 9.0,
        Rgb(0.55, 0.86, 0.94),
        &format!("DOC ID: {doc_id}   |   GENERATED: {generated_utc}"),
    );

    let mut cursor_y = header_y - 14.0;

    // 2. Vault Metadata + Optional Vector QR Card
    let has_qr = !req.public_key_or_fingerprint.trim().is_empty();
    let meta_h = if has_qr { 116.0 } else { 88.0 };
    cursor_y -= meta_h;
    draw_rect_fill(
        &mut s,
        margin,
        cursor_y,
        content_w,
        meta_h,
        Rgb(0.96, 0.97, 0.99),
    );
    draw_rect_stroke(
        &mut s,
        margin,
        cursor_y,
        content_w,
        meta_h,
        0.8,
        Rgb(0.78, 0.83, 0.90),
    );

    let text_w_chars = if has_qr { 58 } else { 82 };
    let mut ty = cursor_y + meta_h - 17.0;
    draw_text(
        &mut s,
        "F2",
        9.5,
        margin + 12.0,
        ty,
        Rgb(0.05, 0.12, 0.22),
        "1. VAULT & IDENTITY POINTERS",
    );
    ty -= 15.0;
    let owner = if req.owner_label.trim().is_empty() {
        "____________________________"
    } else {
        req.owner_label.trim()
    };
    draw_text(
        &mut s,
        "F1",
        8.5,
        margin + 12.0,
        ty,
        Rgb(0.15, 0.20, 0.28),
        &format!("Owner / Alias: {owner}"),
    );
    ty -= 14.0;
    let vname = if req.vault_name.trim().is_empty() {
        "____________________________"
    } else {
        req.vault_name.trim()
    };
    draw_text(
        &mut s,
        "F1",
        8.5,
        margin + 12.0,
        ty,
        Rgb(0.15, 0.20, 0.28),
        &format!("Vault Name: {vname}"),
    );
    ty -= 14.0;
    let vloc = if req.vault_location.trim().is_empty() {
        "On My iPhone / USB SSD / Backup Drive: ______________________"
    } else {
        req.vault_location.trim()
    };
    for line in wrap_lines(&format!("Location: {vloc}"), text_w_chars, 2) {
        draw_text(
            &mut s,
            "F3",
            8.0,
            margin + 12.0,
            ty,
            Rgb(0.15, 0.22, 0.30),
            &line,
        );
        ty -= 12.0;
    }

    if has_qr {
        let qr_size = 86.0;
        let qr_x = margin + content_w - qr_size - 12.0;
        let qr_y = cursor_y + 20.0;
        draw_vector_qr(
            &mut s,
            req.public_key_or_fingerprint.trim(),
            qr_x,
            qr_y,
            qr_size,
        )?;
        draw_text(
            &mut s,
            "F1",
            6.8,
            qr_x + 4.0,
            cursor_y + 9.0,
            Rgb(0.25, 0.35, 0.45),
            "PUBLIC KEY / FINGERPRINT QR",
        );

        let fp_lines = wrap_lines(req.public_key_or_fingerprint.trim(), 52, 2);
        for line in fp_lines {
            draw_text(
                &mut s,
                "F3",
                7.5,
                margin + 12.0,
                ty,
                Rgb(0.04, 0.36, 0.50),
                &line,
            );
            ty -= 10.5;
        }
    }

    cursor_y -= 12.0;

    // 3. Recovery Key / Master Password Handwritten Box
    let secret_h = if req.include_master_password_box {
        104.0
    } else {
        58.0
    };
    cursor_y -= secret_h;
    draw_rect_fill(
        &mut s,
        margin,
        cursor_y,
        content_w,
        secret_h,
        Rgb(1.0, 1.0, 1.0),
    );
    draw_rect_stroke(
        &mut s,
        margin,
        cursor_y,
        content_w,
        secret_h,
        0.9,
        Rgb(0.72, 0.78, 0.86),
    );

    let mut sy = cursor_y + secret_h - 16.0;
    draw_text(
        &mut s,
        "F2",
        9.5,
        margin + 12.0,
        sy,
        Rgb(0.05, 0.12, 0.22),
        "2. RECOVERY KEY & HANDWRITTEN MASTER SECRET",
    );
    sy -= 14.0;
    if req.recovery_key.trim().is_empty() {
        draw_text(
            &mut s,
            "F1",
            8.0,
            margin + 12.0,
            sy,
            Rgb(0.35, 0.42, 0.50),
            "Recovery Key (write by hand with archival ink):",
        );
        draw_line(
            &mut s,
            (margin + 12.0, sy - 14.0),
            (margin + content_w - 12.0, sy - 14.0),
            0.6,
            Rgb(0.65, 0.70, 0.78),
            true,
        );
        sy -= 26.0;
    } else {
        draw_text(
            &mut s,
            "F1",
            7.8,
            margin + 12.0,
            sy,
            Rgb(0.35, 0.42, 0.50),
            "Recovery Key:",
        );
        sy -= 12.0;
        for line in wrap_lines(req.recovery_key.trim(), 74, 2) {
            draw_text(
                &mut s,
                "F3",
                9.0,
                margin + 12.0,
                sy,
                Rgb(0.05, 0.10, 0.16),
                &line,
            );
            sy -= 12.0;
        }
    }

    if req.include_master_password_box {
        draw_text(
            &mut s,
            "F2",
            7.8,
            margin + 12.0,
            sy,
            Rgb(0.68, 0.16, 0.22),
            "MASTER PASSWORD / PASSPHRASE (WRITE BY HAND ONLY - NEVER TYPE INTO PRINTERS):",
        );
        draw_line(
            &mut s,
            (margin + 12.0, sy - 15.0),
            (margin + content_w - 12.0, sy - 15.0),
            0.7,
            Rgb(0.55, 0.62, 0.70),
            true,
        );
        draw_line(
            &mut s,
            (margin + 12.0, sy - 31.0),
            (margin + content_w - 12.0, sy - 31.0),
            0.7,
            Rgb(0.55, 0.62, 0.70),
            true,
        );
    }

    cursor_y -= 12.0;

    // 4. Optional 24-Word BIP-39 / Diceware Handwritten Cold-Storage Grid
    if req.include_bip39_grid {
        let grid_h = 196.0;
        cursor_y -= grid_h;
        draw_rect_fill(
            &mut s,
            margin,
            cursor_y,
            content_w,
            grid_h,
            Rgb(0.99, 0.995, 1.0),
        );
        draw_rect_stroke(
            &mut s,
            margin,
            cursor_y,
            content_w,
            grid_h,
            0.9,
            Rgb(0.72, 0.78, 0.86),
        );

        draw_text(
            &mut s,
            "F2",
            9.5,
            margin + 12.0,
            cursor_y + grid_h - 16.0,
            Rgb(0.05, 0.12, 0.22),
            "3. BIP-39 / DICEWARE 24-WORD HANDWRITTEN COLD-STORAGE GRID",
        );
        draw_text(
            &mut s,
            "F1",
            7.5,
            margin + 12.0,
            cursor_y + grid_h - 28.0,
            Rgb(0.35, 0.42, 0.50),
            "Record seed words in permanent ink after printing. Never photograph or store this sheet in cloud storage.",
        );

        let cols = 3usize;
        let rows = 8usize;
        let pad_x = 12.0;
        let col_gap = 14.0;
        let col_w = (content_w - pad_x * 2.0 - col_gap * ((cols - 1) as f32)) / (cols as f32);
        let top_y = cursor_y + grid_h - 46.0;
        let row_step = 19.0;

        for idx in 0..24usize {
            let col = idx / rows;
            let row = idx % rows;
            let x = margin + pad_x + (col as f32) * (col_w + col_gap);
            let y = top_y - (row as f32) * row_step;
            let num = format!("{:02}.", idx + 1);
            draw_text(&mut s, "F3", 8.5, x, y, Rgb(0.04, 0.42, 0.56), &num);
            draw_line(
                &mut s,
                (x + 20.0, y - 2.0),
                (x + col_w, y - 2.0),
                0.6,
                Rgb(0.68, 0.73, 0.80),
                true,
            );
        }

        cursor_y -= 12.0;
    }

    // 5. Optional Physical Custody Checklist & Emergency Notes
    if req.include_custody_tracker && cursor_y > margin + 120.0 {
        let cust_h = 74.0;
        cursor_y -= cust_h;
        draw_rect_fill(
            &mut s,
            margin,
            cursor_y,
            content_w,
            cust_h,
            Rgb(0.97, 0.98, 0.99),
        );
        draw_rect_stroke(
            &mut s,
            margin,
            cursor_y,
            content_w,
            cust_h,
            0.8,
            Rgb(0.78, 0.83, 0.90),
        );

        draw_text(
            &mut s,
            "F2",
            9.0,
            margin + 12.0,
            cursor_y + cust_h - 15.0,
            Rgb(0.05, 0.12, 0.22),
            "CUSTODY & BACKUP VERIFICATION CHECKLIST",
        );
        let items = [
            "[ ] Copy #1 Location (Home Fireproof Safe): __________________________  Verified: ____/____/______",
            "[ ] Copy #2 Location (Offsite / Bank / Trusted): _____________________  Verified: ____/____/______",
            "[ ] CipherVault / CipherPass Encrypted Backup Tested & Restored: _____  Verified: ____/____/______",
        ];
        for (i, item) in items.iter().enumerate() {
            draw_text(
                &mut s,
                "F3",
                7.6,
                margin + 12.0,
                cursor_y + cust_h - 31.0 - (i as f32) * 14.5,
                Rgb(0.18, 0.24, 0.32),
                item,
            );
        }
        cursor_y -= 10.0;
    }

    // 6. Emergency Recovery Notes
    let notes_h = (cursor_y - (margin + 24.0)).clamp(46.0, 96.0);
    if notes_h >= 46.0 {
        let ny = margin + 24.0;
        draw_rect_fill(&mut s, margin, ny, content_w, notes_h, Rgb(1.0, 1.0, 1.0));
        draw_rect_stroke(
            &mut s,
            margin,
            ny,
            content_w,
            notes_h,
            0.8,
            Rgb(0.78, 0.83, 0.90),
        );
        draw_text(
            &mut s,
            "F2",
            8.8,
            margin + 12.0,
            ny + notes_h - 15.0,
            Rgb(0.05, 0.12, 0.22),
            "EMERGENCY INSTRUCTIONS / NOTES",
        );
        let notes_text = if req.emergency_notes.trim().is_empty() {
            "Install CipherOne (offline) on iOS, Android, Windows, or Linux to decrypt CVZ/KDBX vaults or verify Ed25519 + ML-DSA-87 PQ signatures."
        } else {
            req.emergency_notes.trim()
        };
        let max_lines = ((notes_h - 24.0) / 11.5).floor().max(1.0) as usize;
        for (i, line) in wrap_lines(notes_text, 88, max_lines).iter().enumerate() {
            draw_text(
                &mut s,
                "F1",
                8.2,
                margin + 12.0,
                ny + notes_h - 29.0 - (i as f32) * 11.5,
                Rgb(0.18, 0.24, 0.32),
                line,
            );
        }
    }

    // Footer
    draw_text(
        &mut s,
        "F1",
        7.2,
        margin,
        margin + 8.0,
        Rgb(0.42, 0.48, 0.56),
        &format!(
            "Generated 100% offline in RAM by CipherOne CipherKit  |  {doc_id}  |  Zero telemetry, zero cloud printers recommended."
        ),
    );

    let pdf_bytes = assemble_pdf_14(page_w, page_h, s.as_bytes());
    s.zeroize();
    let meta = GeneratedKitMeta {
        document_id: doc_id,
        generated_utc,
        byte_len: pdf_bytes.len(),
        paper_size: req.paper_size,
    };

    Ok((pdf_bytes, meta))
}

fn assemble_pdf_14(page_w: f32, page_h: f32, content_stream: &[u8]) -> Vec<u8> {
    let mut pdf = Vec::with_capacity(content_stream.len() + 2048);
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets: Vec<usize> = Vec::with_capacity(8);

    // 1: Catalog
    offsets.push(pdf.len());
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    // 2: Pages
    offsets.push(pdf.len());
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

    // 3: Page
    offsets.push(pdf.len());
    let page_obj = format!(
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w:.2} {page_h:.2}] /Resources << /Font << /F1 5 0 R /F2 6 0 R /F3 7 0 R >> >> /Contents 4 0 R >>\nendobj\n"
    );
    pdf.extend_from_slice(page_obj.as_bytes());

    // 4: Content Stream
    offsets.push(pdf.len());
    let stream_head = format!("4 0 obj\n<< /Length {} >>\nstream\n", content_stream.len());
    pdf.extend_from_slice(stream_head.as_bytes());
    pdf.extend_from_slice(content_stream);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    // 5: Helvetica (WinAnsiEncoding for Spanish characters)
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    );

    // 6: Helvetica-Bold
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        b"6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    );

    // 7: Courier
    offsets.push(pdf.len());
    pdf.extend_from_slice(
        b"7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>\nendobj\n",
    );

    // Cross-reference table
    let xref_offset = pdf.len();
    let total_objs = offsets.len() + 1;
    let _ = write!(&mut String::new(), "");
    let mut xref = format!("xref\n0 {total_objs}\n0000000000 65535 f \n");
    for off in &offsets {
        let _ = writeln!(xref, "{off:010} 00000 n ");
    }
    let _ = write!(
        xref,
        "trailer\n<< /Size {total_objs} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
    );
    pdf.extend_from_slice(xref.as_bytes());

    pdf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_letter_and_a4_pdf_with_vector_qr_and_bip39_grid() {
        for paper in [PaperSize::Letter, PaperSize::A4] {
            let req = RecoveryKitRequest {
                title: "CipherOne Kit de Recuperación (Sintético)".to_string(),
                owner_label: "Synthetic Operator #1".to_string(),
                paper_size: paper,
                vault_name: "Bóveda Principal".to_string(),
                vault_location: "On My iPhone / CipherOne / CipherVault".to_string(),
                recovery_key: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF".to_string(),
                public_key_or_fingerprint: "CSIGN-1A2B-3C4D-5E6F-7A8B".to_string(),
                include_bip39_grid: true,
                include_master_password_box: true,
                include_custody_tracker: true,
                emergency_notes: "Instrucciones sintéticas de prueba con acentos: áéíóúñ."
                    .to_string(),
            };

            let (bytes, meta) = generate_recovery_kit_pdf(&req).expect("pdf generation");
            assert!(bytes.starts_with(b"%PDF-1.4\n"));
            assert!(bytes.ends_with(b"%%EOF\n"));
            assert!(meta.document_id.starts_with("CKIT-"));
            assert_eq!(meta.byte_len, bytes.len());
            assert!(
                bytes.len() > 4000,
                "PDF should contain full layout + vector QR"
            );
        }
    }

    #[test]
    fn rejects_empty_title_oversized_fields_and_redacts_debug() {
        let mut req = RecoveryKitRequest {
            title: "   ".to_string(),
            owner_label: String::new(),
            paper_size: PaperSize::Letter,
            vault_name: String::new(),
            vault_location: String::new(),
            recovery_key: "SUPER-SECRET-RECOVERY-KEY-9999".to_string(),
            public_key_or_fingerprint: String::new(),
            include_bip39_grid: false,
            include_master_password_box: false,
            include_custody_tracker: false,
            emergency_notes: String::new(),
        };

        // Debug must redact recovery_key
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("SUPER-SECRET-RECOVERY-KEY-9999"));

        assert!(matches!(
            generate_recovery_kit_pdf(&req),
            Err(KitError::EmptyTitle)
        ));

        // Oversized title rejected
        req.title = "T".repeat(MAX_TITLE_CHARS + 1);
        assert!(matches!(
            generate_recovery_kit_pdf(&req),
            Err(KitError::InputTooLong { field: "title", .. })
        ));

        // Oversized emergency_notes rejected
        req.title = "Valid Title".to_string();
        req.emergency_notes = "N".repeat(MAX_EMERGENCY_NOTES_CHARS + 1);
        assert!(matches!(
            generate_recovery_kit_pdf(&req),
            Err(KitError::InputTooLong {
                field: "emergency_notes",
                ..
            })
        ));
        req.emergency_notes.clear();

        req.public_key_or_fingerprint = "A".repeat(1000);
        assert!(matches!(
            generate_recovery_kit_pdf(&req),
            Err(KitError::QrPayloadTooLarge)
        ));
    }
}
