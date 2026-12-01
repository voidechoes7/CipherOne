use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use chrono::Utc;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::aegis::{import_aegis_json, is_aegis_json};
use crate::error::{CipherKeysError, Result};
use crate::otp::{generate_live_code, normalize_and_validate_base32, OtpAlgorithm, OtpType};

pub const VAULT_MAGIC: &str = "CIPHERKEYS-VAULT-V1";
pub const VAULT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KdfProfile {
    /// 64 MiB RAM, 4 iterations, 1 lane (Argon2id) — stronger than OWASP 2024 & Aegis default.
    #[default]
    Standard,
    /// 128 MiB RAM, 5 iterations, 1 lane (Argon2id) — high-security travel/cold-storage profile.
    Paranoid,
}

impl KdfProfile {
    pub fn params(self) -> KdfParamsHeader {
        match self {
            KdfProfile::Standard => KdfParamsHeader {
                algorithm: "argon2id".to_string(),
                m_cost_kib: 65_536,
                t_cost: 4,
                p_cost: 1,
                salt_b64: String::new(),
            },
            KdfProfile::Paranoid => KdfParamsHeader {
                algorithm: "argon2id".to_string(),
                m_cost_kib: 131_072,
                t_cost: 5,
                p_cost: 1,
                salt_b64: String::new(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParamsHeader {
    pub algorithm: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtpEntry {
    pub id: String,
    pub issuer: String,
    pub account: String,
    /// Base32 secret — wrapped in Zeroizing so memory is wiped when dropped.
    #[serde(with = "crate::otp::serde_zeroizing_string")]
    pub secret: Zeroizing<String>,
    #[serde(default)]
    pub otp_type: OtpType,
    #[serde(default)]
    pub algorithm: OtpAlgorithm,
    #[serde(default = "default_digits")]
    pub digits: u8,
    #[serde(default = "default_period")]
    pub period: u32,
    #[serde(default)]
    pub counter: u64,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub note: String,
    /// Marks essential accounts included in Travel Mode & Travel-Only Vault exports.
    #[serde(default)]
    pub travel: bool,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub color: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

fn default_digits() -> u8 {
    6
}

fn default_period() -> u32 {
    30
}

impl Drop for OtpEntry {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.note.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub version: u32,
    pub vault_id: String,
    pub name: String,
    #[serde(default)]
    pub clock_offset_secs: i64,
    pub entries: Vec<OtpEntry>,
}

impl VaultPayload {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            version: VAULT_VERSION,
            vault_id: Uuid::new_v4().to_string(),
            name: name.into(),
            clock_offset_secs: 0,
            entries: Vec::new(),
        }
    }

    /// Returns a cloned payload containing ONLY `travel == true` entries.
    /// Non-travel secrets are physically absent from the resulting Travel Vault.
    pub fn travel_only_clone(&self, travel_name: Option<String>) -> Self {
        let entries = self.entries.iter().filter(|e| e.travel).cloned().collect();
        Self {
            version: VAULT_VERSION,
            vault_id: Uuid::new_v4().to_string(),
            name: travel_name.unwrap_or_else(|| format!("{} (Travel)", self.name)),
            clock_offset_secs: self.clock_offset_secs,
            entries,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultFile {
    pub magic: String,
    pub version: u32,
    pub vault_id: String,
    pub cipher: String,
    pub kdf: KdfParamsHeader,
    /// True when local vault KEK is dual-factor bound via HKDF(Argon2id(passphrase) || AndroidKeystorePepper).
    /// Portable backups always have `device_bound: false`.
    pub device_bound: bool,
    pub dek_wrap_nonce_b64: String,
    pub wrapped_dek_b64: String,
    pub payload_nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupVerificationReport {
    pub valid: bool,
    pub format: String,
    pub kdf_summary: String,
    pub cipher_summary: String,
    pub device_bound: bool,
    pub entry_count: usize,
    pub travel_count: usize,
    pub sample_issuers: Vec<String>,
    pub sha256_hex: String,
    pub verified_at: String,
}

fn derive_kek(
    passphrase: &str,
    kdf: &KdfParamsHeader,
    device_pepper: Option<&[u8]>,
    device_bound: bool,
) -> Result<Zeroizing<[u8; 32]>> {
    if kdf.algorithm != "argon2id" {
        return Err(CipherKeysError::InvalidVaultFormat);
    }
    if kdf.m_cost_kib < 16_384 || kdf.t_cost < 2 || kdf.p_cost == 0 || kdf.p_cost > 8 {
        return Err(CipherKeysError::InvalidVaultFormat);
    }
    let salt = base64::engine::general_purpose::STANDARD
        .decode(kdf.salt_b64.trim())
        .map_err(|_| CipherKeysError::InvalidVaultFormat)?;
    if salt.len() < 16 {
        return Err(CipherKeysError::InvalidVaultFormat);
    }

    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| CipherKeysError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut argon_out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, argon_out.as_mut())
        .map_err(|_| CipherKeysError::KdfFailed)?;

    let mut kek = Zeroizing::new([0u8; 32]);
    if device_bound {
        let pepper = device_pepper.ok_or(CipherKeysError::DeviceBindingRequired)?;
        if pepper.len() < 16 {
            return Err(CipherKeysError::DeviceBindingRequired);
        }
        let mut ikm = Zeroizing::new(Vec::with_capacity(32 + pepper.len()));
        ikm.extend_from_slice(argon_out.as_ref());
        ikm.extend_from_slice(pepper);
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        hk.expand(b"cipherkeys-v1-device-bound-kek", kek.as_mut())
            .map_err(|_| CipherKeysError::KdfFailed)?;
    } else {
        let hk = Hkdf::<Sha256>::new(Some(&salt), argon_out.as_ref());
        hk.expand(b"cipherkeys-v1-portable-kek", kek.as_mut())
            .map_err(|_| CipherKeysError::KdfFailed)?;
    }
    Ok(kek)
}

fn dek_aad(vault_id: &str, device_bound: bool) -> Vec<u8> {
    format!("{VAULT_MAGIC}|DEK|{vault_id}|{device_bound}").into_bytes()
}

fn payload_aad(vault_id: &str, kdf: &KdfParamsHeader, device_bound: bool) -> Vec<u8> {
    format!(
        "{VAULT_MAGIC}|PAYLOAD|{vault_id}|{}|{}|{}|{device_bound}",
        kdf.m_cost_kib, kdf.t_cost, kdf.p_cost
    )
    .into_bytes()
}

/// Encrypts a `VaultPayload` into a `.ckeys` authenticated envelope (Argon2id + XChaCha20-Poly1305)
/// and returns both the envelope and its zeroized 256-bit DEK.
pub fn encrypt_vault_with_dek(
    payload: &VaultPayload,
    passphrase: &str,
    profile: KdfProfile,
    device_pepper: Option<&[u8]>,
) -> Result<(EncryptedVaultFile, Zeroizing<[u8; 32]>)> {
    if passphrase.len() < 8 {
        return Err(CipherKeysError::WeakPassphrase);
    }

    let mut salt = [0u8; 32];
    let mut dek = Zeroizing::new([0u8; 32]);
    let mut dek_nonce = [0u8; 24];
    let mut payload_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(dek.as_mut());
    OsRng.fill_bytes(&mut dek_nonce);
    OsRng.fill_bytes(&mut payload_nonce);

    let mut kdf = profile.params();
    kdf.salt_b64 = base64::engine::general_purpose::STANDARD.encode(salt);
    let device_bound = device_pepper.is_some();

    let kek = derive_kek(passphrase, &kdf, device_pepper, device_bound)?;

    let kek_cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let wrapped_dek = kek_cipher
        .encrypt(
            XNonce::from_slice(&dek_nonce),
            Payload {
                msg: dek.as_ref(),
                aad: &dek_aad(&payload.vault_id, device_bound),
            },
        )
        .map_err(|_| CipherKeysError::EncryptionFailed)?;

    let plaintext =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| CipherKeysError::EncryptionFailed)?);
    let dek_cipher = XChaCha20Poly1305::new(dek.as_ref().into());
    let ciphertext = dek_cipher
        .encrypt(
            XNonce::from_slice(&payload_nonce),
            Payload {
                msg: &plaintext,
                aad: &payload_aad(&payload.vault_id, &kdf, device_bound),
            },
        )
        .map_err(|_| CipherKeysError::EncryptionFailed)?;

    let envelope = EncryptedVaultFile {
        magic: VAULT_MAGIC.to_string(),
        version: VAULT_VERSION,
        vault_id: payload.vault_id.clone(),
        cipher: "XChaCha20-Poly1305".to_string(),
        kdf,
        device_bound,
        dek_wrap_nonce_b64: base64::engine::general_purpose::STANDARD.encode(dek_nonce),
        wrapped_dek_b64: base64::engine::general_purpose::STANDARD.encode(wrapped_dek),
        payload_nonce_b64: base64::engine::general_purpose::STANDARD.encode(payload_nonce),
        ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
    };
    Ok((envelope, dek))
}

/// Encrypts a `VaultPayload` into a `.ckeys` authenticated envelope (Argon2id + XChaCha20-Poly1305).
///
/// If `device_pepper` is `Some(bytes)`, the KEK is dual-factor bound via HKDF to both the user's
/// Argon2id-derived passphrase key AND the hardware-backed Android Keystore pepper.
pub fn encrypt_vault(
    payload: &VaultPayload,
    passphrase: &str,
    profile: KdfProfile,
    device_pepper: Option<&[u8]>,
) -> Result<EncryptedVaultFile> {
    let (env, _dek) = encrypt_vault_with_dek(payload, passphrase, profile, device_pepper)?;
    Ok(env)
}

/// Re-encrypts an already-unlocked vault using its existing DEK and KDF/KEK metadata (fast atomic save
/// without re-running Argon2id on every entry edit — fresh random 192-bit payload nonce on every save!).
pub fn reencrypt_payload_with_dek(
    existing: &EncryptedVaultFile,
    dek: &[u8; 32],
    payload: &VaultPayload,
) -> Result<EncryptedVaultFile> {
    let mut payload_nonce = [0u8; 24];
    OsRng.fill_bytes(&mut payload_nonce);

    let plaintext =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| CipherKeysError::EncryptionFailed)?);
    let dek_cipher = XChaCha20Poly1305::new(dek.into());
    let ciphertext = dek_cipher
        .encrypt(
            XNonce::from_slice(&payload_nonce),
            Payload {
                msg: &plaintext,
                aad: &payload_aad(&payload.vault_id, &existing.kdf, existing.device_bound),
            },
        )
        .map_err(|_| CipherKeysError::EncryptionFailed)?;

    Ok(EncryptedVaultFile {
        magic: existing.magic.clone(),
        version: existing.version,
        vault_id: payload.vault_id.clone(),
        cipher: existing.cipher.clone(),
        kdf: existing.kdf.clone(),
        device_bound: existing.device_bound,
        dek_wrap_nonce_b64: existing.dek_wrap_nonce_b64.clone(),
        wrapped_dek_b64: existing.wrapped_dek_b64.clone(),
        payload_nonce_b64: base64::engine::general_purpose::STANDARD.encode(payload_nonce),
        ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
    })
}

/// Decrypts a `.ckeys` vault envelope and returns both the `VaultPayload` and its zeroized 256-bit DEK.
pub fn decrypt_vault(
    file: &EncryptedVaultFile,
    passphrase: &str,
    device_pepper: Option<&[u8]>,
) -> Result<(VaultPayload, Zeroizing<[u8; 32]>)> {
    if file.magic != VAULT_MAGIC || file.version != VAULT_VERSION {
        return Err(CipherKeysError::InvalidVaultFormat);
    }
    if file.cipher != "XChaCha20-Poly1305" {
        return Err(CipherKeysError::InvalidVaultFormat);
    }

    let kek = derive_kek(passphrase, &file.kdf, device_pepper, file.device_bound)?;

    let dek_nonce = base64::engine::general_purpose::STANDARD
        .decode(file.dek_wrap_nonce_b64.trim())
        .map_err(|_| CipherKeysError::InvalidVaultFormat)?;
    let wrapped_dek = base64::engine::general_purpose::STANDARD
        .decode(file.wrapped_dek_b64.trim())
        .map_err(|_| CipherKeysError::InvalidVaultFormat)?;
    if dek_nonce.len() != 24 {
        return Err(CipherKeysError::InvalidVaultFormat);
    }

    let kek_cipher = XChaCha20Poly1305::new(kek.as_ref().into());
    let dek_vec = Zeroizing::new(
        kek_cipher
            .decrypt(
                XNonce::from_slice(&dek_nonce),
                Payload {
                    msg: &wrapped_dek,
                    aad: &dek_aad(&file.vault_id, file.device_bound),
                },
            )
            .map_err(|_| CipherKeysError::AuthenticationFailed)?,
    );
    if dek_vec.len() != 32 {
        return Err(CipherKeysError::AuthenticationFailed);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&dek_vec);

    let payload_nonce = base64::engine::general_purpose::STANDARD
        .decode(file.payload_nonce_b64.trim())
        .map_err(|_| CipherKeysError::InvalidVaultFormat)?;
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(file.ciphertext_b64.trim())
        .map_err(|_| CipherKeysError::InvalidVaultFormat)?;
    if payload_nonce.len() != 24 {
        return Err(CipherKeysError::InvalidVaultFormat);
    }

    let dek_cipher = XChaCha20Poly1305::new(dek.as_ref().into());
    let plaintext = Zeroizing::new(
        dek_cipher
            .decrypt(
                XNonce::from_slice(&payload_nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &payload_aad(&file.vault_id, &file.kdf, file.device_bound),
                },
            )
            .map_err(|_| CipherKeysError::AuthenticationFailed)?,
    );

    let payload: VaultPayload =
        serde_json::from_slice(&plaintext).map_err(|_| CipherKeysError::InvalidVaultFormat)?;
    Ok((payload, dek))
}

/// Checks if raw JSON bytes represent a native CipherKeys `.ckeys` vault.
pub fn is_ckeys_vault(raw: &[u8]) -> bool {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(raw) {
        v.get("magic").and_then(|m| m.as_str()) == Some(VAULT_MAGIC)
    } else {
        false
    }
}

/// Pre-Trip Dry-Run Backup Verification:
/// Decrypts any `.ckeys` or Aegis encrypted JSON backup in isolated RAM, validates every single
/// Base32 secret by generating a test OTP code, computes the file's SHA-256 checksum, and wipes RAM
/// immediately without touching any active vault.
pub fn verify_backup_bytes(
    raw: &[u8],
    passphrase: &str,
    device_pepper: Option<&[u8]>,
) -> Result<BackupVerificationReport> {
    let sha256_hex = hex::encode(Sha256::digest(raw));
    let now = Utc::now().timestamp();

    if is_ckeys_vault(raw) {
        let env: EncryptedVaultFile =
            serde_json::from_slice(raw).map_err(|_| CipherKeysError::InvalidVaultFormat)?;
        let (payload, _dek) = decrypt_vault(&env, passphrase, device_pepper)?;
        let mut travel_count = 0usize;
        let mut sample_issuers = Vec::new();
        for entry in &payload.entries {
            let _ = normalize_and_validate_base32(entry.secret.as_str())?;
            let _ = generate_live_code(
                entry.secret.as_str(),
                entry.otp_type,
                entry.algorithm,
                entry.digits,
                entry.period,
                entry.counter,
                now,
            )?;
            if entry.travel {
                travel_count += 1;
            }
            if sample_issuers.len() < 8 {
                let label = if entry.issuer.is_empty() {
                    entry.account.clone()
                } else {
                    entry.issuer.clone()
                };
                sample_issuers.push(label);
            }
        }

        return Ok(BackupVerificationReport {
            valid: true,
            format: "CipherKeys Encrypted Vault (.ckeys v1)".to_string(),
            kdf_summary: format!(
                "Argon2id ({} MiB, t={}, p={})",
                env.kdf.m_cost_kib / 1024,
                env.kdf.t_cost,
                env.kdf.p_cost
            ),
            cipher_summary: env.cipher,
            device_bound: env.device_bound,
            entry_count: payload.entries.len(),
            travel_count,
            sample_issuers,
            sha256_hex,
            verified_at: Utc::now().to_rfc3339(),
        });
    }

    if is_aegis_json(raw) {
        let accounts = import_aegis_json(raw, Some(passphrase))?;
        let mut travel_count = 0usize;
        let mut sample_issuers = Vec::new();
        for (acc, group, _note, _fav) in &accounts {
            let _ = generate_live_code(
                acc.secret.as_str(),
                acc.otp_type,
                acc.algorithm,
                acc.digits,
                acc.period,
                acc.counter,
                now,
            )?;
            if group.eq_ignore_ascii_case("Travel") {
                travel_count += 1;
            }
            if sample_issuers.len() < 8 {
                sample_issuers.push(acc.issuer.clone());
            }
        }
        return Ok(BackupVerificationReport {
            valid: true,
            format: "Aegis Encrypted Vault (.json)".to_string(),
            kdf_summary: "scrypt (N=32768, r=8, p=1)".to_string(),
            cipher_summary: "AES-256-GCM".to_string(),
            device_bound: false,
            entry_count: accounts.len(),
            travel_count,
            sample_issuers,
            sha256_hex,
            verified_at: Utc::now().to_rfc3339(),
        });
    }

    Err(CipherKeysError::InvalidImportFormat(
        "file is neither a .ckeys vault nor an Aegis encrypted JSON backup",
    ))
}
