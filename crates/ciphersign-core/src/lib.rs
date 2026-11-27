#![forbid(unsafe_code)]

use std::fmt;
use std::io::Read;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const KEY_AAD_DOMAIN: &[u8] = b"CIPHERSIGN-KEY-V1\0";
const MSG_SIGN_DOMAIN_V1: &[u8] = b"CIPHERSIGN-V1-MSG\0";
const FILE_SIGN_DOMAIN_V1: &[u8] = b"CIPHERSIGN-V1-FILE\0";
const MSG_SIGN_DOMAIN_V2: &[u8] = b"CIPHERSIGN-V2-MSG\0";
const FILE_SIGN_DOMAIN_V2: &[u8] = b"CIPHERSIGN-V2-FILE\0";
const FP_DOMAIN: &[u8] = b"CIPHERSIGN-FP-V1\0";

pub const MIN_PASSPHRASE_CHARS: usize = 12;
pub const MIN_KDF_MEM_KIB: u32 = 64 * 1024;
pub const MAX_KDF_MEM_KIB: u32 = 512 * 1024;
pub const MIN_KDF_ITERATIONS: u32 = 3;
pub const MAX_KDF_ITERATIONS: u32 = 20;
pub const MIN_KDF_PARALLELISM: u32 = 1;
pub const MAX_KDF_PARALLELISM: u32 = 8;

#[derive(Debug, Error)]
pub enum SignError {
    #[error("Passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")]
    WeakPassphrase,
    #[error("Identity label cannot be empty")]
    EmptyLabel,
    #[error("Unsupported or unsafe Argon2id KDF parameters")]
    InvalidKdfParams,
    #[error("Authentication failed: invalid passphrase or tampered key file")]
    AuthFailed,
    #[error("Malformed CipherSign format: {0}")]
    Malformed(String),
    #[error("Cryptographic verification failed: {0}")]
    VerificationFailed(String),
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KdfProfile {
    Mobile,
    Desktop,
}

impl KdfProfile {
    pub fn params(self) -> (u32, u32, u32) {
        match self {
            // 64 MiB, t=3, p=1 — fast & safe on iOS without OOM
            KdfProfile::Mobile => (64 * 1024, 3, 1),
            // 128 MiB, t=4, p=1 — hardened desktop default
            KdfProfile::Desktop => (128 * 1024, 4, 1),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfHeader {
    pub algorithm: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedIdentityFile {
    pub version: u32,
    pub id: String,
    pub label: String,
    pub created_utc: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub kdf: KdfHeader,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySummary {
    pub id: String,
    pub label: String,
    pub created_utc: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub unlocked: bool,
}

pub struct UnlockedSigningIdentity {
    pub id: String,
    pub label: String,
    pub created_utc: String,
    pub public_key: [u8; 32],
    pub public_key_b64: String,
    pub fingerprint: String,
    seed: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for UnlockedSigningIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedSigningIdentity")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("fingerprint", &self.fingerprint)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl Drop for UnlockedSigningIdentity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyMessageResult {
    pub valid: bool,
    pub signer_label: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub timestamp_utc: String,
    pub message: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetachedFileSignature {
    pub version: u32,
    pub algorithm: String,
    pub signer_label: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub timestamp_utc: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256_hex: String,
    pub blake3_hex: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyFileResult {
    pub valid: bool,
    pub signer_label: String,
    pub public_key_b64: String,
    pub fingerprint: String,
    pub timestamp_utc: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256_hex: String,
    pub blake3_hex: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDigestReport {
    pub file_size: u64,
    pub sha256_hex: String,
    pub sha512_hex: String,
    pub blake3_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecksumMatchResult {
    pub matched: bool,
    pub found_in_manifest: bool,
    pub expected_sha256: Option<String>,
    pub actual_sha256: String,
    pub reason: String,
}

/// Compute human-verifiable fingerprint `CSIGN-XXXX-XXXX-XXXX-XXXX` from Ed25519 public key bytes.
pub fn compute_fingerprint(public_key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FP_DOMAIN);
    hasher.update(public_key);
    let digest = hasher.finalize();
    let hex_str = hex::encode_upper(&digest[..8]);
    format!(
        "CSIGN-{}-{}-{}-{}",
        &hex_str[0..4],
        &hex_str[4..8],
        &hex_str[8..12],
        &hex_str[12..16]
    )
}

fn validate_kdf_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), SignError> {
    if !(MIN_KDF_MEM_KIB..=MAX_KDF_MEM_KIB).contains(&m_cost_kib)
        || !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&t_cost)
        || !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&p_cost)
    {
        return Err(SignError::InvalidKdfParams);
    }
    Ok(())
}

fn derive_kek(
    passphrase: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, SignError> {
    validate_kdf_params(m_cost_kib, t_cost, p_cost)?;
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|_| SignError::InvalidKdfParams)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|_| SignError::AuthFailed)?;
    Ok(key)
}

fn build_key_aad(
    id: &str,
    pubkey: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(KEY_AAD_DOMAIN.len() + id.len() + 32 + 12);
    aad.extend_from_slice(KEY_AAD_DOMAIN);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(pubkey);
    aad.extend_from_slice(&m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&t_cost.to_le_bytes());
    aad.extend_from_slice(&p_cost.to_le_bytes());
    aad
}

/// Create a fresh Ed25519 signing identity encrypted with Argon2id + ChaCha20-Poly1305.
pub fn create_identity(
    label: &str,
    passphrase: &str,
    profile: KdfProfile,
) -> Result<(EncryptedIdentityFile, UnlockedSigningIdentity), SignError> {
    let clean_label = label.trim();
    if clean_label.is_empty() {
        return Err(SignError::EmptyLabel);
    }
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(SignError::WeakPassphrase);
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let public_key = verifying_key.to_bytes();
    let public_key_b64 = B64.encode(public_key);
    let fingerprint = compute_fingerprint(&public_key);

    let id = Uuid::new_v4().to_string();
    let created_utc = Utc::now().to_rfc3339();
    let (m_cost_kib, t_cost, p_cost) = profile.params();

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let kek = derive_kek(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    let cipher = ChaCha20Poly1305::new(kek.as_ref().into());
    let aad = build_key_aad(&id, &public_key, m_cost_kib, t_cost, p_cost);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: seed.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| SignError::AuthFailed)?;

    let file = EncryptedIdentityFile {
        version: 1,
        id: id.clone(),
        label: clean_label.to_string(),
        created_utc: created_utc.clone(),
        public_key_b64: public_key_b64.clone(),
        fingerprint: fingerprint.clone(),
        kdf: KdfHeader {
            algorithm: "Argon2id".to_string(),
            m_cost_kib,
            t_cost,
            p_cost,
            salt_b64: B64.encode(salt),
        },
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
    };

    let unlocked = UnlockedSigningIdentity {
        id,
        label: clean_label.to_string(),
        created_utc,
        public_key,
        public_key_b64,
        fingerprint,
        seed,
    };

    Ok((file, unlocked))
}

/// Unlock an encrypted Ed25519 identity file in memory after verifying AEAD tag & pubkey consistency.
pub fn unlock_identity(
    file: &EncryptedIdentityFile,
    passphrase: &str,
) -> Result<UnlockedSigningIdentity, SignError> {
    if file.version != 1 || file.kdf.algorithm != "Argon2id" {
        return Err(SignError::Malformed(
            "Unsupported identity file version".to_string(),
        ));
    }

    let pub_vec = B64
        .decode(file.public_key_b64.trim())
        .map_err(|_| SignError::Malformed("Invalid public key encoding".to_string()))?;
    let expected_pub: [u8; 32] = pub_vec
        .try_into()
        .map_err(|_| SignError::Malformed("Public key must be 32 bytes".to_string()))?;

    let salt = B64
        .decode(file.kdf.salt_b64.trim())
        .map_err(|_| SignError::Malformed("Invalid salt encoding".to_string()))?;
    if salt.len() < 16 {
        return Err(SignError::Malformed("Salt too short".to_string()));
    }

    let nonce_vec = B64
        .decode(file.nonce_b64.trim())
        .map_err(|_| SignError::Malformed("Invalid nonce encoding".to_string()))?;
    if nonce_vec.len() != 12 {
        return Err(SignError::Malformed("Nonce must be 12 bytes".to_string()));
    }

    let ciphertext = B64
        .decode(file.ciphertext_b64.trim())
        .map_err(|_| SignError::Malformed("Invalid ciphertext encoding".to_string()))?;

    let kek = derive_kek(
        passphrase,
        &salt,
        file.kdf.m_cost_kib,
        file.kdf.t_cost,
        file.kdf.p_cost,
    )?;
    let cipher = ChaCha20Poly1305::new(kek.as_ref().into());
    let aad = build_key_aad(
        &file.id,
        &expected_pub,
        file.kdf.m_cost_kib,
        file.kdf.t_cost,
        file.kdf.p_cost,
    );

    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_vec),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SignError::AuthFailed)?,
    );
    if pt.len() != 32 {
        return Err(SignError::AuthFailed);
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(pt.as_slice());

    let derived_pub = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    if !bool::from(derived_pub.ct_eq(&expected_pub)) {
        return Err(SignError::AuthFailed);
    }

    let expected_fp = compute_fingerprint(&expected_pub);
    if expected_fp != file.fingerprint {
        return Err(SignError::AuthFailed);
    }

    Ok(UnlockedSigningIdentity {
        id: file.id.clone(),
        label: file.label.clone(),
        created_utc: file.created_utc.clone(),
        public_key: expected_pub,
        public_key_b64: file.public_key_b64.clone(),
        fingerprint: expected_fp,
        seed,
    })
}

fn msg_signing_digest_v1(timestamp_utc: &str, message: &str) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(MSG_SIGN_DOMAIN_V1);
    hasher.update((timestamp_utc.len() as u64).to_le_bytes());
    hasher.update(timestamp_utc.as_bytes());
    hasher.update((message.len() as u64).to_le_bytes());
    hasher.update(message.as_bytes());
    let out = hasher.finalize();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&out);
    arr
}

fn msg_signing_digest_v2(
    public_key: &[u8; 32],
    signer_label: &str,
    timestamp_utc: &str,
    message: &str,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(MSG_SIGN_DOMAIN_V2);
    hasher.update(public_key);
    hasher.update((signer_label.len() as u64).to_le_bytes());
    hasher.update(signer_label.as_bytes());
    hasher.update((timestamp_utc.len() as u64).to_le_bytes());
    hasher.update(timestamp_utc.as_bytes());
    hasher.update((message.len() as u64).to_le_bytes());
    hasher.update(message.as_bytes());
    let out = hasher.finalize();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&out);
    arr
}

fn file_signing_digest_v1(
    timestamp_utc: &str,
    file_size: u64,
    sha256_hex: &str,
    blake3_hex: &str,
) -> Result<[u8; 64], SignError> {
    let sha_bytes = hex::decode(sha256_hex.trim())
        .map_err(|_| SignError::Malformed("Invalid SHA-256 hex digest".to_string()))?;
    let b3_bytes = hex::decode(blake3_hex.trim())
        .map_err(|_| SignError::Malformed("Invalid BLAKE3 hex digest".to_string()))?;
    if sha_bytes.len() != 32 || b3_bytes.len() != 32 {
        return Err(SignError::Malformed(
            "Digests must be 32 bytes each".to_string(),
        ));
    }

    let mut hasher = Sha512::new();
    hasher.update(FILE_SIGN_DOMAIN_V1);
    hasher.update((timestamp_utc.len() as u64).to_le_bytes());
    hasher.update(timestamp_utc.as_bytes());
    hasher.update(file_size.to_le_bytes());
    hasher.update(&sha_bytes);
    hasher.update(&b3_bytes);
    let out = hasher.finalize();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&out);
    Ok(arr)
}

fn file_signing_digest_v2(
    public_key: &[u8; 32],
    signer_label: &str,
    file_name: &str,
    timestamp_utc: &str,
    file_size: u64,
    sha256_hex: &str,
    blake3_hex: &str,
) -> Result<[u8; 64], SignError> {
    let sha_bytes = hex::decode(sha256_hex.trim())
        .map_err(|_| SignError::Malformed("Invalid SHA-256 hex digest".to_string()))?;
    let b3_bytes = hex::decode(blake3_hex.trim())
        .map_err(|_| SignError::Malformed("Invalid BLAKE3 hex digest".to_string()))?;
    if sha_bytes.len() != 32 || b3_bytes.len() != 32 {
        return Err(SignError::Malformed(
            "Digests must be 32 bytes each".to_string(),
        ));
    }

    let mut hasher = Sha512::new();
    hasher.update(FILE_SIGN_DOMAIN_V2);
    hasher.update(public_key);
    hasher.update((signer_label.len() as u64).to_le_bytes());
    hasher.update(signer_label.as_bytes());
    hasher.update((file_name.len() as u64).to_le_bytes());
    hasher.update(file_name.as_bytes());
    hasher.update((timestamp_utc.len() as u64).to_le_bytes());
    hasher.update(timestamp_utc.as_bytes());
    hasher.update(file_size.to_le_bytes());
    hasher.update(&sha_bytes);
    hasher.update(&b3_bytes);
    let out = hasher.finalize();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&out);
    Ok(arr)
}

impl UnlockedSigningIdentity {
    pub fn summary(&self) -> IdentitySummary {
        IdentitySummary {
            id: self.id.clone(),
            label: self.label.clone(),
            created_utc: self.created_utc.clone(),
            public_key_b64: self.public_key_b64.clone(),
            fingerprint: self.fingerprint.clone(),
            unlocked: true,
        }
    }

    /// Sign a UTF-8 message and format it as canonical CipherSign-v2 ASCII armor
    /// (authenticates public key, signer label, timestamp, and message body).
    pub fn sign_message(&self, message: &str) -> String {
        let normalized = message.replace("\r\n", "\n");
        let timestamp_utc = Utc::now().to_rfc3339();
        let safe_label = self.label.replace(['\r', '\n'], " ").trim().to_string();
        let digest =
            msg_signing_digest_v2(&self.public_key, &safe_label, &timestamp_utc, &normalized);
        let signing_key = SigningKey::from_bytes(&self.seed);
        let sig = signing_key.sign(&digest);
        let sig_b64 = B64.encode(sig.to_bytes());

        format!(
            "-----BEGIN CIPHERSIGN SIGNED MESSAGE-----\nVersion: CipherSign-v2\nSigner: {safe_label}\nFingerprint: {}\nPublicKey: {}\nTimestamp: {timestamp_utc}\nSignature: {sig_b64}\n\n{normalized}\n-----END CIPHERSIGN SIGNED MESSAGE-----",
            self.fingerprint, self.public_key_b64
        )
    }

    /// Sign a file's cryptographic digests (`SHA-256` + `BLAKE3` + `size`) and metadata
    /// (`public_key`, `signer_label`, `file_name`) with CipherSign-v2 domain separation.
    pub fn sign_file_digest(
        &self,
        file_name: &str,
        file_size: u64,
        sha256_hex: &str,
        blake3_hex: &str,
    ) -> Result<DetachedFileSignature, SignError> {
        let timestamp_utc = Utc::now().to_rfc3339();
        let digest = file_signing_digest_v2(
            &self.public_key,
            &self.label,
            file_name,
            &timestamp_utc,
            file_size,
            sha256_hex,
            blake3_hex,
        )?;
        let signing_key = SigningKey::from_bytes(&self.seed);
        let sig = signing_key.sign(&digest);

        Ok(DetachedFileSignature {
            version: 2,
            algorithm: "Ed25519+SHA512+SHA256+BLAKE3".to_string(),
            signer_label: self.label.clone(),
            public_key_b64: self.public_key_b64.clone(),
            fingerprint: self.fingerprint.clone(),
            timestamp_utc,
            file_name: file_name.to_string(),
            file_size,
            sha256_hex: sha256_hex.to_lowercase(),
            blake3_hex: blake3_hex.to_lowercase(),
            signature_b64: B64.encode(sig.to_bytes()),
        })
    }
}

/// Verify a canonical CipherSign armored message block (`v2` or legacy `v1`) using strict Ed25519 verification.
pub fn verify_signed_message(
    armored: &str,
    expected_pubkey_b64: Option<&str>,
) -> Result<VerifyMessageResult, SignError> {
    let normalized = armored.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    const BEGIN: &str = "-----BEGIN CIPHERSIGN SIGNED MESSAGE-----\n";
    const END: &str = "\n-----END CIPHERSIGN SIGNED MESSAGE-----";

    if !trimmed.starts_with(BEGIN) || !trimmed.ends_with(END) {
        return Err(SignError::Malformed(
            "Missing CipherSign armor header/footer".to_string(),
        ));
    }

    let inner = &trimmed[BEGIN.len()..trimmed.len() - END.len()];
    let (header_block, body) = inner.split_once("\n\n").ok_or_else(|| {
        SignError::Malformed("Missing blank line separating headers and message".to_string())
    })?;

    let mut version = String::new();
    let mut signer_label = String::new();
    let mut fingerprint = String::new();
    let mut public_key_b64 = String::new();
    let mut timestamp_utc = String::new();
    let mut sig_b64 = String::new();

    for line in header_block.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim().to_string();
            match k.trim() {
                "Version" => version = val,
                "Signer" => signer_label = val,
                "Fingerprint" => fingerprint = val,
                "PublicKey" => public_key_b64 = val,
                "Timestamp" => timestamp_utc = val,
                "Signature" => sig_b64 = val,
                _ => {}
            }
        }
    }

    if (version != "CipherSign-v1" && version != "CipherSign-v2")
        || public_key_b64.is_empty()
        || sig_b64.is_empty()
        || timestamp_utc.is_empty()
    {
        return Err(SignError::Malformed(
            "Incomplete CipherSign header fields".to_string(),
        ));
    }

    let pub_vec = B64
        .decode(&public_key_b64)
        .map_err(|_| SignError::Malformed("Invalid PublicKey base64".to_string()))?;
    let pub_bytes: [u8; 32] = pub_vec
        .try_into()
        .map_err(|_| SignError::Malformed("PublicKey must be 32 bytes".to_string()))?;

    let computed_fp = compute_fingerprint(&pub_bytes);
    if !fingerprint.is_empty() && fingerprint != computed_fp {
        return Ok(VerifyMessageResult {
            valid: false,
            signer_label,
            public_key_b64,
            fingerprint: computed_fp,
            timestamp_utc,
            message: body.to_string(),
            reason: "Fingerprint mismatch with embedded public key".to_string(),
        });
    }

    if let Some(exp) = expected_pubkey_b64.map(str::trim).filter(|s| !s.is_empty()) {
        let exp_bytes = B64.decode(exp).map_err(|_| {
            SignError::Malformed("Expected public key is not valid Base64".to_string())
        })?;
        let eq = exp_bytes.len() == 32 && bool::from(pub_bytes.ct_eq(exp_bytes.as_slice()));
        if !eq {
            return Ok(VerifyMessageResult {
                valid: false,
                signer_label,
                public_key_b64,
                fingerprint: computed_fp,
                timestamp_utc,
                message: body.to_string(),
                reason: "Signer public key does NOT match the expected trusted key".to_string(),
            });
        }
    }

    let sig_vec = B64
        .decode(&sig_b64)
        .map_err(|_| SignError::Malformed("Invalid Signature base64".to_string()))?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| SignError::Malformed("Ed25519 signature must be 64 bytes".to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|_| SignError::Malformed("Invalid Ed25519 public key point".to_string()))?;
    let signature = Signature::from_bytes(&sig_bytes);
    let digest = if version == "CipherSign-v2" {
        msg_signing_digest_v2(&pub_bytes, &signer_label, &timestamp_utc, body)
    } else {
        msg_signing_digest_v1(&timestamp_utc, body)
    };

    let ok = verifying_key.verify_strict(&digest, &signature).is_ok();
    Ok(VerifyMessageResult {
        valid: ok,
        signer_label,
        public_key_b64,
        fingerprint: computed_fp,
        timestamp_utc,
        message: body.to_string(),
        reason: if ok {
            if version == "CipherSign-v2" {
                "Valid CipherSign-v2 Ed25519 signature — message and signer metadata are authentic."
                    .to_string()
            } else {
                "Valid legacy CipherSign-v1 Ed25519 signature (note: v1 does not authenticate the Signer label header)."
                    .to_string()
            }
        } else {
            "INVALID SIGNATURE — message or header was altered!".to_string()
        },
    })
}

/// Verify a detached `.csig` file signature (`v2` or legacy `v1`) against actual file digests & size.
pub fn verify_file_signature(
    sig: &DetachedFileSignature,
    actual_size: u64,
    actual_sha256_hex: &str,
    actual_blake3_hex: &str,
    expected_pubkey_b64: Option<&str>,
) -> Result<VerifyFileResult, SignError> {
    if sig.version != 1 && sig.version != 2 {
        return Err(SignError::Malformed(
            "Unsupported detached signature version".to_string(),
        ));
    }

    let pub_vec = B64
        .decode(sig.public_key_b64.trim())
        .map_err(|_| SignError::Malformed("Invalid public key base64".to_string()))?;
    let pub_bytes: [u8; 32] = pub_vec
        .try_into()
        .map_err(|_| SignError::Malformed("Public key must be 32 bytes".to_string()))?;
    let computed_fp = compute_fingerprint(&pub_bytes);

    if computed_fp != sig.fingerprint {
        return Ok(VerifyFileResult {
            valid: false,
            signer_label: sig.signer_label.clone(),
            public_key_b64: sig.public_key_b64.clone(),
            fingerprint: computed_fp,
            timestamp_utc: sig.timestamp_utc.clone(),
            file_name: sig.file_name.clone(),
            file_size: actual_size,
            sha256_hex: actual_sha256_hex.to_lowercase(),
            blake3_hex: actual_blake3_hex.to_lowercase(),
            reason: "Fingerprint does not match embedded public key".to_string(),
        });
    }

    if let Some(exp) = expected_pubkey_b64.map(str::trim).filter(|s| !s.is_empty()) {
        let exp_bytes = B64.decode(exp).map_err(|_| {
            SignError::Malformed("Expected public key is not valid Base64".to_string())
        })?;
        let eq = exp_bytes.len() == 32 && bool::from(pub_bytes.ct_eq(exp_bytes.as_slice()));
        if !eq {
            return Ok(VerifyFileResult {
                valid: false,
                signer_label: sig.signer_label.clone(),
                public_key_b64: sig.public_key_b64.clone(),
                fingerprint: computed_fp,
                timestamp_utc: sig.timestamp_utc.clone(),
                file_name: sig.file_name.clone(),
                file_size: actual_size,
                sha256_hex: actual_sha256_hex.to_lowercase(),
                blake3_hex: actual_blake3_hex.to_lowercase(),
                reason: "Signer public key does NOT match the expected trusted key".to_string(),
            });
        }
    }

    let sig_vec = B64
        .decode(sig.signature_b64.trim())
        .map_err(|_| SignError::Malformed("Invalid signature base64".to_string()))?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| SignError::Malformed("Signature must be 64 bytes".to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(&pub_bytes)
        .map_err(|_| SignError::Malformed("Invalid Ed25519 public key point".to_string()))?;
    let signature = Signature::from_bytes(&sig_bytes);

    // First verify the cryptographic signature over the signed file claims
    let digest = if sig.version == 2 {
        file_signing_digest_v2(
            &pub_bytes,
            &sig.signer_label,
            &sig.file_name,
            &sig.timestamp_utc,
            sig.file_size,
            &sig.sha256_hex,
            &sig.blake3_hex,
        )?
    } else {
        file_signing_digest_v1(
            &sig.timestamp_utc,
            sig.file_size,
            &sig.sha256_hex,
            &sig.blake3_hex,
        )?
    };
    if verifying_key.verify_strict(&digest, &signature).is_err() {
        return Ok(VerifyFileResult {
            valid: false,
            signer_label: sig.signer_label.clone(),
            public_key_b64: sig.public_key_b64.clone(),
            fingerprint: computed_fp,
            timestamp_utc: sig.timestamp_utc.clone(),
            file_name: sig.file_name.clone(),
            file_size: actual_size,
            sha256_hex: actual_sha256_hex.to_lowercase(),
            blake3_hex: actual_blake3_hex.to_lowercase(),
            reason: "INVALID SIGNATURE — signature file itself was tampered!".to_string(),
        });
    }

    // Then verify the actual file on disk matches size, SHA-256, and BLAKE3 in constant time
    let sha_match = bool::from(
        sig.sha256_hex
            .to_lowercase()
            .as_bytes()
            .ct_eq(actual_sha256_hex.to_lowercase().as_bytes()),
    );
    let b3_match = bool::from(
        sig.blake3_hex
            .to_lowercase()
            .as_bytes()
            .ct_eq(actual_blake3_hex.to_lowercase().as_bytes()),
    );
    let ok = actual_size == sig.file_size && sha_match && b3_match;

    Ok(VerifyFileResult {
        valid: ok,
        signer_label: sig.signer_label.clone(),
        public_key_b64: sig.public_key_b64.clone(),
        fingerprint: computed_fp,
        timestamp_utc: sig.timestamp_utc.clone(),
        file_name: sig.file_name.clone(),
        file_size: actual_size,
        sha256_hex: actual_sha256_hex.to_lowercase(),
        blake3_hex: actual_blake3_hex.to_lowercase(),
        reason: if ok {
            if sig.version == 2 {
                "Valid CipherSign-v2 Ed25519 signature — file digests and metadata match 100%."
                    .to_string()
            } else {
                "Valid legacy CipherSign-v1 Ed25519 signature — file size, SHA-256, and BLAKE3 match 100%."
                    .to_string()
            }
        } else {
            "FILE TAMPERED — file content does NOT match the signed SHA-256 / BLAKE3 digests!"
                .to_string()
        },
    })
}

/// Stream a reader through SHA-256, SHA-512, and BLAKE3 in a single 64 KiB chunked pass.
pub fn hash_reader<R: Read>(mut reader: R) -> Result<FileDigestReport, SignError> {
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| SignError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        sha256.update(slice);
        sha512.update(slice);
        b3.update(slice);
        total = total.saturating_add(n as u64);
    }

    Ok(FileDigestReport {
        file_size: total,
        sha256_hex: hex::encode(sha256.finalize()),
        sha512_hex: hex::encode(sha512.finalize()),
        blake3_hex: b3.finalize().to_hex().to_string(),
    })
}

/// Verify an actual SHA-256 hex digest against a standard `SHA256SUMS.txt` manifest or raw 64-hex hash.
pub fn verify_checksum_manifest(
    manifest_text: &str,
    file_name: &str,
    actual_sha256_hex: &str,
) -> ChecksumMatchResult {
    let actual_lower = actual_sha256_hex.trim().to_lowercase();
    let trimmed = manifest_text.trim();

    // Direct single-hash comparison
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let exp = trimmed.to_lowercase();
        let matched = bool::from(exp.as_bytes().ct_eq(actual_lower.as_bytes()));
        return ChecksumMatchResult {
            matched,
            found_in_manifest: true,
            expected_sha256: Some(exp),
            actual_sha256: actual_lower,
            reason: if matched {
                "SHA-256 matches expected checksum!".to_string()
            } else {
                "SHA-256 MISMATCH — file is corrupted or modified!".to_string()
            },
        };
    }

    let base_name = file_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(file_name)
        .trim();

    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash_part) = parts.next() else {
            continue;
        };
        let Some(name_part) = parts.next() else {
            continue;
        };
        let clean_name = name_part.trim_start_matches('*');
        let clean_base = clean_name.rsplit(['/', '\\']).next().unwrap_or(clean_name);
        if hash_part.len() == 64
            && hash_part.chars().all(|c| c.is_ascii_hexdigit())
            && (clean_name == file_name || clean_base == base_name)
        {
            let exp = hash_part.to_lowercase();
            let matched = bool::from(exp.as_bytes().ct_eq(actual_lower.as_bytes()));
            return ChecksumMatchResult {
                matched,
                found_in_manifest: true,
                expected_sha256: Some(exp),
                actual_sha256: actual_lower,
                reason: if matched {
                    format!("Matched `{base_name}` in SHA256SUMS — file integrity verified.")
                } else {
                    format!("MISMATCH for `{base_name}` in SHA256SUMS — DO NOT TRUST THIS FILE!")
                },
            };
        }
    }

    ChecksumMatchResult {
        matched: false,
        found_in_manifest: false,
        expected_sha256: None,
        actual_sha256: actual_lower,
        reason: format!("No entry for `{base_name}` found in manifest."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn identity_encrypt_unlock_and_tamper_rejection() {
        let (mut enc, unlocked) = create_identity(
            "Synthetic Ed25519 Test",
            "CorrectHorseBattery99!",
            KdfProfile::Mobile,
        )
        .expect("create identity");

        // Debug must never expose seed bytes
        let dbg = format!("{unlocked:?}");
        assert!(dbg.contains("[REDACTED]"));

        // Valid unlock succeeds
        let reopened = unlock_identity(&enc, "CorrectHorseBattery99!").expect("unlock");
        assert_eq!(reopened.fingerprint, unlocked.fingerprint);
        assert_eq!(reopened.public_key_b64, unlocked.public_key_b64);

        // Wrong passphrase fails
        assert!(matches!(
            unlock_identity(&enc, "WrongPassphrase99!"),
            Err(SignError::AuthFailed)
        ));

        // KDF DoS / weak floor rejected
        let mut dos = enc.clone();
        dos.kdf.m_cost_kib = 1024;
        assert!(matches!(
            unlock_identity(&dos, "CorrectHorseBattery99!"),
            Err(SignError::InvalidKdfParams)
        ));

        // Bitflip in ciphertext fails authentication
        let mut ct = B64.decode(&enc.ciphertext_b64).unwrap();
        ct[0] ^= 0x01;
        enc.ciphertext_b64 = B64.encode(ct);
        assert!(matches!(
            unlock_identity(&enc, "CorrectHorseBattery99!"),
            Err(SignError::AuthFailed)
        ));
    }

    #[test]
    fn message_sign_verify_and_tamper_detection() {
        let (_, id) =
            create_identity("Alice Synth", "UltraSecurePass2026!", KdfProfile::Mobile).unwrap();
        let (_, other) =
            create_identity("Bob Synth", "AnotherSecurePass2026!", KdfProfile::Mobile).unwrap();

        let armored = id.sign_message("Transfer confirmed: synthetic order #42.");
        let ok = verify_signed_message(&armored, Some(&id.public_key_b64)).unwrap();
        assert!(ok.valid);
        assert_eq!(ok.fingerprint, id.fingerprint);

        // Single character tamper invalidates signature
        let tampered = armored.replace("#42", "#43");
        let bad = verify_signed_message(&tampered, None).unwrap();
        assert!(!bad.valid);

        // Wrong expected trusted key fails
        let wrong_key = verify_signed_message(&armored, Some(&other.public_key_b64)).unwrap();
        assert!(!wrong_key.valid);
    }

    #[test]
    fn file_digest_sign_verify_and_checksums() {
        let (_, id) = create_identity(
            "Release Signer",
            "ReleasePassphrase2026!",
            KdfProfile::Mobile,
        )
        .unwrap();
        let payload = b"synthetic-cipherone-binary-payload-v1.3.0";
        let report = hash_reader(Cursor::new(payload)).unwrap();
        assert_eq!(report.file_size, payload.len() as u64);

        let sig = id
            .sign_file_digest(
                "artifact.bin",
                report.file_size,
                &report.sha256_hex,
                &report.blake3_hex,
            )
            .unwrap();

        let verified = verify_file_signature(
            &sig,
            report.file_size,
            &report.sha256_hex,
            &report.blake3_hex,
            Some(&id.public_key_b64),
        )
        .unwrap();
        assert!(verified.valid);

        // Tampered file hash fails
        let mut fake_sha = report.sha256_hex.clone();
        fake_sha.replace_range(
            0..2,
            if fake_sha.starts_with("00") {
                "ff"
            } else {
                "00"
            },
        );
        let tampered =
            verify_file_signature(&sig, report.file_size, &fake_sha, &report.blake3_hex, None)
                .unwrap();
        assert!(!tampered.valid);

        // SHA256SUMS manifest verification
        let manifest = format!("{}  artifact.bin\n", report.sha256_hex);
        let m_ok = verify_checksum_manifest(&manifest, "artifact.bin", &report.sha256_hex);
        assert!(m_ok.matched);
        let m_bad = verify_checksum_manifest(&manifest, "artifact.bin", &fake_sha);
        assert!(!m_bad.matched);
    }

    #[test]
    fn ciphersign_v2_authenticates_metadata_and_enforces_12_char_passphrase() {
        // Passphrases under 12 characters must be rejected
        assert!(matches!(
            create_identity("Short", "12345678901", KdfProfile::Mobile),
            Err(SignError::WeakPassphrase)
        ));

        let (_, id) =
            create_identity("Alice Real", "StrongPassphrase12!", KdfProfile::Mobile).unwrap();
        let armored = id.sign_message("Authenticated v2 payload");
        assert!(armored.contains("Version: CipherSign-v2"));
        assert!(verify_signed_message(&armored, None).unwrap().valid);

        // Spoofing the Signer header in v2 MUST invalidate the signature
        let spoofed_signer = armored.replace("Signer: Alice Real", "Signer: CEO Imposter");
        assert!(
            !verify_signed_message(&spoofed_signer, None).unwrap().valid,
            "v2 must reject tampered Signer label"
        );

        // Spoofing file_name in a v2 detached file signature MUST invalidate it
        let report = hash_reader(Cursor::new(b"v2-file-bytes")).unwrap();
        let mut sig = id
            .sign_file_digest(
                "invoice.pdf",
                report.file_size,
                &report.sha256_hex,
                &report.blake3_hex,
            )
            .unwrap();
        assert_eq!(sig.version, 2);
        sig.file_name = "malware.exe".to_string();
        let res = verify_file_signature(
            &sig,
            report.file_size,
            &report.sha256_hex,
            &report.blake3_hex,
            None,
        )
        .unwrap();
        assert!(!res.valid, "v2 must reject tampered file_name");
    }
}
