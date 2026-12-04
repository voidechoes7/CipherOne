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
use fips204::ml_dsa_87;
use fips204::traits::{
    KeyGen as PqKeyGen, SerDes as PqSerDes, Signer as PqSigner, Verifier as PqVerifier,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const KEY_AAD_DOMAIN: &[u8] = b"CIPHERSIGN-KEY-V1\0";
const KEY_AAD_DOMAIN_V2_PQ: &[u8] = b"CIPHERSIGN-KEY-V2-PQ\0";
const MSG_SIGN_DOMAIN_V1: &[u8] = b"CIPHERSIGN-V1-MSG\0";
const FILE_SIGN_DOMAIN_V1: &[u8] = b"CIPHERSIGN-V1-FILE\0";
const MSG_SIGN_DOMAIN_V2: &[u8] = b"CIPHERSIGN-V2-MSG\0";
const FILE_SIGN_DOMAIN_V2: &[u8] = b"CIPHERSIGN-V2-FILE\0";
const MSG_SIGN_DOMAIN_V3_PQ: &[u8] = b"CIPHERSIGN-V3-PQ-MSG\0";
const FILE_SIGN_DOMAIN_V3_PQ: &[u8] = b"CIPHERSIGN-V3-PQ-FILE\0";
const MLDSA_MSG_CTX: &[u8] = b"CIPHERSIGN-V3-PQ-MSG";
const MLDSA_FILE_CTX: &[u8] = b"CIPHERSIGN-V3-PQ-FILE";
const FP_DOMAIN: &[u8] = b"CIPHERSIGN-FP-V1\0";
const FP_DOMAIN_PQ: &[u8] = b"CIPHERSIGN-FP-V2-PQ\0";

pub const HYBRID_PQ_ALGORITHM: &str = "Ed25519+ML-DSA-87";
pub const LEGACY_ED25519_ALGORITHM: &str = "Ed25519";

pub const MIN_PASSPHRASE_CHARS: usize = 12;
pub const MIN_KDF_MEM_KIB: u32 = 64 * 1024;
pub const MAX_KDF_MEM_KIB: u32 = 512 * 1024;
pub const MIN_KDF_ITERATIONS: u32 = 3;
pub const MAX_KDF_ITERATIONS: u32 = 20;
pub const MIN_KDF_PARALLELISM: u32 = 1;
pub const MAX_KDF_PARALLELISM: u32 = 8;

fn default_legacy_algorithm() -> String {
    LEGACY_ED25519_ALGORITHM.to_string()
}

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
    #[serde(default = "default_legacy_algorithm")]
    pub algorithm: String,
    pub public_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key_b64: Option<String>,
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
    pub algorithm: String,
    pub post_quantum: bool,
    pub public_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key_b64: Option<String>,
    pub fingerprint: String,
    pub unlocked: bool,
}

pub struct UnlockedSigningIdentity {
    pub id: String,
    pub label: String,
    pub created_utc: String,
    pub algorithm: String,
    pub public_key: [u8; 32],
    pub public_key_b64: String,
    pub pq_public_key: Option<Vec<u8>>,
    pub pq_public_key_b64: Option<String>,
    pub fingerprint: String,
    seed: Zeroizing<[u8; 32]>,
    pq_seed: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for UnlockedSigningIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedSigningIdentity")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .field("seed", &"[REDACTED]")
            .field(
                "pq_seed",
                if self.pq_seed.is_some() {
                    &"[REDACTED]"
                } else {
                    &"None"
                },
            )
            .finish()
    }
}

impl Drop for UnlockedSigningIdentity {
    fn drop(&mut self) {
        self.seed.zeroize();
        if let Some(ref mut pq) = self.pq_seed {
            pq.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyMessageResult {
    pub valid: bool,
    pub algorithm: String,
    pub post_quantum: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key_b64: Option<String>,
    pub fingerprint: String,
    pub timestamp_utc: String,
    pub file_name: String,
    pub file_size: u64,
    pub sha256_hex: String,
    pub blake3_hex: String,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyFileResult {
    pub valid: bool,
    pub algorithm: String,
    pub post_quantum: bool,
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

/// Compute human-verifiable fingerprint `CSIGN-XXXX-XXXX-XXXX-XXXX` from legacy Ed25519 public key bytes.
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

/// Compute human-verifiable post-quantum hybrid fingerprint `CSIGN-PQ-XXXX-XXXX-XXXX-XXXX`
/// cryptographically binding BOTH the Ed25519 and NIST FIPS 204 ML-DSA-87 public keys.
pub fn compute_pq_fingerprint(ed25519_pub: &[u8; 32], pq_pub: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FP_DOMAIN_PQ);
    hasher.update(ed25519_pub);
    hasher.update((pq_pub.len() as u64).to_le_bytes());
    hasher.update(pq_pub);
    let digest = hasher.finalize();
    let hex_str = hex::encode_upper(&digest[..8]);
    format!(
        "CSIGN-PQ-{}-{}-{}-{}",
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

fn build_key_aad_v1(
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

fn build_key_aad_v2_pq(
    id: &str,
    pubkey: &[u8; 32],
    pq_pubkey: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Vec<u8> {
    let pq_hash = Sha256::digest(pq_pubkey);
    let mut aad = Vec::with_capacity(KEY_AAD_DOMAIN_V2_PQ.len() + id.len() + 32 + 32 + 12);
    aad.extend_from_slice(KEY_AAD_DOMAIN_V2_PQ);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(pubkey);
    aad.extend_from_slice(&pq_hash);
    aad.extend_from_slice(&m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&t_cost.to_le_bytes());
    aad.extend_from_slice(&p_cost.to_le_bytes());
    aad
}

/// Create a fresh Hybrid Post-Quantum (**Ed25519 + NIST FIPS 204 ML-DSA-87**, CNSA 2.0 Category 5)
/// signing identity encrypted with Argon2id + ChaCha20-Poly1305.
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

    // NIST FIPS 204 ML-DSA-87 (Security Category 5 — NSA CNSA 2.0 compliant)
    let mut pq_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(pq_seed.as_mut());
    let (pq_pk, _pq_sk) = ml_dsa_87::KG::keygen_from_seed(&pq_seed);
    let pq_pk_bytes = pq_pk.into_bytes().to_vec();
    let pq_public_key_b64 = B64.encode(&pq_pk_bytes);

    let fingerprint = compute_pq_fingerprint(&public_key, &pq_pk_bytes);

    let id = Uuid::new_v4().to_string();
    let created_utc = Utc::now().to_rfc3339();
    let (m_cost_kib, t_cost, p_cost) = profile.params();

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut combined_secrets = Zeroizing::new([0u8; 64]);
    combined_secrets[..32].copy_from_slice(seed.as_slice());
    combined_secrets[32..64].copy_from_slice(pq_seed.as_slice());

    let kek = derive_kek(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    let cipher = ChaCha20Poly1305::new(kek.as_ref().into());
    let aad = build_key_aad_v2_pq(&id, &public_key, &pq_pk_bytes, m_cost_kib, t_cost, p_cost);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: combined_secrets.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| SignError::AuthFailed)?;

    let file = EncryptedIdentityFile {
        version: 2,
        id: id.clone(),
        label: clean_label.to_string(),
        created_utc: created_utc.clone(),
        algorithm: HYBRID_PQ_ALGORITHM.to_string(),
        public_key_b64: public_key_b64.clone(),
        pq_public_key_b64: Some(pq_public_key_b64.clone()),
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
        algorithm: HYBRID_PQ_ALGORITHM.to_string(),
        public_key,
        public_key_b64,
        pq_public_key: Some(pq_pk_bytes),
        pq_public_key_b64: Some(pq_public_key_b64),
        fingerprint,
        seed,
        pq_seed: Some(pq_seed),
    };

    Ok((file, unlocked))
}

/// Unlock an encrypted signing identity file (`v2` Hybrid Ed25519+ML-DSA-87 or legacy `v1` Ed25519)
/// in memory after verifying AEAD tag & public-key consistency.
pub fn unlock_identity(
    file: &EncryptedIdentityFile,
    passphrase: &str,
) -> Result<UnlockedSigningIdentity, SignError> {
    if (file.version != 1 && file.version != 2) || file.kdf.algorithm != "Argon2id" {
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

    if file.version == 2 {
        let pq_pub_b64 = file
            .pq_public_key_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SignError::Malformed("Missing ML-DSA-87 public key in v2 PQ identity".to_string())
            })?;
        let expected_pq_pub = B64.decode(pq_pub_b64).map_err(|_| {
            SignError::Malformed("Invalid ML-DSA-87 public key encoding".to_string())
        })?;
        if expected_pq_pub.len() != ml_dsa_87::PK_LEN {
            return Err(SignError::Malformed(format!(
                "ML-DSA-87 public key must be {} bytes",
                ml_dsa_87::PK_LEN
            )));
        }

        let aad = build_key_aad_v2_pq(
            &file.id,
            &expected_pub,
            &expected_pq_pub,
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
        if pt.len() != 64 {
            return Err(SignError::AuthFailed);
        }

        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&pt[..32]);
        let mut pq_seed = Zeroizing::new([0u8; 32]);
        pq_seed.copy_from_slice(&pt[32..64]);

        let derived_pub = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        if !bool::from(derived_pub.ct_eq(&expected_pub)) {
            return Err(SignError::AuthFailed);
        }
        let (derived_pq_pk, _) = ml_dsa_87::KG::keygen_from_seed(&pq_seed);
        let derived_pq_bytes = derived_pq_pk.into_bytes();
        if !bool::from(
            derived_pq_bytes
                .as_slice()
                .ct_eq(expected_pq_pub.as_slice()),
        ) {
            return Err(SignError::AuthFailed);
        }

        let expected_fp = compute_pq_fingerprint(&expected_pub, &expected_pq_pub);
        if expected_fp != file.fingerprint {
            return Err(SignError::AuthFailed);
        }

        return Ok(UnlockedSigningIdentity {
            id: file.id.clone(),
            label: file.label.clone(),
            created_utc: file.created_utc.clone(),
            algorithm: HYBRID_PQ_ALGORITHM.to_string(),
            public_key: expected_pub,
            public_key_b64: file.public_key_b64.clone(),
            pq_public_key: Some(expected_pq_pub),
            pq_public_key_b64: Some(pq_pub_b64.to_string()),
            fingerprint: expected_fp,
            seed,
            pq_seed: Some(pq_seed),
        });
    }

    // Legacy v1 (classical Ed25519)
    let aad = build_key_aad_v1(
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
        algorithm: LEGACY_ED25519_ALGORITHM.to_string(),
        public_key: expected_pub,
        public_key_b64: file.public_key_b64.clone(),
        pq_public_key: None,
        pq_public_key_b64: None,
        fingerprint: expected_fp,
        seed,
        pq_seed: None,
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

fn msg_signing_digest_v3_pq(
    public_key: &[u8; 32],
    pq_public_key: &[u8],
    signer_label: &str,
    timestamp_utc: &str,
    message: &str,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(MSG_SIGN_DOMAIN_V3_PQ);
    hasher.update(public_key);
    hasher.update((pq_public_key.len() as u64).to_le_bytes());
    hasher.update(pq_public_key);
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

#[allow(clippy::too_many_arguments)]
fn file_signing_digest_v3_pq(
    public_key: &[u8; 32],
    pq_public_key: &[u8],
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
    hasher.update(FILE_SIGN_DOMAIN_V3_PQ);
    hasher.update(public_key);
    hasher.update((pq_public_key.len() as u64).to_le_bytes());
    hasher.update(pq_public_key);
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

fn matches_expected_identity(
    expected_raw: &str,
    ed_pub: &[u8; 32],
    pq_pub: Option<&[u8]>,
    fingerprint: &str,
) -> Result<bool, SignError> {
    let exp = expected_raw.trim();
    if exp.starts_with("CSIGN-") {
        return Ok(bool::from(exp.as_bytes().ct_eq(fingerprint.as_bytes())));
    }
    let exp_bytes = B64
        .decode(exp)
        .map_err(|_| SignError::Malformed("Expected public key is not valid Base64".to_string()))?;
    if exp_bytes.len() == 32 && bool::from(ed_pub.ct_eq(exp_bytes.as_slice())) {
        return Ok(true);
    }
    if let Some(pq) = pq_pub {
        if exp_bytes.len() == pq.len() && bool::from(pq.ct_eq(exp_bytes.as_slice())) {
            return Ok(true);
        }
    }
    Ok(false)
}

impl UnlockedSigningIdentity {
    pub fn is_post_quantum(&self) -> bool {
        self.pq_seed.is_some() && self.pq_public_key.is_some()
    }

    pub fn summary(&self) -> IdentitySummary {
        IdentitySummary {
            id: self.id.clone(),
            label: self.label.clone(),
            created_utc: self.created_utc.clone(),
            algorithm: self.algorithm.clone(),
            post_quantum: self.is_post_quantum(),
            public_key_b64: self.public_key_b64.clone(),
            pq_public_key_b64: self.pq_public_key_b64.clone(),
            fingerprint: self.fingerprint.clone(),
            unlocked: true,
        }
    }

    /// Sign a UTF-8 message as canonical CipherSign-v3-PQ (Hybrid Ed25519 + NIST FIPS 204 ML-DSA-87)
    /// when unlocked with a PQ identity, or CipherSign-v2 for legacy Ed25519 keys.
    pub fn sign_message(&self, message: &str) -> String {
        let normalized = message.replace("\r\n", "\n");
        let timestamp_utc = Utc::now().to_rfc3339();
        let safe_label = self.label.replace(['\r', '\n'], " ").trim().to_string();

        if let (Some(pq_seed), Some(pq_pub), Some(pq_pub_b64)) = (
            self.pq_seed.as_ref(),
            self.pq_public_key.as_deref(),
            self.pq_public_key_b64.as_deref(),
        ) {
            let digest = msg_signing_digest_v3_pq(
                &self.public_key,
                pq_pub,
                &safe_label,
                &timestamp_utc,
                &normalized,
            );
            let signing_key = SigningKey::from_bytes(&self.seed);
            let sig = signing_key.sign(&digest);
            let sig_b64 = B64.encode(sig.to_bytes());

            let (_, pq_sk) = ml_dsa_87::KG::keygen_from_seed(pq_seed);
            let pq_sig = pq_sk
                .try_sign_with_rng(&mut OsRng, &digest, MLDSA_MSG_CTX)
                .expect("ML-DSA-87 signing with OsRng must succeed");
            let pq_sig_b64 = B64.encode(pq_sig);

            return format!(
                "-----BEGIN CIPHERSIGN SIGNED MESSAGE-----\nVersion: CipherSign-v3-PQ\nAlgorithm: {HYBRID_PQ_ALGORITHM}\nSigner: {safe_label}\nFingerprint: {}\nPublicKey: {}\nPqPublicKey: {pq_pub_b64}\nTimestamp: {timestamp_utc}\nSignature: {sig_b64}\nPqSignature: {pq_sig_b64}\n\n{normalized}\n-----END CIPHERSIGN SIGNED MESSAGE-----",
                self.fingerprint, self.public_key_b64
            );
        }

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
    /// using CipherSign-v3-PQ (Ed25519 + NIST FIPS 204 ML-DSA-87) for PQ identities, or v2 for legacy keys.
    pub fn sign_file_digest(
        &self,
        file_name: &str,
        file_size: u64,
        sha256_hex: &str,
        blake3_hex: &str,
    ) -> Result<DetachedFileSignature, SignError> {
        let timestamp_utc = Utc::now().to_rfc3339();

        if let (Some(pq_seed), Some(pq_pub), Some(pq_pub_b64)) = (
            self.pq_seed.as_ref(),
            self.pq_public_key.as_deref(),
            self.pq_public_key_b64.as_deref(),
        ) {
            let digest = file_signing_digest_v3_pq(
                &self.public_key,
                pq_pub,
                &self.label,
                file_name,
                &timestamp_utc,
                file_size,
                sha256_hex,
                blake3_hex,
            )?;
            let signing_key = SigningKey::from_bytes(&self.seed);
            let sig = signing_key.sign(&digest);

            let (_, pq_sk) = ml_dsa_87::KG::keygen_from_seed(pq_seed);
            let pq_sig = pq_sk
                .try_sign_with_rng(&mut OsRng, &digest, MLDSA_FILE_CTX)
                .map_err(|e| SignError::VerificationFailed(format!("ML-DSA-87 sign error: {e}")))?;

            return Ok(DetachedFileSignature {
                version: 3,
                algorithm: "Ed25519+ML-DSA-87+SHA512+SHA256+BLAKE3".to_string(),
                signer_label: self.label.clone(),
                public_key_b64: self.public_key_b64.clone(),
                pq_public_key_b64: Some(pq_pub_b64.to_string()),
                fingerprint: self.fingerprint.clone(),
                timestamp_utc,
                file_name: file_name.to_string(),
                file_size,
                sha256_hex: sha256_hex.to_lowercase(),
                blake3_hex: blake3_hex.to_lowercase(),
                signature_b64: B64.encode(sig.to_bytes()),
                pq_signature_b64: Some(B64.encode(pq_sig)),
            });
        }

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
            pq_public_key_b64: None,
            fingerprint: self.fingerprint.clone(),
            timestamp_utc,
            file_name: file_name.to_string(),
            file_size,
            sha256_hex: sha256_hex.to_lowercase(),
            blake3_hex: blake3_hex.to_lowercase(),
            signature_b64: B64.encode(sig.to_bytes()),
            pq_signature_b64: None,
        })
    }
}

/// Verify a canonical CipherSign armored message block (`v3-PQ`, `v2`, or legacy `v1`).
/// For `CipherSign-v3-PQ`, BOTH Ed25519 AND NIST FIPS 204 ML-DSA-87 signatures MUST verify.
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
    let mut pq_public_key_b64 = String::new();
    let mut timestamp_utc = String::new();
    let mut sig_b64 = String::new();
    let mut pq_sig_b64 = String::new();

    for line in header_block.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim().to_string();
            match k.trim() {
                "Version" => version = val,
                "Signer" => signer_label = val,
                "Fingerprint" => fingerprint = val,
                "PublicKey" => public_key_b64 = val,
                "PqPublicKey" => pq_public_key_b64 = val,
                "Timestamp" => timestamp_utc = val,
                "Signature" => sig_b64 = val,
                "PqSignature" => pq_sig_b64 = val,
                _ => {}
            }
        }
    }

    if (version != "CipherSign-v1" && version != "CipherSign-v2" && version != "CipherSign-v3-PQ")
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

    let is_pq = version == "CipherSign-v3-PQ";
    let pq_pub_bytes: Option<Vec<u8>> = if is_pq {
        if pq_public_key_b64.is_empty() || pq_sig_b64.is_empty() {
            return Err(SignError::Malformed(
                "Missing ML-DSA-87 post-quantum public key or signature in CipherSign-v3-PQ block"
                    .to_string(),
            ));
        }
        let decoded = B64
            .decode(&pq_public_key_b64)
            .map_err(|_| SignError::Malformed("Invalid PqPublicKey base64".to_string()))?;
        if decoded.len() != ml_dsa_87::PK_LEN {
            return Err(SignError::Malformed(format!(
                "ML-DSA-87 public key must be {} bytes",
                ml_dsa_87::PK_LEN
            )));
        }
        Some(decoded)
    } else {
        None
    };

    let algo_label = if is_pq {
        HYBRID_PQ_ALGORITHM.to_string()
    } else {
        LEGACY_ED25519_ALGORITHM.to_string()
    };

    let computed_fp = match pq_pub_bytes.as_deref() {
        Some(pq) => compute_pq_fingerprint(&pub_bytes, pq),
        None => compute_fingerprint(&pub_bytes),
    };
    if !fingerprint.is_empty() && fingerprint != computed_fp {
        return Ok(VerifyMessageResult {
            valid: false,
            algorithm: algo_label,
            post_quantum: is_pq,
            signer_label,
            public_key_b64,
            fingerprint: computed_fp,
            timestamp_utc,
            message: body.to_string(),
            reason: "Fingerprint mismatch with embedded public key".to_string(),
        });
    }

    if let Some(exp) = expected_pubkey_b64.map(str::trim).filter(|s| !s.is_empty()) {
        let eq = matches_expected_identity(exp, &pub_bytes, pq_pub_bytes.as_deref(), &computed_fp)?;
        if !eq {
            return Ok(VerifyMessageResult {
                valid: false,
                algorithm: algo_label,
                post_quantum: is_pq,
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

    if let Some(pq_pub) = pq_pub_bytes.as_deref() {
        let pq_sig_vec = B64
            .decode(&pq_sig_b64)
            .map_err(|_| SignError::Malformed("Invalid PqSignature base64".to_string()))?;
        let pq_sig_arr: [u8; ml_dsa_87::SIG_LEN] = pq_sig_vec.try_into().map_err(|_| {
            SignError::Malformed(format!(
                "ML-DSA-87 signature must be {} bytes",
                ml_dsa_87::SIG_LEN
            ))
        })?;
        let pq_pk_arr: [u8; ml_dsa_87::PK_LEN] = pq_pub.try_into().unwrap();
        let pq_pk = ml_dsa_87::PublicKey::try_from_bytes(pq_pk_arr)
            .map_err(|e| SignError::Malformed(format!("Invalid ML-DSA-87 public key: {e}")))?;

        let digest =
            msg_signing_digest_v3_pq(&pub_bytes, pq_pub, &signer_label, &timestamp_utc, body);
        let ed_ok = verifying_key.verify_strict(&digest, &signature).is_ok();
        let pq_ok = pq_pk.verify(&digest, &pq_sig_arr, MLDSA_MSG_CTX);
        let ok = ed_ok && pq_ok;

        return Ok(VerifyMessageResult {
            valid: ok,
            algorithm: algo_label,
            post_quantum: true,
            signer_label,
            public_key_b64,
            fingerprint: computed_fp,
            timestamp_utc,
            message: body.to_string(),
            reason: if ok {
                "Valid CipherSign-v3-PQ Hybrid (Ed25519 + NIST FIPS 204 ML-DSA-87, CNSA 2.0) signature — quantum-safe authenticity confirmed."
                    .to_string()
            } else if !pq_ok {
                "INVALID POST-QUANTUM SIGNATURE (ML-DSA-87 failed) — message or header was altered!"
                    .to_string()
            } else {
                "INVALID SIGNATURE (Ed25519 failed) — message or header was altered!".to_string()
            },
        });
    }

    let digest = if version == "CipherSign-v2" {
        msg_signing_digest_v2(&pub_bytes, &signer_label, &timestamp_utc, body)
    } else {
        msg_signing_digest_v1(&timestamp_utc, body)
    };

    let ok = verifying_key.verify_strict(&digest, &signature).is_ok();
    Ok(VerifyMessageResult {
        valid: ok,
        algorithm: algo_label,
        post_quantum: false,
        signer_label,
        public_key_b64,
        fingerprint: computed_fp,
        timestamp_utc,
        message: body.to_string(),
        reason: if ok {
            if version == "CipherSign-v2" {
                "Valid legacy CipherSign-v2 Ed25519 signature (classical only — upgrade identity to ML-DSA-87 for post-quantum safety)."
                    .to_string()
            } else {
                "Valid legacy CipherSign-v1 Ed25519 signature (classical only; v1 does not authenticate Signer label)."
                    .to_string()
            }
        } else {
            "INVALID SIGNATURE — message or header was altered!".to_string()
        },
    })
}

/// Verify a detached `.csig` file signature (`v3` Hybrid PQ, `v2`, or legacy `v1`) against actual file digests & size.
pub fn verify_file_signature(
    sig: &DetachedFileSignature,
    actual_size: u64,
    actual_sha256_hex: &str,
    actual_blake3_hex: &str,
    expected_pubkey_b64: Option<&str>,
) -> Result<VerifyFileResult, SignError> {
    if sig.version != 1 && sig.version != 2 && sig.version != 3 {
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

    let is_pq = sig.version == 3;
    let pq_pub_bytes: Option<Vec<u8>> = if is_pq {
        let pq_pub_b64 = sig
            .pq_public_key_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SignError::Malformed("Missing ML-DSA-87 public key in v3 PQ signature".to_string())
            })?;
        let decoded = B64
            .decode(pq_pub_b64)
            .map_err(|_| SignError::Malformed("Invalid ML-DSA-87 public key base64".to_string()))?;
        if decoded.len() != ml_dsa_87::PK_LEN {
            return Err(SignError::Malformed(format!(
                "ML-DSA-87 public key must be {} bytes",
                ml_dsa_87::PK_LEN
            )));
        }
        Some(decoded)
    } else {
        None
    };

    let algo_label = if is_pq {
        HYBRID_PQ_ALGORITHM.to_string()
    } else {
        LEGACY_ED25519_ALGORITHM.to_string()
    };

    let computed_fp = match pq_pub_bytes.as_deref() {
        Some(pq) => compute_pq_fingerprint(&pub_bytes, pq),
        None => compute_fingerprint(&pub_bytes),
    };

    if computed_fp != sig.fingerprint {
        return Ok(VerifyFileResult {
            valid: false,
            algorithm: algo_label,
            post_quantum: is_pq,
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
        let eq = matches_expected_identity(exp, &pub_bytes, pq_pub_bytes.as_deref(), &computed_fp)?;
        if !eq {
            return Ok(VerifyFileResult {
                valid: false,
                algorithm: algo_label,
                post_quantum: is_pq,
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

    if let Some(pq_pub) = pq_pub_bytes.as_deref() {
        let pq_sig_b64 = sig
            .pq_signature_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SignError::Malformed(
                    "Missing ML-DSA-87 signature in v3 PQ file signature".to_string(),
                )
            })?;
        let pq_sig_vec = B64
            .decode(pq_sig_b64)
            .map_err(|_| SignError::Malformed("Invalid ML-DSA-87 signature base64".to_string()))?;
        let pq_sig_arr: [u8; ml_dsa_87::SIG_LEN] = pq_sig_vec.try_into().map_err(|_| {
            SignError::Malformed(format!(
                "ML-DSA-87 signature must be {} bytes",
                ml_dsa_87::SIG_LEN
            ))
        })?;
        let pq_pk_arr: [u8; ml_dsa_87::PK_LEN] = pq_pub.try_into().unwrap();
        let pq_pk = ml_dsa_87::PublicKey::try_from_bytes(pq_pk_arr)
            .map_err(|e| SignError::Malformed(format!("Invalid ML-DSA-87 public key: {e}")))?;

        let digest = file_signing_digest_v3_pq(
            &pub_bytes,
            pq_pub,
            &sig.signer_label,
            &sig.file_name,
            &sig.timestamp_utc,
            sig.file_size,
            &sig.sha256_hex,
            &sig.blake3_hex,
        )?;
        let ed_ok = verifying_key.verify_strict(&digest, &signature).is_ok();
        let pq_ok = pq_pk.verify(&digest, &pq_sig_arr, MLDSA_FILE_CTX);
        if !ed_ok || !pq_ok {
            return Ok(VerifyFileResult {
                valid: false,
                algorithm: algo_label,
                post_quantum: true,
                signer_label: sig.signer_label.clone(),
                public_key_b64: sig.public_key_b64.clone(),
                fingerprint: computed_fp,
                timestamp_utc: sig.timestamp_utc.clone(),
                file_name: sig.file_name.clone(),
                file_size: actual_size,
                sha256_hex: actual_sha256_hex.to_lowercase(),
                blake3_hex: actual_blake3_hex.to_lowercase(),
                reason: if !pq_ok {
                    "INVALID POST-QUANTUM SIGNATURE (ML-DSA-87 failed) — signature file was tampered!"
                        .to_string()
                } else {
                    "INVALID SIGNATURE (Ed25519 failed) — signature file was tampered!".to_string()
                },
            });
        }
    } else {
        // Legacy v1/v2 classical Ed25519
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
                algorithm: algo_label,
                post_quantum: false,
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
    }

    // Verify actual file on disk matches size, SHA-256, and BLAKE3 in constant time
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
        algorithm: algo_label,
        post_quantum: is_pq,
        signer_label: sig.signer_label.clone(),
        public_key_b64: sig.public_key_b64.clone(),
        fingerprint: computed_fp,
        timestamp_utc: sig.timestamp_utc.clone(),
        file_name: sig.file_name.clone(),
        file_size: actual_size,
        sha256_hex: actual_sha256_hex.to_lowercase(),
        blake3_hex: actual_blake3_hex.to_lowercase(),
        reason: if ok {
            if is_pq {
                "Valid CipherSign-v3-PQ Hybrid (Ed25519 + NIST FIPS 204 ML-DSA-87, CNSA 2.0) signature — file digests & metadata match 100%."
                    .to_string()
            } else if sig.version == 2 {
                "Valid legacy CipherSign-v2 Ed25519 signature — file digests and metadata match 100%."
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
            "Synthetic Hybrid PQ Test",
            "CorrectHorseBattery99!",
            KdfProfile::Mobile,
        )
        .expect("create identity");

        assert_eq!(enc.version, 2);
        assert_eq!(enc.algorithm, HYBRID_PQ_ALGORITHM);
        assert!(enc.fingerprint.starts_with("CSIGN-PQ-"));
        assert!(unlocked.is_post_quantum());

        // Debug must never expose seed bytes
        let dbg = format!("{unlocked:?}");
        assert!(dbg.contains("[REDACTED]"));

        // Valid unlock succeeds
        let reopened = unlock_identity(&enc, "CorrectHorseBattery99!").expect("unlock");
        assert_eq!(reopened.fingerprint, unlocked.fingerprint);
        assert_eq!(reopened.public_key_b64, unlocked.public_key_b64);
        assert_eq!(reopened.pq_public_key_b64, unlocked.pq_public_key_b64);
        assert!(reopened.is_post_quantum());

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
    fn hybrid_pq_message_sign_verify_and_dual_signature_tamper_detection() {
        let (_, id) =
            create_identity("Alice PQ", "UltraSecurePass2026!", KdfProfile::Mobile).unwrap();
        let (_, other) =
            create_identity("Bob PQ", "AnotherSecurePass2026!", KdfProfile::Mobile).unwrap();

        let armored = id.sign_message("Transfer confirmed: synthetic PQ order #42.");
        assert!(armored.contains("Version: CipherSign-v3-PQ"));
        assert!(armored.contains("Algorithm: Ed25519+ML-DSA-87"));

        let ok = verify_signed_message(&armored, Some(&id.public_key_b64)).unwrap();
        assert!(ok.valid);
        assert!(ok.post_quantum);
        assert_eq!(ok.fingerprint, id.fingerprint);

        // Also verifies by fingerprint or ML-DSA-87 pubkey
        assert!(
            verify_signed_message(&armored, Some(&id.fingerprint))
                .unwrap()
                .valid
        );
        assert!(
            verify_signed_message(&armored, id.pq_public_key_b64.as_deref())
                .unwrap()
                .valid
        );

        // Single character message tamper invalidates signature
        let tampered = armored.replace("#42", "#43");
        assert!(!verify_signed_message(&tampered, None).unwrap().valid);

        // Tampering ONLY the ML-DSA-87 signature MUST invalidate verification even if Ed25519 is intact
        let tampered_pq = armored
            .lines()
            .map(|line| {
                if let Some(rest) = line.strip_prefix("PqSignature: ") {
                    let mut raw = B64.decode(rest).unwrap();
                    raw[0] ^= 0xFF;
                    format!("PqSignature: {}", B64.encode(raw))
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let pq_res = verify_signed_message(&tampered_pq, None).unwrap();
        assert!(!pq_res.valid);
        assert!(pq_res.reason.contains("ML-DSA-87"));

        // Wrong expected trusted key fails
        let wrong_key = verify_signed_message(&armored, Some(&other.public_key_b64)).unwrap();
        assert!(!wrong_key.valid);
    }

    #[test]
    fn hybrid_pq_file_digest_sign_verify_and_checksums() {
        let (_, id) = create_identity(
            "Release Signer PQ",
            "ReleasePassphrase2026!",
            KdfProfile::Mobile,
        )
        .unwrap();
        let payload = b"synthetic-cipherone-binary-payload-v1.8.0-pq";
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
        assert_eq!(sig.version, 3);
        assert!(sig.pq_signature_b64.is_some());

        let verified = verify_file_signature(
            &sig,
            report.file_size,
            &report.sha256_hex,
            &report.blake3_hex,
            Some(&id.public_key_b64),
        )
        .unwrap();
        assert!(verified.valid);
        assert!(verified.post_quantum);

        // Tampered ML-DSA-87 signature on file MUST fail
        let mut bad_pq_sig = sig.clone();
        let mut pq_raw = B64
            .decode(bad_pq_sig.pq_signature_b64.as_deref().unwrap())
            .unwrap();
        pq_raw[10] ^= 0x55;
        bad_pq_sig.pq_signature_b64 = Some(B64.encode(pq_raw));
        let pq_tampered = verify_file_signature(
            &bad_pq_sig,
            report.file_size,
            &report.sha256_hex,
            &report.blake3_hex,
            None,
        )
        .unwrap();
        assert!(!pq_tampered.valid);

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
    fn ciphersign_v3_pq_authenticates_metadata_and_enforces_12_char_passphrase() {
        assert!(matches!(
            create_identity("Short", "12345678901", KdfProfile::Mobile),
            Err(SignError::WeakPassphrase)
        ));

        let (_, id) =
            create_identity("Alice Real", "StrongPassphrase12!", KdfProfile::Mobile).unwrap();
        let armored = id.sign_message("Authenticated v3-PQ payload");
        assert!(armored.contains("Version: CipherSign-v3-PQ"));
        assert!(verify_signed_message(&armored, None).unwrap().valid);

        let spoofed_signer = armored.replace("Signer: Alice Real", "Signer: CEO Imposter");
        assert!(
            !verify_signed_message(&spoofed_signer, None).unwrap().valid,
            "v3-PQ must reject tampered Signer label"
        );

        let report = hash_reader(Cursor::new(b"v3-file-bytes")).unwrap();
        let mut sig = id
            .sign_file_digest(
                "invoice.pdf",
                report.file_size,
                &report.sha256_hex,
                &report.blake3_hex,
            )
            .unwrap();
        assert_eq!(sig.version, 3);
        sig.file_name = "malware.exe".to_string();
        let res = verify_file_signature(
            &sig,
            report.file_size,
            &report.sha256_hex,
            &report.blake3_hex,
            None,
        )
        .unwrap();
        assert!(!res.valid, "v3-PQ must reject tampered file_name");
    }
}
