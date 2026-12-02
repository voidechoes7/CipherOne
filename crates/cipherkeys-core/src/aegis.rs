use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use base64::Engine;
use rand_core::{OsRng, RngCore};
use scrypt::{scrypt, Params as ScryptParams};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CipherKeysError, Result};
use crate::otp::{normalize_and_validate_base32, OtpAlgorithm, OtpType, ParsedOtpAccount};
use crate::vault::OtpEntry;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AegisCipherParams {
    nonce: String,
    tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AegisSlot {
    #[serde(rename = "type")]
    slot_type: u8,
    uuid: String,
    key: String,
    key_params: AegisCipherParams,
    #[serde(default)]
    n: Option<u32>,
    #[serde(default)]
    r: Option<u32>,
    #[serde(default)]
    p: Option<u32>,
    #[serde(default)]
    salt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AegisHeader {
    slots: Option<Vec<AegisSlot>>,
    params: Option<AegisCipherParams>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AegisOuterFile {
    version: u32,
    header: AegisHeader,
    db: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AegisEntryInfo {
    secret: String,
    #[serde(default = "default_sha1")]
    algo: String,
    #[serde(default = "default_digits")]
    digits: u8,
    #[serde(default)]
    period: Option<u32>,
    #[serde(default)]
    counter: Option<u64>,
}

fn default_sha1() -> String {
    "SHA1".to_string()
}

fn default_digits() -> u8 {
    6
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AegisDbEntry {
    #[serde(rename = "type")]
    entry_type: String,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    info: AegisEntryInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AegisDatabase {
    version: u32,
    entries: Vec<AegisDbEntry>,
}

fn strip_utf8_bom(raw: &[u8]) -> &[u8] {
    raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw)
}

fn power_of_two_log(n: u32) -> Result<u8> {
    if n < 2 || !n.is_power_of_two() {
        return Err(CipherKeysError::InvalidImportFormat("invalid scrypt N"));
    }
    let log_n = n.trailing_zeros() as u8;
    if log_n > 20 {
        return Err(CipherKeysError::InvalidImportFormat("scrypt N too large"));
    }
    Ok(log_n)
}

fn aegis_db_to_accounts(
    db: AegisDatabase,
) -> Result<Vec<(ParsedOtpAccount, String, String, bool)>> {
    let mut out = Vec::new();
    for e in db.entries {
        let otp_type = match e.entry_type.to_ascii_lowercase().as_str() {
            "totp" => OtpType::Totp,
            "hotp" => OtpType::Hotp,
            "steam" => OtpType::Steam,
            _ => continue,
        };
        let algorithm = match e.info.algo.to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => OtpAlgorithm::Sha1,
            "SHA256" | "SHA-256" => OtpAlgorithm::Sha256,
            "SHA512" | "SHA-512" => OtpAlgorithm::Sha512,
            _ => OtpAlgorithm::Sha1,
        };
        let secret = normalize_and_validate_base32(&e.info.secret)?;
        let digits = if otp_type == OtpType::Steam {
            5
        } else if (6..=8).contains(&e.info.digits) {
            e.info.digits
        } else {
            6
        };
        let period = e.info.period.unwrap_or(30).max(1);
        let counter = e.info.counter.unwrap_or(0);
        let name_str = e.name.unwrap_or_default();
        let issuer_str = e.issuer.unwrap_or_default();
        let note_str = e.note.unwrap_or_default();
        let favorite = e.favorite.unwrap_or(false);
        let issuer = if issuer_str.trim().is_empty() {
            name_str.trim().to_string()
        } else {
            issuer_str.trim().to_string()
        };
        let group = e
            .groups
            .unwrap_or_default()
            .first()
            .cloned()
            .unwrap_or_default();
        out.push((
            ParsedOtpAccount {
                issuer,
                account: name_str.trim().to_string(),
                secret,
                otp_type,
                algorithm,
                digits,
                period,
                counter,
            },
            group,
            note_str,
            favorite,
        ));
    }
    if out.is_empty() {
        return Err(CipherKeysError::InvalidImportFormat(
            "Aegis vault contains no supported TOTP/HOTP/Steam entries",
        ));
    }
    Ok(out)
}

/// Checks if raw JSON bytes look like an Aegis vault (plain or encrypted).
pub fn is_aegis_json(raw: &[u8]) -> bool {
    let raw = strip_utf8_bom(raw);
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(raw) {
        v.get("header").is_some() && v.get("db").is_some() && v.get("version").is_some()
    } else {
        false
    }
}

/// Imports either an **Aegis Encrypted Vault JSON** (scrypt + AES-256-GCM) or **Aegis Plain JSON**.
pub fn import_aegis_json(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<Vec<(ParsedOtpAccount, String, String, bool)>> {
    let raw = strip_utf8_bom(raw);
    let outer: AegisOuterFile = serde_json::from_slice(raw)
        .map_err(|_| CipherKeysError::InvalidImportFormat("malformed Aegis JSON"))?;

    // Plaintext Aegis JSON has `db` as an object
    if outer.db.is_object() {
        let db: AegisDatabase = serde_json::from_value(outer.db)
            .map_err(|_| CipherKeysError::InvalidImportFormat("malformed Aegis plain DB"))?;
        return aegis_db_to_accounts(db);
    }

    // Encrypted Aegis JSON has `db` as a Base64 string
    let db_b64: String = outer
        .db
        .as_str()
        .ok_or(CipherKeysError::InvalidImportFormat(
            "invalid Aegis db field",
        ))?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let password = passphrase.ok_or(CipherKeysError::AuthenticationFailed)?;
    let slots = outer
        .header
        .slots
        .as_ref()
        .ok_or(CipherKeysError::InvalidImportFormat("missing Aegis slots"))?;
    let db_params = outer
        .header
        .params
        .as_ref()
        .ok_or(CipherKeysError::InvalidImportFormat(
            "missing Aegis db params",
        ))?;

    let mut master_key: Option<Zeroizing<Vec<u8>>> = None;

    for slot in slots {
        if slot.slot_type != 1 {
            continue; // type 1 = password slot
        }
        let n = slot.n.unwrap_or(32768);
        let r = slot.r.unwrap_or(8);
        let p = slot.p.unwrap_or(1);
        let salt_hex = match &slot.salt {
            Some(s) => s,
            None => continue,
        };
        let salt = hex::decode(salt_hex)
            .map_err(|_| CipherKeysError::InvalidImportFormat("invalid Aegis salt hex"))?;
        let log_n = power_of_two_log(n)?;
        let scrypt_params =
            ScryptParams::new(log_n, r, p, 32).map_err(|_| CipherKeysError::KdfFailed)?;

        let mut derived = Zeroizing::new([0u8; 32]);
        scrypt(password.as_bytes(), &salt, &scrypt_params, derived.as_mut())
            .map_err(|_| CipherKeysError::KdfFailed)?;

        let key_nonce_bytes = hex::decode(&slot.key_params.nonce)
            .map_err(|_| CipherKeysError::InvalidImportFormat("invalid slot nonce"))?;
        let key_tag_bytes = hex::decode(&slot.key_params.tag)
            .map_err(|_| CipherKeysError::InvalidImportFormat("invalid slot tag"))?;
        let mut wrapped_key = Zeroizing::new(
            hex::decode(&slot.key)
                .map_err(|_| CipherKeysError::InvalidImportFormat("invalid wrapped key"))?,
        );
        if key_nonce_bytes.len() != 12 || key_tag_bytes.len() != 16 {
            continue;
        }

        let cipher =
            Aes256Gcm::new_from_slice(derived.as_ref()).map_err(|_| CipherKeysError::KdfFailed)?;
        let nonce = Nonce::from_slice(&key_nonce_bytes);
        let tag = Tag::from_slice(&key_tag_bytes);

        if cipher
            .decrypt_in_place_detached(nonce, b"", wrapped_key.as_mut(), tag)
            .is_ok()
        {
            master_key = Some(wrapped_key);
            break;
        }
    }

    let mk = master_key.ok_or(CipherKeysError::AuthenticationFailed)?;
    if mk.len() != 32 {
        return Err(CipherKeysError::AuthenticationFailed);
    }

    let db_nonce_bytes = hex::decode(&db_params.nonce)
        .map_err(|_| CipherKeysError::InvalidImportFormat("invalid db nonce"))?;
    let db_tag_bytes = hex::decode(&db_params.tag)
        .map_err(|_| CipherKeysError::InvalidImportFormat("invalid db tag"))?;
    if db_nonce_bytes.len() != 12 || db_tag_bytes.len() != 16 {
        return Err(CipherKeysError::InvalidImportFormat(
            "invalid db GCM params",
        ));
    }

    let mut db_ct = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(db_b64.trim())
            .map_err(|_| CipherKeysError::InvalidImportFormat("invalid db base64"))?,
    );

    let db_cipher =
        Aes256Gcm::new_from_slice(&mk).map_err(|_| CipherKeysError::AuthenticationFailed)?;
    db_cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&db_nonce_bytes),
            b"",
            db_ct.as_mut(),
            Tag::from_slice(&db_tag_bytes),
        )
        .map_err(|_| CipherKeysError::AuthenticationFailed)?;

    let db: AegisDatabase = serde_json::from_slice(&db_ct)
        .map_err(|_| CipherKeysError::InvalidImportFormat("corrupted Aegis DB payload"))?;
    aegis_db_to_accounts(db)
}

/// Exports entries into an **Aegis-Compatible Encrypted Vault JSON** (scrypt N=32768, r=8, p=1 + AES-256-GCM)
/// so users have zero vendor lock-in and can even open their encrypted backup directly inside Aegis.
pub fn export_aegis_encrypted_json(entries: &[OtpEntry], passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.len() < 8 {
        return Err(CipherKeysError::WeakPassphrase);
    }

    let aegis_entries: Vec<AegisDbEntry> = entries
        .iter()
        .map(|e| {
            let entry_type = match e.otp_type {
                OtpType::Totp => "totp",
                OtpType::Hotp => "hotp",
                OtpType::Steam => "steam",
            }
            .to_string();
            let algo = match e.algorithm {
                OtpAlgorithm::Sha1 => "SHA1",
                OtpAlgorithm::Sha256 => "SHA256",
                OtpAlgorithm::Sha512 => "SHA512",
            }
            .to_string();
            let mut groups = Vec::new();
            if !e.group.trim().is_empty() {
                groups.push(e.group.trim().to_string());
            }
            if e.travel && !groups.iter().any(|g| g.eq_ignore_ascii_case("Travel")) {
                groups.push("Travel".to_string());
            }
            AegisDbEntry {
                entry_type,
                uuid: Some(e.id.clone()),
                name: Some(e.account.clone()),
                issuer: Some(e.issuer.clone()),
                note: Some(e.note.clone()),
                favorite: Some(e.favorite),
                groups: Some(groups),
                info: AegisEntryInfo {
                    secret: e.secret.as_str().to_string(),
                    algo,
                    digits: e.digits,
                    period: if e.otp_type == OtpType::Hotp {
                        None
                    } else {
                        Some(e.period)
                    },
                    counter: if e.otp_type == OtpType::Hotp {
                        Some(e.counter)
                    } else {
                        None
                    },
                },
            }
        })
        .collect();

    let db = AegisDatabase {
        version: 2,
        entries: aegis_entries,
    };
    let mut db_bytes =
        Zeroizing::new(serde_json::to_vec(&db).map_err(|_| CipherKeysError::EncryptionFailed)?);

    let mut master_key = Zeroizing::new([0u8; 32]);
    let mut db_nonce = [0u8; 12];
    let mut slot_salt = [0u8; 32];
    let mut slot_nonce = [0u8; 12];
    OsRng.fill_bytes(master_key.as_mut());
    OsRng.fill_bytes(&mut db_nonce);
    OsRng.fill_bytes(&mut slot_salt);
    OsRng.fill_bytes(&mut slot_nonce);

    // Encrypt DB payload with random 256-bit master key using AES-256-GCM
    let db_cipher = Aes256Gcm::new_from_slice(master_key.as_ref())
        .map_err(|_| CipherKeysError::EncryptionFailed)?;
    let db_tag = db_cipher
        .encrypt_in_place_detached(Nonce::from_slice(&db_nonce), b"", db_bytes.as_mut())
        .map_err(|_| CipherKeysError::EncryptionFailed)?;

    // Derive KEK with Aegis-standard scrypt(N=32768, r=8, p=1)
    let scrypt_params = ScryptParams::new(15, 8, 1, 32).map_err(|_| CipherKeysError::KdfFailed)?;
    let mut derived = Zeroizing::new([0u8; 32]);
    scrypt(
        passphrase.as_bytes(),
        &slot_salt,
        &scrypt_params,
        derived.as_mut(),
    )
    .map_err(|_| CipherKeysError::KdfFailed)?;

    let mut wrapped_mk = Zeroizing::new(master_key.to_vec());
    let slot_cipher = Aes256Gcm::new_from_slice(derived.as_ref())
        .map_err(|_| CipherKeysError::EncryptionFailed)?;
    let slot_tag = slot_cipher
        .encrypt_in_place_detached(Nonce::from_slice(&slot_nonce), b"", wrapped_mk.as_mut())
        .map_err(|_| CipherKeysError::EncryptionFailed)?;

    let slot = AegisSlot {
        slot_type: 1,
        uuid: Uuid::new_v4().to_string(),
        key: hex::encode(&*wrapped_mk),
        key_params: AegisCipherParams {
            nonce: hex::encode(slot_nonce),
            tag: hex::encode(slot_tag),
        },
        n: Some(32768),
        r: Some(8),
        p: Some(1),
        salt: Some(hex::encode(slot_salt)),
    };

    let outer = AegisOuterFile {
        version: 1,
        header: AegisHeader {
            slots: Some(vec![slot]),
            params: Some(AegisCipherParams {
                nonce: hex::encode(db_nonce),
                tag: hex::encode(db_tag),
            }),
        },
        db: serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(&*db_bytes)),
    };

    serde_json::to_vec_pretty(&outer).map_err(|_| CipherKeysError::EncryptionFailed)
}

#[derive(Debug, Deserialize)]
struct TwoFasBackup {
    services: Vec<TwoFasService>,
}

#[derive(Debug, Deserialize)]
struct TwoFasService {
    #[serde(default)]
    name: String,
    secret: String,
    #[serde(default)]
    otp: Option<TwoFasOtp>,
}

#[derive(Debug, Deserialize)]
struct TwoFasOtp {
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    digits: Option<u8>,
    #[serde(default)]
    period: Option<u32>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    counter: Option<u64>,
    #[serde(rename = "tokenType", default)]
    token_type: Option<String>,
}

/// Imports unencrypted 2FAS `.2fas` JSON backups.
pub fn import_twofas_json(raw: &[u8]) -> Result<Vec<(ParsedOtpAccount, String, String, bool)>> {
    let parsed: TwoFasBackup = serde_json::from_slice(raw)
        .map_err(|_| CipherKeysError::InvalidImportFormat("malformed 2FAS JSON"))?;
    let mut out = Vec::new();
    for s in parsed.services {
        let secret = normalize_and_validate_base32(&s.secret)?;
        let otp = s.otp;
        let otp_type = match otp
            .as_ref()
            .and_then(|o| o.token_type.as_deref())
            .unwrap_or("TOTP")
            .to_ascii_uppercase()
            .as_str()
        {
            "HOTP" => OtpType::Hotp,
            "STEAM" => OtpType::Steam,
            _ => OtpType::Totp,
        };
        let algorithm = match otp
            .as_ref()
            .and_then(|o| o.algorithm.as_deref())
            .unwrap_or("SHA1")
            .to_ascii_uppercase()
            .as_str()
        {
            "SHA256" | "SHA-256" => OtpAlgorithm::Sha256,
            "SHA512" | "SHA-512" => OtpAlgorithm::Sha512,
            _ => OtpAlgorithm::Sha1,
        };
        let digits = if otp_type == OtpType::Steam {
            5
        } else {
            otp.as_ref().and_then(|o| o.digits).unwrap_or(6).clamp(6, 8)
        };
        let period = otp.as_ref().and_then(|o| o.period).unwrap_or(30).max(1);
        let counter = otp.as_ref().and_then(|o| o.counter).unwrap_or(0);
        let issuer = otp
            .as_ref()
            .and_then(|o| o.issuer.clone())
            .filter(|x| !x.trim().is_empty())
            .unwrap_or_else(|| s.name.clone());
        let account = otp
            .as_ref()
            .and_then(|o| o.account.clone())
            .unwrap_or_default();
        out.push((
            ParsedOtpAccount {
                issuer,
                account,
                secret,
                otp_type,
                algorithm,
                digits,
                period,
                counter,
            },
            String::new(),
            String::new(),
            false,
        ));
    }
    if out.is_empty() {
        return Err(CipherKeysError::InvalidImportFormat(
            "no services in 2FAS file",
        ));
    }
    Ok(out)
}
