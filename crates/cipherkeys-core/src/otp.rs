use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{CipherKeysError, Result};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
const MAX_MIGRATION_BYTES: usize = 512 * 1024; // 512 KiB DoS guard

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpType {
    Totp,
    Hotp,
    Steam,
}

impl Default for OtpType {
    fn default() -> Self {
        Self::Totp
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Default for OtpAlgorithm {
    fn default() -> Self {
        Self::Sha1
    }
}

pub mod serde_zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(val: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedOtpAccount {
    pub issuer: String,
    pub account: String,
    #[serde(with = "serde_zeroizing_string")]
    pub secret: Zeroizing<String>,
    pub otp_type: OtpType,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveOtpCode {
    pub code: String,
    pub next_code: Option<String>,
    pub remaining_secs: u32,
    pub period: u32,
}

/// Normalizes a user-provided Base32 secret (strips spaces, hyphens, padding, uppercases)
/// and validates that it decodes to at least 10 bytes (80 bits) or valid non-empty bytes.
pub fn normalize_and_validate_base32(raw: &str) -> Result<Zeroizing<String>> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(CipherKeysError::InvalidBase32Secret);
    }
    let decoded = decode_base32_secret(&cleaned)?;
    if decoded.is_empty() {
        return Err(CipherKeysError::InvalidBase32Secret);
    }
    Ok(Zeroizing::new(cleaned))
}

pub fn decode_base32_secret(secret: &str) -> Result<Zeroizing<Vec<u8>>> {
    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(CipherKeysError::InvalidBase32Secret);
    }
    let bytes = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &cleaned)
        .ok_or(CipherKeysError::InvalidBase32Secret)?;
    if bytes.is_empty() {
        return Err(CipherKeysError::InvalidBase32Secret);
    }
    Ok(Zeroizing::new(bytes))
}

fn hmac_digest(algorithm: OtpAlgorithm, key: &[u8], counter: u64) -> Result<Zeroizing<Vec<u8>>> {
    let msg = counter.to_be_bytes();
    match algorithm {
        OtpAlgorithm::Sha1 => {
            let mut mac =
                HmacSha1::new_from_slice(key).map_err(|_| CipherKeysError::InvalidBase32Secret)?;
            mac.update(&msg);
            Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
        }
        OtpAlgorithm::Sha256 => {
            let mut mac = HmacSha256::new_from_slice(key)
                .map_err(|_| CipherKeysError::InvalidBase32Secret)?;
            mac.update(&msg);
            Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
        }
        OtpAlgorithm::Sha512 => {
            let mut mac = HmacSha512::new_from_slice(key)
                .map_err(|_| CipherKeysError::InvalidBase32Secret)?;
            mac.update(&msg);
            Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
        }
    }
}

/// Computes an RFC 4226 / RFC 6238 / Steam Guard OTP code for a given counter step.
pub fn compute_code_for_counter(
    secret_b32: &str,
    otp_type: OtpType,
    algorithm: OtpAlgorithm,
    digits: u8,
    counter: u64,
) -> Result<String> {
    let key = decode_base32_secret(secret_b32)?;
    let hash = hmac_digest(algorithm, &key, counter)?;
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    if offset + 4 > hash.len() {
        return Err(CipherKeysError::InvalidOtpParameter("truncated digest"));
    }
    let mut bin_code: u32 = ((u32::from(hash[offset] & 0x7f)) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);

    if otp_type == OtpType::Steam {
        let mut out = String::with_capacity(5);
        for _ in 0..5 {
            let idx = (bin_code % 26) as usize;
            out.push(STEAM_ALPHABET[idx] as char);
            bin_code /= 26;
        }
        return Ok(out);
    }

    if !(6..=8).contains(&digits) {
        return Err(CipherKeysError::InvalidOtpParameter("digits must be 6..=8"));
    }
    let modulo = 10u32.pow(u32::from(digits));
    let code = bin_code % modulo;
    Ok(format!("{:0width$}", code, width = digits as usize))
}

/// Generates the live code + next-step preview + remaining seconds for any OTP entry.
pub fn generate_live_code(
    secret_b32: &str,
    otp_type: OtpType,
    algorithm: OtpAlgorithm,
    digits: u8,
    period: u32,
    counter: u64,
    unix_now_secs: i64,
) -> Result<LiveOtpCode> {
    if otp_type == OtpType::Hotp {
        let code = compute_code_for_counter(secret_b32, OtpType::Hotp, algorithm, digits, counter)?;
        return Ok(LiveOtpCode {
            code,
            next_code: None,
            remaining_secs: 0,
            period: 0,
        });
    }

    let safe_period = if period == 0 { 30 } else { period };
    let safe_now = if unix_now_secs < 0 {
        0u64
    } else {
        unix_now_secs as u64
    };
    let step = safe_now / u64::from(safe_period);
    let elapsed = (safe_now % u64::from(safe_period)) as u32;
    let remaining = safe_period - elapsed;

    let eff_digits = if otp_type == OtpType::Steam {
        5
    } else {
        digits
    };
    let code = compute_code_for_counter(secret_b32, otp_type, algorithm, eff_digits, step)?;
    let next_code =
        compute_code_for_counter(secret_b32, otp_type, algorithm, eff_digits, step + 1)?;

    Ok(LiveOtpCode {
        code,
        next_code: Some(next_code),
        remaining_secs: remaining,
        period: safe_period,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Parses a standard `otpauth://totp/...`, `otpauth://hotp/...`, or `otpauth://steam/...` URI.
pub fn parse_otpauth_uri(uri: &str) -> Result<ParsedOtpAccount> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth://")
        .ok_or(CipherKeysError::InvalidOtpUri("must start with otpauth://"))?;

    let (kind_str, after_kind) = rest.split_once('/').ok_or(CipherKeysError::InvalidOtpUri(
        "missing type/label separator",
    ))?;

    let otp_type = match kind_str.to_ascii_lowercase().as_str() {
        "totp" => OtpType::Totp,
        "hotp" => OtpType::Hotp,
        "steam" => OtpType::Steam,
        _ => return Err(CipherKeysError::InvalidOtpUri("unsupported otp type")),
    };

    let (label_raw, query_raw) = after_kind
        .split_once('?')
        .ok_or(CipherKeysError::InvalidOtpUri("missing query parameters"))?;

    let label = percent_decode(label_raw);
    let (mut issuer, account) = if let Some((iss, acc)) = label.split_once(':') {
        (iss.trim().to_string(), acc.trim().to_string())
    } else {
        (String::new(), label.trim().to_string())
    };

    let mut secret: Option<Zeroizing<String>> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u8 = if otp_type == OtpType::Steam { 5 } else { 6 };
    let mut period: u32 = 30;
    let mut counter: u64 = 0;

    for pair in query_raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = k.to_ascii_lowercase();
        let val = percent_decode(v);
        match key.as_str() {
            "secret" => {
                secret = Some(normalize_and_validate_base32(&val)?);
            }
            "issuer" => {
                if !val.trim().is_empty() {
                    issuer = val.trim().to_string();
                }
            }
            "algorithm" => {
                algorithm = match val.to_ascii_uppercase().as_str() {
                    "SHA1" | "SHA-1" => OtpAlgorithm::Sha1,
                    "SHA256" | "SHA-256" => OtpAlgorithm::Sha256,
                    "SHA512" | "SHA-512" => OtpAlgorithm::Sha512,
                    _ => {
                        return Err(CipherKeysError::InvalidOtpParameter(
                            "unsupported algorithm",
                        ))
                    }
                };
            }
            "digits" => {
                let d: u8 = val
                    .parse()
                    .map_err(|_| CipherKeysError::InvalidOtpParameter("invalid digits"))?;
                if otp_type != OtpType::Steam && !(6..=8).contains(&d) {
                    return Err(CipherKeysError::InvalidOtpParameter("digits must be 6..=8"));
                }
                digits = d;
            }
            "period" => {
                let p: u32 = val
                    .parse()
                    .map_err(|_| CipherKeysError::InvalidOtpParameter("invalid period"))?;
                if p == 0 || p > 3600 {
                    return Err(CipherKeysError::InvalidOtpParameter("period out of range"));
                }
                period = p;
            }
            "counter" => {
                counter = val
                    .parse()
                    .map_err(|_| CipherKeysError::InvalidOtpParameter("invalid counter"))?;
            }
            "encoder" => {
                if val.eq_ignore_ascii_case("steam") {
                    return Ok(ParsedOtpAccount {
                        issuer: if issuer.is_empty() {
                            "Steam".to_string()
                        } else {
                            issuer
                        },
                        account,
                        secret: secret
                            .ok_or(CipherKeysError::InvalidOtpUri("missing secret parameter"))?,
                        otp_type: OtpType::Steam,
                        algorithm: OtpAlgorithm::Sha1,
                        digits: 5,
                        period: 30,
                        counter: 0,
                    });
                }
            }
            _ => {}
        }
    }

    let secret = secret.ok_or(CipherKeysError::InvalidOtpUri("missing secret parameter"))?;
    let final_issuer = if issuer.is_empty() {
        if !account.is_empty() {
            account.clone()
        } else {
            "Account".to_string()
        }
    } else {
        issuer
    };

    Ok(ParsedOtpAccount {
        issuer: final_issuer,
        account,
        secret,
        otp_type,
        algorithm,
        digits: if otp_type == OtpType::Steam {
            5
        } else {
            digits
        },
        period,
        counter,
    })
}

/// Serializes an account into a standard `otpauth://` URI for offline QR export.
pub fn build_otpauth_uri(acc: &ParsedOtpAccount) -> Zeroizing<String> {
    let kind = match acc.otp_type {
        OtpType::Totp | OtpType::Steam => "totp",
        OtpType::Hotp => "hotp",
    };
    let label = if !acc.issuer.is_empty() && !acc.account.is_empty() {
        format!(
            "{}:{}",
            percent_encode(&acc.issuer),
            percent_encode(&acc.account)
        )
    } else if !acc.account.is_empty() {
        percent_encode(&acc.account)
    } else {
        percent_encode(&acc.issuer)
    };

    let algo = match acc.algorithm {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    };

    let mut uri = format!(
        "otpauth://{}/{}?secret={}&issuer={}&algorithm={}&digits={}",
        kind,
        label,
        acc.secret.as_str(),
        percent_encode(&acc.issuer),
        algo,
        acc.digits
    );
    match acc.otp_type {
        OtpType::Totp => uri.push_str(&format!("&period={}", acc.period)),
        OtpType::Steam => uri.push_str("&period=30&encoder=steam"),
        OtpType::Hotp => uri.push_str(&format!("&counter={}", acc.counter)),
    }
    Zeroizing::new(uri)
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift >= 64 {
            return Err(CipherKeysError::InvalidMigrationPayload);
        }
        let b = buf[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn parse_google_otp_param_msg(buf: &[u8]) -> Result<ParsedOtpAccount> {
    let mut pos = 0;
    let mut secret_bytes: Option<Zeroizing<Vec<u8>>> = None;
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut otp_type = OtpType::Totp;
    let mut counter: u64 = 0;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;

        match (field_num, wire_type) {
            (1, 2) => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos.saturating_add(len) > buf.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                secret_bytes = Some(Zeroizing::new(buf[pos..pos + len].to_vec()));
                pos += len;
            }
            (2, 2) => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos.saturating_add(len) > buf.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                name = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                pos += len;
            }
            (3, 2) => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos.saturating_add(len) > buf.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                issuer = String::from_utf8_lossy(&buf[pos..pos + len]).into_owned();
                pos += len;
            }
            (4, 0) => {
                let v = read_varint(buf, &mut pos)?;
                algorithm = match v {
                    0 | 1 => OtpAlgorithm::Sha1,
                    2 => OtpAlgorithm::Sha256,
                    3 => OtpAlgorithm::Sha512,
                    _ => OtpAlgorithm::Sha1,
                };
            }
            (5, 0) => {
                let v = read_varint(buf, &mut pos)?;
                digits = match v {
                    2 => 8,
                    _ => 6,
                };
            }
            (6, 0) => {
                let v = read_varint(buf, &mut pos)?;
                otp_type = match v {
                    1 => OtpType::Hotp,
                    _ => OtpType::Totp,
                };
            }
            (7, 0) => {
                counter = read_varint(buf, &mut pos)?;
            }
            (_, 0) => {
                let _ = read_varint(buf, &mut pos)?;
            }
            (_, 2) => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos.saturating_add(len) > buf.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                pos += len;
            }
            (_, 5) => {
                if pos.saturating_add(4) > buf.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                pos += 4;
            }
            (_, 1) => {
                if pos.saturating_add(8) > buf.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                pos += 8;
            }
            _ => return Err(CipherKeysError::InvalidMigrationPayload),
        }
    }

    let raw_secret = secret_bytes.ok_or(CipherKeysError::InvalidMigrationPayload)?;
    if raw_secret.is_empty() {
        return Err(CipherKeysError::InvalidMigrationPayload);
    }
    let encoded_b32 = Zeroizing::new(base32::encode(
        base32::Alphabet::Rfc4648 { padding: false },
        &raw_secret,
    ));

    let (parsed_iss, parsed_acc) = if let Some((i, a)) = name.split_once(':') {
        (i.trim().to_string(), a.trim().to_string())
    } else {
        (String::new(), name.trim().to_string())
    };
    let final_issuer = if !issuer.trim().is_empty() {
        issuer.trim().to_string()
    } else if !parsed_iss.is_empty() {
        parsed_iss
    } else if !parsed_acc.is_empty() {
        parsed_acc.clone()
    } else {
        "Google Import".to_string()
    };

    Ok(ParsedOtpAccount {
        issuer: final_issuer,
        account: parsed_acc,
        secret: encoded_b32,
        otp_type,
        algorithm,
        digits,
        period: 30,
        counter,
    })
}

/// Parses a Google Authenticator `otpauth-migration://offline?data=...` URI (protobuf wire format).
pub fn parse_google_migration_uri(uri: &str) -> Result<Vec<ParsedOtpAccount>> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth-migration://")
        .ok_or(CipherKeysError::InvalidMigrationPayload)?;
    let (_, query) = rest
        .split_once('?')
        .ok_or(CipherKeysError::InvalidMigrationPayload)?;

    let mut data_b64: Option<String> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("data") {
                data_b64 = Some(percent_decode(v).replace(' ', "+"));
                break;
            }
        }
    }

    let b64 = data_b64.ok_or(CipherKeysError::InvalidMigrationPayload)?;
    if b64.len() > MAX_MIGRATION_BYTES {
        return Err(CipherKeysError::InvalidMigrationPayload);
    }

    let payload = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(b64.trim()))
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64.trim()))
            .map_err(|_| CipherKeysError::InvalidMigrationPayload)?,
    );

    let mut pos = 0;
    let mut accounts = Vec::new();
    while pos < payload.len() {
        let tag = read_varint(&payload, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let len = read_varint(&payload, &mut pos)? as usize;
                if pos.saturating_add(len) > payload.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                let entry = parse_google_otp_param_msg(&payload[pos..pos + len])?;
                accounts.push(entry);
                pos += len;
            }
            (_, 0) => {
                let _ = read_varint(&payload, &mut pos)?;
            }
            (_, 2) => {
                let len = read_varint(&payload, &mut pos)? as usize;
                if pos.saturating_add(len) > payload.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                pos += len;
            }
            (_, 5) => {
                if pos.saturating_add(4) > payload.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                pos += 4;
            }
            (_, 1) => {
                if pos.saturating_add(8) > payload.len() {
                    return Err(CipherKeysError::InvalidMigrationPayload);
                }
                pos += 8;
            }
            _ => return Err(CipherKeysError::InvalidMigrationPayload),
        }
    }

    if accounts.is_empty() {
        return Err(CipherKeysError::InvalidMigrationPayload);
    }
    Ok(accounts)
}

/// Parses one or more `otpauth://` or `otpauth-migration://` URIs from pasted text.
pub fn parse_otp_text_batch(input: &str) -> Result<Vec<ParsedOtpAccount>> {
    let mut out = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("otpauth-migration://") {
            let mut migrated = parse_google_migration_uri(trimmed)?;
            out.append(&mut migrated);
        } else if trimmed.starts_with("otpauth://") {
            out.push(parse_otpauth_uri(trimmed)?);
        }
    }
    if out.is_empty() {
        return Err(CipherKeysError::InvalidImportFormat(
            "no valid otpauth:// or otpauth-migration:// URIs found",
        ));
    }
    Ok(out)
}
