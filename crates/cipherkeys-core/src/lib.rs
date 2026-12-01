#![forbid(unsafe_code)]

pub mod aegis;
pub mod error;
pub mod otp;
pub mod vault;

pub use aegis::{
    export_aegis_encrypted_json, import_aegis_json, import_twofas_json, is_aegis_json,
};
pub use error::{CipherKeysError, Result};
pub use otp::{
    build_otpauth_uri, compute_code_for_counter, decode_base32_secret, generate_live_code,
    normalize_and_validate_base32, parse_google_migration_uri, parse_otp_text_batch,
    parse_otpauth_uri, LiveOtpCode, OtpAlgorithm, OtpType, ParsedOtpAccount,
};
pub use vault::{
    decrypt_vault, encrypt_vault, encrypt_vault_with_dek, is_ckeys_vault,
    reencrypt_payload_with_dek, verify_backup_bytes, BackupVerificationReport, EncryptedVaultFile,
    KdfParamsHeader, KdfProfile, OtpEntry, VaultPayload, VAULT_MAGIC, VAULT_VERSION,
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use chrono::Utc;
    use zeroize::Zeroizing;

    fn sample_entry(issuer: &str, account: &str, secret: &str, travel: bool) -> OtpEntry {
        let now = Utc::now().to_rfc3339();
        OtpEntry {
            id: uuid::Uuid::new_v4().to_string(),
            issuer: issuer.to_string(),
            account: account.to_string(),
            secret: Zeroizing::new(secret.to_string()),
            otp_type: OtpType::Totp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            group: if travel {
                "Travel".into()
            } else {
                "Home".into()
            },
            note: "synthetic test note".into(),
            travel,
            favorite: travel,
            color: None,
            created_at: now.clone(),
            updated_at: now,
        }
    }

    #[test]
    fn rfc4226_hotp_official_test_vectors() {
        // RFC 4226 Appendix D: secret = "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, exp) in expected.iter().enumerate() {
            let got = compute_code_for_counter(
                secret,
                OtpType::Hotp,
                OtpAlgorithm::Sha1,
                6,
                counter as u64,
            )
            .unwrap();
            assert_eq!(got, *exp, "HOTP mismatch at counter {counter}");
        }
    }

    #[test]
    fn rfc6238_totp_sha1_sha256_sha512_official_vectors() {
        // RFC 6238 Appendix B test vector at T = 59 (step = 1), 8 digits
        let sha1_b32 = base32::encode(
            base32::Alphabet::Rfc4648 { padding: false },
            b"12345678901234567890",
        );
        let sha256_b32 = base32::encode(
            base32::Alphabet::Rfc4648 { padding: false },
            b"12345678901234567890123456789012",
        );
        let sha512_b32 = base32::encode(
            base32::Alphabet::Rfc4648 { padding: false },
            b"1234567890123456789012345678901234567890123456789012345678901234",
        );

        let c1 =
            generate_live_code(&sha1_b32, OtpType::Totp, OtpAlgorithm::Sha1, 8, 30, 0, 59).unwrap();
        assert_eq!(c1.code, "94287082");
        assert_eq!(c1.remaining_secs, 1);

        let c256 = generate_live_code(
            &sha256_b32,
            OtpType::Totp,
            OtpAlgorithm::Sha256,
            8,
            30,
            0,
            59,
        )
        .unwrap();
        assert_eq!(c256.code, "46119246");

        let c512 = generate_live_code(
            &sha512_b32,
            OtpType::Totp,
            OtpAlgorithm::Sha512,
            8,
            30,
            0,
            59,
        )
        .unwrap();
        assert_eq!(c512.code, "90693936");

        // Steam Guard produces 5 uppercase characters from the Steam alphabet
        let steam = generate_live_code(&sha1_b32, OtpType::Steam, OtpAlgorithm::Sha1, 5, 30, 0, 59)
            .unwrap();
        assert_eq!(steam.code.len(), 5);
    }

    #[test]
    fn otpauth_uri_roundtrip_and_google_migration_decode() {
        let uri = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let parsed = parse_otpauth_uri(uri).unwrap();
        assert_eq!(parsed.issuer, "GitHub");
        assert_eq!(parsed.account, "alice@example.com");
        assert_eq!(parsed.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(parsed.secret.as_str(), "JBSWY3DPEHPK3PXP");

        let rebuilt = build_otpauth_uri(&parsed);
        let reparsed = parse_otpauth_uri(&rebuilt).unwrap();
        assert_eq!(reparsed.issuer, "GitHub");
        assert_eq!(reparsed.secret.as_str(), "JBSWY3DPEHPK3PXP");

        // Synthesize a valid Google Authenticator protobuf MigrationPayload with 1 TOTP account
        let secret_raw = b"Hello!\xde\xad\xbe\xef";
        let mut inner = Vec::new();
        // field 1 (secret, len-delimited)
        inner.push(0x0a);
        inner.push(secret_raw.len() as u8);
        inner.extend_from_slice(secret_raw);
        // field 2 (name = "Proton:traveler@example.com")
        let name = b"Proton:traveler@example.com";
        inner.push(0x12);
        inner.push(name.len() as u8);
        inner.extend_from_slice(name);
        // field 3 (issuer = "Proton")
        let iss = b"Proton";
        inner.push(0x1a);
        inner.push(iss.len() as u8);
        inner.extend_from_slice(iss);
        // field 4 (algorithm = SHA1 = 1), field 5 (digits = 6 = 1), field 6 (type = TOTP = 2)
        inner.extend_from_slice(&[0x20, 0x01, 0x28, 0x01, 0x30, 0x02]);

        let mut outer = Vec::new();
        outer.push(0x0a);
        outer.push(inner.len() as u8);
        outer.extend_from_slice(&inner);

        let b64 = base64::engine::general_purpose::STANDARD.encode(&outer);
        let mig_uri = format!("otpauth-migration://offline?data={}", b64);
        let migrated = parse_google_migration_uri(&mig_uri).unwrap();
        assert_eq!(migrated.len(), 1);
        assert_eq!(migrated[0].issuer, "Proton");
        assert_eq!(migrated[0].account, "traveler@example.com");
        assert_eq!(migrated[0].secret.as_str(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn ckeys_vault_encrypt_decrypt_tamper_and_device_binding() {
        let mut payload = VaultPayload::new("Synthetic Test Vault");
        payload.entries.push(sample_entry(
            "Airline",
            "trip@example.com",
            "JBSWY3DPEHPK3PXP",
            true,
        ));
        payload.entries.push(sample_entry(
            "ColdCrypto",
            "vault@example.com",
            "GEZDGNBVGY3TQOJQ",
            false,
        ));

        let pass = "correct-horse-battery-staple-99";
        let env = encrypt_vault(&payload, pass, KdfProfile::Standard, None).unwrap();
        assert_eq!(env.magic, VAULT_MAGIC);
        assert_eq!(env.kdf.m_cost_kib, 65_536);
        assert_eq!(env.kdf.t_cost, 4);
        assert!(!env.device_bound);

        // Plaintext metadata must NOT leak into serialized ciphertext JSON
        let env_json = serde_json::to_string(&env).unwrap();
        assert!(!env_json.contains("ColdCrypto"));
        assert!(!env_json.contains("JBSWY3DPEHPK3PXP"));

        // Decrypt with correct passphrase
        let (dec, dek) = decrypt_vault(&env, pass, None).unwrap();
        assert_eq!(dec.entries.len(), 2);

        // Wrong passphrase must fail cleanly
        assert!(decrypt_vault(&env, "wrong-passphrase-123", None).is_err());

        // Tampered ciphertext must fail AEAD authentication
        let mut tampered = env.clone();
        let mut ct = base64::engine::general_purpose::STANDARD
            .decode(&tampered.ciphertext_b64)
            .unwrap();
        ct[0] ^= 0xff;
        tampered.ciphertext_b64 = base64::engine::general_purpose::STANDARD.encode(ct);
        assert!(decrypt_vault(&tampered, pass, None).is_err());

        // Fast re-encrypt with DEK works with fresh nonce
        let updated = reencrypt_payload_with_dek(&env, &dek, &dec).unwrap();
        assert_ne!(updated.payload_nonce_b64, env.payload_nonce_b64);
        let (dec2, _) = decrypt_vault(&updated, pass, None).unwrap();
        assert_eq!(dec2.entries.len(), 2);

        // Travel-only clone physically strips non-travel entries
        let travel_only = dec.travel_only_clone(None);
        assert_eq!(travel_only.entries.len(), 1);
        assert_eq!(travel_only.entries[0].issuer, "Airline");

        // Dual-factor Android Keystore device-pepper binding requires BOTH passphrase & pepper
        let pepper = [0x42u8; 32];
        let bound_env =
            encrypt_vault(&travel_only, pass, KdfProfile::Standard, Some(&pepper)).unwrap();
        assert!(bound_env.device_bound);
        assert!(decrypt_vault(&bound_env, pass, None).is_err());
        assert!(decrypt_vault(&bound_env, pass, Some(&[0x99u8; 32])).is_err());
        let (bound_dec, _) = decrypt_vault(&bound_env, pass, Some(&pepper)).unwrap();
        assert_eq!(bound_dec.entries.len(), 1);

        // Dry-run pre-trip backup verification works on .ckeys bytes
        let report = verify_backup_bytes(env_json.as_bytes(), pass, None).unwrap();
        assert!(report.valid);
        assert_eq!(report.entry_count, 2);
        assert_eq!(report.travel_count, 1);
        assert_eq!(report.sha256_hex.len(), 64);
    }

    #[test]
    fn aegis_encrypted_json_roundtrip_and_dry_run_verify() {
        let entries = vec![
            sample_entry("Proton", "user@proton.me", "JBSWY3DPEHPK3PXP", true),
            sample_entry("GitHub", "dev@example.com", "GEZDGNBVGY3TQOJQ", false),
        ];
        let pass = "aegis-compat-passphrase-2026";
        let aegis_bytes = export_aegis_encrypted_json(&entries, pass).unwrap();
        assert!(is_aegis_json(&aegis_bytes));

        // Verify no plaintext secrets in Aegis encrypted export
        let as_str = String::from_utf8_lossy(&aegis_bytes);
        assert!(!as_str.contains("JBSWY3DPEHPK3PXP"));
        assert!(!as_str.contains("Proton"));

        // Wrong password fails
        assert!(import_aegis_json(&aegis_bytes, Some("wrong-password")).is_err());

        // Round-trip decrypt succeeds
        let imported = import_aegis_json(&aegis_bytes, Some(pass)).unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].0.issuer, "Proton");
        assert_eq!(imported[0].0.secret.as_str(), "JBSWY3DPEHPK3PXP");

        // Dry-run pre-trip verification supports Aegis encrypted JSON directly
        let report = verify_backup_bytes(&aegis_bytes, pass, None).unwrap();
        assert!(report.valid);
        assert_eq!(report.entry_count, 2);
        assert_eq!(report.travel_count, 1);
    }
}
