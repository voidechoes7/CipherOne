use ciphergen_core::{
    analyze_custom_secret, compute_master_fingerprint, derive_vault_password, generate_bip39,
    generate_keys, generate_passphrases, generate_passwords, generate_pins,
    generate_recovery_codes, generate_uuids, Bip39Config, KeyBatchResult, KeyConfig,
    MasterFingerprint, PassphraseBatchResult, PassphraseConfig, PasswordBatchResult,
    PasswordConfig, PinConfig, RecoveryCodeConfig, SecurityAnalysis, SystemCsprng, UuidConfig,
    VaultConfig, VaultResult,
};

#[tauri::command]
pub fn genx_generate_passwords(config: PasswordConfig) -> Result<PasswordBatchResult, String> {
    let mut rng = SystemCsprng::new();
    generate_passwords(&mut rng, &config).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn genx_generate_passphrases(
    config: PassphraseConfig,
) -> Result<PassphraseBatchResult, String> {
    let mut rng = SystemCsprng::new();
    generate_passphrases(&mut rng, &config).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn genx_generate_pins(config: PinConfig) -> Result<KeyBatchResult, String> {
    let mut rng = SystemCsprng::new();
    generate_pins(&mut rng, &config).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn genx_generate_keys(config: KeyConfig) -> Result<KeyBatchResult, String> {
    let mut rng = SystemCsprng::new();
    generate_keys(&mut rng, &config).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn genx_generate_uuids(config: UuidConfig) -> Result<KeyBatchResult, String> {
    let mut rng = SystemCsprng::new();
    generate_uuids(&mut rng, &config).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn genx_generate_bip39(config: Bip39Config) -> Result<KeyBatchResult, String> {
    let mut rng = SystemCsprng::new();
    generate_bip39(&mut rng, &config).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn genx_generate_recovery_codes(config: RecoveryCodeConfig) -> Result<KeyBatchResult, String> {
    let mut rng = SystemCsprng::new();
    generate_recovery_codes(&mut rng, &config).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn genx_derive_vault_password(config: VaultConfig) -> Result<VaultResult, String> {
    // Run memory-hard Argon2id derivation on a blocking worker thread so the UI stays 60fps responsive.
    tauri::async_runtime::spawn_blocking(move || {
        derive_vault_password(&config).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("Error de hilo interno: {e}"))?
}

use zeroize::Zeroizing;

#[tauri::command]
pub fn genx_compute_master_fingerprint(master_password: String) -> MasterFingerprint {
    let master_password = Zeroizing::new(master_password);
    compute_master_fingerprint(&master_password)
}

#[tauri::command]
pub fn genx_analyze_secret(secret: String) -> SecurityAnalysis {
    let secret = Zeroizing::new(secret);
    analyze_custom_secret(&secret)
}
