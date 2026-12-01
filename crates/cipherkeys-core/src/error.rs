use thiserror::Error;

/// Error type for CipherKeys cryptographic and vault operations.
///
/// Security invariant: Error variants and Display messages NEVER include passphrases,
/// Base32 seeds, DEK/KEK bytes, device peppers, or plaintext TOTP codes.
#[derive(Debug, Error)]
pub enum CipherKeysError {
    #[error("Passphrase must be at least 8 characters long")]
    WeakPassphrase,

    #[error("Invalid Base32 secret format")]
    InvalidBase32Secret,

    #[error("Unsupported OTP parameter: {0}")]
    InvalidOtpParameter(&'static str),

    #[error("Invalid otpauth URI: {0}")]
    InvalidOtpUri(&'static str),

    #[error("Invalid Google Authenticator migration payload")]
    InvalidMigrationPayload,

    #[error("Key derivation failed")]
    KdfFailed,

    #[error("Authenticated encryption failed")]
    EncryptionFailed,

    #[error("Authentication failed: wrong passphrase, missing device key, or corrupted vault")]
    AuthenticationFailed,

    #[error("This vault is bound to Android Keystore hardware and requires the local device key")]
    DeviceBindingRequired,

    #[error("Invalid or unsupported vault file format")]
    InvalidVaultFormat,

    #[error("Invalid or unsupported backup/import format: {0}")]
    InvalidImportFormat(&'static str),

    #[error("Vault entry not found")]
    EntryNotFound,
}

pub type Result<T> = std::result::Result<T, CipherKeysError>;
