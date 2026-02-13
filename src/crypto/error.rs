#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// Failed to generate random bytes
    #[error("random number generation failed: {0}")]
    RandomGeneration(String),

    /// Invalid public key format or point not on curve
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    /// ECDH key agreement failed
    #[error("ECDH key agreement failed")]
    EcdhFailed,

    /// HKDF key derivation failed
    #[error("key derivation failed: {0}")]
    KeyDerivationFailed(String),

    /// AES-GCM encryption failed
    #[error("encryption failed")]
    EncryptionFailed,

    /// AES-GCM decryption failed (wrong key, corrupted data, or tampered)
    #[error("decryption failed: authentication tag mismatch")]
    DecryptionFailed,

    /// Base64 decoding failed
    #[error("base64 decoding failed: {0}")]
    Base64DecodeFailed(#[from] base64::DecodeError),

    /// Invalid nonce length (expected 12 bytes)
    #[error("invalid nonce length: expected 12 bytes, got {0}")]
    InvalidNonceLength(usize),

    /// Invalid ciphertext (too short to contain auth tag)
    #[error("invalid ciphertext: too short")]
    InvalidCiphertext,
}
