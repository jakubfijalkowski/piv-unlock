use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p256::PublicKey;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use rand::TryRng as _;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::error::CryptoError;
use super::types::MasterKey;

/// Fill `buf` with bytes from the operating system's RNG.
///
/// Panics if the system RNG is unavailable.
pub fn fill_random(buf: &mut [u8]) {
    SysRng.try_fill_bytes(buf).expect("system RNG unavailable");
}

/// Generate a cryptographically secure random master key.
///
/// Returns 32 random bytes wrapped in a zeroizing type.
/// Panics if the system RNG is unavailable.
pub fn generate_master_key() -> MasterKey {
    let mut key = Zeroizing::new([0u8; 32]);
    fill_random(&mut key[..]);
    key
}

/// Compute the SHA-256 fingerprint of a public key.
///
/// The fingerprint is computed over the uncompressed SEC1 encoding
/// of the public key (65 bytes: 0x04 || x || y).
///
/// Returns a string in format "sha256:{hex_digest}".
pub fn fingerprint(pubkey: &PublicKey) -> String {
    let hash = Sha256::digest(pubkey.to_uncompressed_point());
    format!("sha256:{}", hex::encode(hash))
}

/// Encode bytes as base64 using standard alphabet with padding.
pub fn base64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Decode base64 string to bytes.
pub fn base64_decode(encoded: &str) -> Result<Vec<u8>, CryptoError> {
    STANDARD
        .decode(encoded)
        .map_err(CryptoError::Base64DecodeFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::SecretKey;
    use p256::elliptic_curve::Generate as _;

    #[test]
    fn test_master_key_length() {
        let key = generate_master_key();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn test_master_key_uniqueness() {
        let key1 = generate_master_key();
        let key2 = generate_master_key();
        assert_ne!(&key1[..], &key2[..], "Two master keys should differ");
    }

    #[test]
    fn test_fingerprint_deterministic() {
        let pk = SecretKey::try_generate_from_rng(&mut SysRng)
            .expect("keygen failed")
            .public_key();

        let fp1 = fingerprint(&pk);
        let fp2 = fingerprint(&pk);

        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("sha256:"));
        assert_eq!(fp1.len(), 7 + 64); // "sha256:" + 64 hex chars
    }

    /// Enrolled devices are matched by fingerprint, so its format must not drift.
    #[test]
    fn test_fingerprint_known_vector() {
        let secret_bytes: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
        let pk = SecretKey::from_slice(&secret_bytes)
            .expect("secret key")
            .public_key();

        assert_eq!(
            fingerprint(&pk),
            "sha256:4269889431e3131966fcaf6a457141943ed2c35b5b917ae62cb339546f523551"
        );
    }

    #[test]
    fn test_fingerprint_different_keys() {
        let sk1 = SecretKey::try_generate_from_rng(&mut SysRng).expect("keygen failed");
        let sk2 = SecretKey::try_generate_from_rng(&mut SysRng).expect("keygen failed");

        let fp1 = fingerprint(&sk1.public_key());
        let fp2 = fingerprint(&sk2.public_key());

        assert_ne!(fp1, fp2);
    }

    #[test]
    fn test_base64_roundtrip() {
        let data = b"hello world, this is a test";
        let encoded = base64_encode(data);
        let decoded = base64_decode(&encoded).expect("decode failed");
        assert_eq!(&decoded, data);
    }

    #[test]
    fn test_base64_decode_invalid() {
        let result = base64_decode("not valid base64!!!");
        assert!(matches!(result, Err(CryptoError::Base64DecodeFailed(_))));
    }
}
