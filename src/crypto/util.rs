use super::error::CryptoError;
use super::types::MasterKey;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Generate a cryptographically secure random master key.
///
/// Returns 32 random bytes wrapped in a zeroizing type.
/// Panics if the system RNG is unavailable.
pub fn generate_master_key() -> MasterKey {
    use rand::rand_core::{OsRng, TryRngCore};
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(&mut key[..])
        .expect("system RNG unavailable");
    key
}

/// Compute the SHA-256 fingerprint of a public key.
///
/// The fingerprint is computed over the uncompressed SEC1 encoding
/// of the public key (65 bytes: 0x04 || x || y).
///
/// Returns a string in format "sha256:{hex_digest}".
pub fn fingerprint(pubkey: &PublicKey) -> String {
    let encoded = pubkey.to_encoded_point(false);
    let hash = Sha256::digest(encoded.as_bytes());
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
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
        use p256::SecretKey;
        use rand::rand_core::OsRng;

        let sk = SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let pk = sk.public_key();

        let fp1 = fingerprint(&pk);
        let fp2 = fingerprint(&pk);

        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("sha256:"));
        assert_eq!(fp1.len(), 7 + 64); // "sha256:" + 64 hex chars
    }

    #[test]
    fn test_fingerprint_different_keys() {
        use p256::SecretKey;
        use rand::rand_core::OsRng;

        let sk1 = SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let sk2 = SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");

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
