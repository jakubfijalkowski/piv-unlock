use super::error::CryptoError;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// HKDF info string for domain separation
const HKDF_INFO: &[u8] = b"piv-unlock-ecies-v1";

/// Derive a 32-byte AES-256 key from shared secret bytes using HKDF-SHA256.
///
/// Uses no salt (as per ECIES spec) and a fixed info string for domain separation.
pub(super) fn derive_aes_key(
    shared_secret_bytes: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(None, shared_secret_bytes);
    let mut okm = Zeroizing::new([0u8; 32]);
    hkdf.expand(HKDF_INFO, &mut okm[..])
        .map_err(|e| CryptoError::KeyDerivationFailed(e.to_string()))?;
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kdf_deterministic() {
        let input = b"test shared secret material";
        let key1 = derive_aes_key(input).expect("kdf failed");
        let key2 = derive_aes_key(input).expect("kdf failed");
        assert_eq!(&key1[..], &key2[..]);
    }

    #[test]
    fn test_kdf_different_inputs() {
        let key1 = derive_aes_key(b"input one").expect("kdf failed");
        let key2 = derive_aes_key(b"input two").expect("kdf failed");
        assert_ne!(&key1[..], &key2[..]);
    }

    /// Every stored ciphertext depends on this derivation, so pin its output.
    #[test]
    fn test_kdf_known_vector() {
        let key = derive_aes_key(b"piv-unlock kat input").expect("kdf failed");
        assert_eq!(
            hex::encode(&key[..]),
            "6f7d3f75a4eb4bdeb892ba909bf08c7a7a1ed1b807d0d3f218b7343c927de5bc"
        );
    }

    #[test]
    fn test_kdf_output_length() {
        let key = derive_aes_key(b"any input").expect("kdf failed");
        assert_eq!(key.len(), 32);
    }
}
