use super::error::CryptoError;
use super::kdf;
use super::types::EciesEncryptedData;
use super::util::{base64_encode};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand::rand_core::{OsRng, TryRngCore};

/// Encrypt data to a recipient's public key using ECIES.
///
/// Generates an ephemeral P-256 key pair, performs ECDH with the recipient's
/// public key, derives an AES-256 key using HKDF-SHA256, and encrypts the
/// plaintext with AES-256-GCM. The ephemeral public key is included in the
/// output so the recipient can compute the same shared secret.
pub fn encrypt_for_pubkey(
    plaintext: &[u8],
    recipient_pubkey: &PublicKey,
) -> Result<EciesEncryptedData, CryptoError> {
    // 1. Generate ephemeral P-256 key pair
    let ephemeral_sk = p256::SecretKey::try_from_rng(&mut OsRng)
        .map_err(|e| CryptoError::RandomGeneration(e.to_string()))?;
    let ephemeral_pk = ephemeral_sk.public_key();

    // 2. Compute ECDH shared secret
    let shared_secret = p256::ecdh::diffie_hellman(
        ephemeral_sk.to_nonzero_scalar(),
        recipient_pubkey.as_affine(),
    );

    // 3. Derive AES-256 key via HKDF
    let aes_key = kdf::derive_aes_key(shared_secret.raw_secret_bytes().as_slice())?;

    // 4. Generate random 12-byte nonce
    let mut nonce_bytes = [0u8; 12];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| CryptoError::RandomGeneration(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // 5. Encrypt with AES-256-GCM (no AAD for ECIES layer)
    let cipher =
        Aes256Gcm::new_from_slice(&aes_key[..]).map_err(|_| CryptoError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CryptoError::EncryptionFailed)?;

    // 6. Encode to base64
    let ephemeral_pubkey_bytes = ephemeral_pk.to_encoded_point(false);

    Ok(EciesEncryptedData {
        ephemeral_pubkey: base64_encode(ephemeral_pubkey_bytes.as_bytes()),
        nonce: base64_encode(&nonce_bytes),
        ciphertext: base64_encode(&ciphertext),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::util::base64_decode;

    #[test]
    fn test_ecies_encrypt_produces_valid_structure() {
        let sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let pk = sk.public_key();
        let plaintext = b"test master key material 32bytes!";

        let encrypted = encrypt_for_pubkey(plaintext, &pk).expect("encrypt failed");

        // Ephemeral pubkey should decode to 65 bytes (uncompressed SEC1)
        let pk_bytes = base64_decode(&encrypted.ephemeral_pubkey).expect("decode pk");
        assert_eq!(pk_bytes.len(), 65);
        assert_eq!(pk_bytes[0], 0x04);

        // Nonce should be 12 bytes
        let nonce_bytes = base64_decode(&encrypted.nonce).expect("decode nonce");
        assert_eq!(nonce_bytes.len(), 12);

        // Ciphertext should be plaintext_len + 16 (GCM tag)
        let ct_bytes = base64_decode(&encrypted.ciphertext).expect("decode ct");
        assert_eq!(ct_bytes.len(), plaintext.len() + 16);
    }

    #[test]
    fn test_ecies_encrypt_different_each_time() {
        let sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let pk = sk.public_key();
        let plaintext = b"same plaintext";

        let enc1 = encrypt_for_pubkey(plaintext, &pk).expect("encrypt 1 failed");
        let enc2 = encrypt_for_pubkey(plaintext, &pk).expect("encrypt 2 failed");

        // Ephemeral pubkeys should differ (fresh key each time)
        assert_ne!(enc1.ephemeral_pubkey, enc2.ephemeral_pubkey);
        // Nonces should also differ
        assert_ne!(enc1.nonce, enc2.nonce);
    }
}
