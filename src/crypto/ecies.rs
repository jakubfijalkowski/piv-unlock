use super::error::CryptoError;
use super::kdf;
use super::types::{EciesEncryptedData, MasterKey};
use super::util::{base64_decode, base64_encode};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use elliptic_curve::sec1::ToEncodedPoint;
use p256::ecdh::SharedSecret;
use p256::PublicKey;
use rand::rand_core::{OsRng, TryRngCore};
use zeroize::Zeroizing;

/// Encrypt data to a recipient's public key using ECIES.
///
/// Generates an ephemeral P-256 key pair, performs ECDH with the recipient's
/// public key, derives an AES-256 key using HKDF-SHA256, and encrypts the
/// plaintext with AES-256-GCM. The ephemeral public key is included in the
/// output so the recipient can compute the same shared secret.
#[allow(deprecated)] // Nonce::from_slice — aes-gcm pins generic-array 0.14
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

/// Parse the ephemeral public key from ECIES encrypted data.
///
/// This is needed to pass the ephemeral public key to the YubiKey
/// for ECDH computation.
pub fn parse_ephemeral_pubkey(encrypted: &EciesEncryptedData) -> Result<PublicKey, CryptoError> {
    let bytes = base64_decode(&encrypted.ephemeral_pubkey)?;
    PublicKey::from_sec1_bytes(&bytes)
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))
}

/// Decrypt ECIES-encrypted data using a pre-computed shared secret.
///
/// The shared secret is typically computed by a YubiKey performing ECDH
/// with the ephemeral public key from the encrypted data.
#[allow(deprecated)] // Nonce::from_slice — aes-gcm pins generic-array 0.14
pub fn decrypt_with_shared_secret(
    encrypted: &EciesEncryptedData,
    shared_secret: &SharedSecret,
) -> Result<MasterKey, CryptoError> {
    // 1. Derive AES key via HKDF
    let aes_key = kdf::derive_aes_key(shared_secret.raw_secret_bytes().as_slice())?;

    // 2. Base64-decode nonce and ciphertext
    let nonce_bytes = base64_decode(&encrypted.nonce)?;
    if nonce_bytes.len() != 12 {
        return Err(CryptoError::InvalidNonceLength(nonce_bytes.len()));
    }
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = base64_decode(&encrypted.ciphertext)?;
    if ciphertext.len() < 16 {
        return Err(CryptoError::InvalidCiphertext);
    }

    // 3. Decrypt with AES-256-GCM
    let cipher =
        Aes256Gcm::new_from_slice(&aes_key[..]).map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| CryptoError::DecryptionFailed)?;

    // 4. Verify output is 32 bytes (master key size)
    if plaintext.len() != 32 {
        return Err(CryptoError::DecryptionFailed);
    }

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_ecies_roundtrip() {
        use super::super::util::generate_master_key;

        // Generate recipient key pair (simulating YubiKey)
        let recipient_sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let recipient_pk = recipient_sk.public_key();

        // Original master key
        let master_key = generate_master_key();

        // Encrypt to recipient
        let encrypted = encrypt_for_pubkey(&master_key[..], &recipient_pk).expect("encrypt failed");

        // Parse ephemeral public key
        let ephemeral_pk = parse_ephemeral_pubkey(&encrypted).expect("parse pk failed");

        // Simulate YubiKey ECDH (normally done in hardware)
        let shared_secret = p256::ecdh::diffie_hellman(
            recipient_sk.to_nonzero_scalar(),
            ephemeral_pk.as_affine(),
        );

        // Decrypt
        let decrypted =
            decrypt_with_shared_secret(&encrypted, &shared_secret).expect("decrypt failed");

        assert_eq!(&master_key[..], &decrypted[..]);
    }

    #[test]
    fn test_parse_ephemeral_pubkey() {
        let sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let pk = sk.public_key();

        let encrypted = encrypt_for_pubkey(b"test data for 32 byte key test!!", &pk)
            .expect("encrypt failed");

        let parsed_pk = parse_ephemeral_pubkey(&encrypted).expect("parse failed");
        // Should be a valid P-256 point (different from recipient key)
        let encoded = parsed_pk.to_encoded_point(false);
        assert_eq!(encoded.as_bytes().len(), 65);
        assert_eq!(encoded.as_bytes()[0], 0x04);
    }

    #[test]
    fn test_decrypt_wrong_shared_secret() {
        use super::super::util::generate_master_key;

        let recipient_sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let recipient_pk = recipient_sk.public_key();

        let master_key = generate_master_key();
        let encrypted = encrypt_for_pubkey(&master_key[..], &recipient_pk).expect("encrypt failed");

        // Use a different key for ECDH (wrong shared secret)
        let wrong_sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let ephemeral_pk = parse_ephemeral_pubkey(&encrypted).expect("parse pk failed");
        let wrong_shared = p256::ecdh::diffie_hellman(
            wrong_sk.to_nonzero_scalar(),
            ephemeral_pk.as_affine(),
        );

        let result = decrypt_with_shared_secret(&encrypted, &wrong_shared);
        assert!(
            matches!(result, Err(CryptoError::DecryptionFailed)),
            "Expected DecryptionFailed, got: {result:?}"
        );
    }

    #[test]
    fn test_decrypt_corrupted_ciphertext() {
        use super::super::util::generate_master_key;

        let recipient_sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen failed");
        let recipient_pk = recipient_sk.public_key();

        let master_key = generate_master_key();
        let mut encrypted =
            encrypt_for_pubkey(&master_key[..], &recipient_pk).expect("encrypt failed");

        // Corrupt ciphertext by modifying a byte
        let mut ct_bytes = base64_decode(&encrypted.ciphertext).expect("decode");
        ct_bytes[0] ^= 0xff;
        encrypted.ciphertext = base64_encode(&ct_bytes);

        let ephemeral_pk = parse_ephemeral_pubkey(&encrypted).expect("parse pk");
        let shared_secret = p256::ecdh::diffie_hellman(
            recipient_sk.to_nonzero_scalar(),
            ephemeral_pk.as_affine(),
        );

        let result = decrypt_with_shared_secret(&encrypted, &shared_secret);
        assert!(matches!(result, Err(CryptoError::DecryptionFailed)));
    }

    #[test]
    fn test_decrypt_invalid_nonce_length() {
        let encrypted = EciesEncryptedData {
            ephemeral_pubkey: base64_encode(&[0x04; 65]),
            nonce: base64_encode(&[0u8; 8]), // Wrong: 8 bytes instead of 12
            ciphertext: base64_encode(&[0u8; 48]),
        };

        // Create a dummy shared secret
        let sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen");
        let pk = sk.public_key();
        let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());

        let result = decrypt_with_shared_secret(&encrypted, &shared);
        assert!(
            matches!(result, Err(CryptoError::InvalidNonceLength(8))),
            "Expected InvalidNonceLength(8), got: {result:?}"
        );
    }
}

#[cfg(all(test, feature = "integration"))]
mod integration_tests {
    use super::*;
    use super::super::symmetric::{decrypt_secret, encrypt_secret};
    use super::super::util::generate_master_key;
    use crate::piv::manager::PivManager;
    use crate::piv::test_harness;
    use crate::piv::types::PivConfig;

    #[test]
    fn test_ecies_roundtrip_with_hardware_ecdh() {
        let (mut yk, device_pubkey) = test_harness::generate_test_key();
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);

        // Generate and encrypt a master key to the device
        let master_key = generate_master_key();
        let encrypted =
            encrypt_for_pubkey(&master_key[..], &device_pubkey).expect("encrypt failed");

        // Parse ephemeral public key for hardware ECDH
        let ephemeral_pk = parse_ephemeral_pubkey(&encrypted).expect("parse pk failed");

        // Hardware ECDH (requires PIN for default PinPolicy::Once)
        let shared_secret = manager
            .ecdh(
                &mut yk,
                Some(crate::piv::test_defaults::PIN),
                &ephemeral_pk,
            )
            .expect("hardware ECDH failed");

        // Decrypt with the hardware-derived shared secret
        let decrypted =
            decrypt_with_shared_secret(&encrypted, &shared_secret).expect("decrypt failed");

        assert_eq!(&master_key[..], &decrypted[..]);
    }

    #[test]
    fn test_full_secret_lifecycle_with_hardware() {
        let (mut yk, device_pubkey) = test_harness::generate_test_key();
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);

        // 1. Generate master key and encrypt for device
        let master_key = generate_master_key();
        let encrypted_mk =
            encrypt_for_pubkey(&master_key[..], &device_pubkey).expect("encrypt mk failed");

        // 2. Encrypt a secret with the master key
        let secret_value = b"my-gnome-keyring-password";
        let encrypted_secret =
            encrypt_secret(&master_key, "gnome-keyring", 1, None, secret_value)
                .expect("encrypt secret failed");

        // 3. Drop the master key (simulate it not being in memory)
        drop(master_key);

        // 4. Recover master key via hardware ECDH
        let ephemeral_pk = parse_ephemeral_pubkey(&encrypted_mk).expect("parse pk");
        let shared_secret = manager
            .ecdh(
                &mut yk,
                Some(crate::piv::test_defaults::PIN),
                &ephemeral_pk,
            )
            .expect("ECDH failed");
        let recovered_mk =
            decrypt_with_shared_secret(&encrypted_mk, &shared_secret).expect("decrypt mk failed");

        // 5. Decrypt the secret with recovered master key
        let decrypted_secret =
            decrypt_secret(&recovered_mk, "gnome-keyring", 1, None, &encrypted_secret)
                .expect("decrypt secret failed");

        assert_eq!(&decrypted_secret[..], secret_value);
    }

    #[test]
    fn test_ecdh_wrong_ephemeral_key_decryption_fails() {
        let (mut yk, device_pubkey) = test_harness::generate_test_key();
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);

        // Encrypt a master key
        let master_key = generate_master_key();
        let encrypted =
            encrypt_for_pubkey(&master_key[..], &device_pubkey).expect("encrypt failed");

        // Generate a DIFFERENT ephemeral key and use it for ECDH
        let wrong_sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen");
        let wrong_pk = wrong_sk.public_key();

        let shared_secret = manager
            .ecdh(
                &mut yk,
                Some(crate::piv::test_defaults::PIN),
                &wrong_pk,
            )
            .expect("ECDH with wrong key should still succeed at protocol level");

        // Decryption should fail because shared secret doesn't match
        let result = decrypt_with_shared_secret(&encrypted, &shared_secret);
        assert!(
            matches!(result, Err(CryptoError::DecryptionFailed)),
            "Expected DecryptionFailed, got: {result:?}"
        );
    }

    #[test]
    fn test_ecdh_on_empty_slot_fails() {
        let mut yk = test_harness::open_test_yubikey();
        // Point at R19 which should be empty
        let config = PivConfig {
            slot: yubikey::piv::RetiredSlotId::R19,
            pin_policy: yubikey::PinPolicy::Once,
            touch_policy: yubikey::TouchPolicy::Never,
            touch_timeout_secs: 15,
        };
        let manager = PivManager::with_config(config);

        // Check that the slot is empty
        let slot_check = manager.check_slot(&mut yk);
        // If R19 happens to have a key, skip this test
        if let Ok(Some(_)) = slot_check {
            return; // Slot not empty, can't test
        }

        // Generate a random pubkey to try ECDH with
        let sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen");
        let pk = sk.public_key();

        // ECDH on empty slot should fail
        let result = manager.ecdh(
            &mut yk,
            Some(crate::piv::test_defaults::PIN),
            &pk,
        );
        assert!(result.is_err(), "ECDH on empty slot should fail");
    }
}
