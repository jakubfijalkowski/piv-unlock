use super::error::CryptoError;
use super::types::{EncryptedSecret, MasterKey, SecretValue};
use super::util::{base64_decode, base64_encode};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use rand::rand_core::{OsRng, TryRngCore};
use zeroize::Zeroizing;

/// Build the AAD (Additional Authenticated Data) for secret encryption.
///
/// AAD = secret_id || version (big-endian u32) || tag_byte || optional action JSON
///
/// This binds the ciphertext to its identity, version, and action to prevent
/// swapping, replay, and action substitution attacks.
fn build_aad(secret_id: &str, version: u32, action_json: Option<&str>) -> Vec<u8> {
    let mut aad = secret_id.as_bytes().to_vec();
    aad.extend_from_slice(&version.to_be_bytes());
    match action_json {
        Some(json) => {
            aad.push(0x01); // tag: action present
            aad.extend_from_slice(json.as_bytes());
        }
        None => {
            aad.push(0x00); // tag: no action
        }
    }
    aad
}

/// Encrypt a secret value using AES-256-GCM with the master key.
///
/// The secret_id, version, and optional action JSON are included as AAD
/// to prevent ciphertext swapping, version rollback, and action substitution.
#[allow(deprecated)] // Nonce::from_slice — aes-gcm pins generic-array 0.14
pub fn encrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    action_json: Option<&str>,
    plaintext: &[u8],
) -> Result<EncryptedSecret, CryptoError> {
    let aad = build_aad(secret_id, version, action_json);

    // Generate random 12-byte nonce
    let mut nonce_bytes = [0u8; 12];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| CryptoError::RandomGeneration(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt with AES-256-GCM and AAD
    let cipher =
        Aes256Gcm::new_from_slice(&master_key[..]).map_err(|_| CryptoError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedSecret {
        nonce: base64_encode(&nonce_bytes),
        ciphertext: base64_encode(&ciphertext),
    })
}

/// Decrypt a secret value using AES-256-GCM with the master key.
///
/// The secret_id, version, and action_json must match the values used during
/// encryption, or decryption will fail (AAD mismatch).
#[allow(deprecated)] // Nonce::from_slice — aes-gcm pins generic-array 0.14
pub fn decrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    action_json: Option<&str>,
    encrypted: &EncryptedSecret,
) -> Result<SecretValue, CryptoError> {
    let aad = build_aad(secret_id, version, action_json);

    // Decode nonce and ciphertext
    let nonce_bytes = base64_decode(&encrypted.nonce)?;
    if nonce_bytes.len() != 12 {
        return Err(CryptoError::InvalidNonceLength(nonce_bytes.len()));
    }
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = base64_decode(&encrypted.ciphertext)?;
    if ciphertext.len() < 16 {
        return Err(CryptoError::InvalidCiphertext);
    }

    // Decrypt with AES-256-GCM and AAD
    let cipher =
        Aes256Gcm::new_from_slice(&master_key[..]).map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::super::util::generate_master_key;
    use super::*;

    #[test]
    fn test_secret_roundtrip() {
        let master_key = generate_master_key();
        let plaintext = b"my-secret-password";

        let encrypted =
            encrypt_secret(&master_key, "test-secret", 1, None, plaintext).expect("encrypt");
        let decrypted =
            decrypt_secret(&master_key, "test-secret", 1, None, &encrypted).expect("decrypt");

        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn test_secret_roundtrip_with_action() {
        let master_key = generate_master_key();
        let plaintext = b"keyring-unlock-password";
        let action_json = r#"{"type":"unlock-keyring","collection":"login"}"#;

        let encrypted = encrypt_secret(
            &master_key,
            "gnome-keyring",
            1,
            Some(action_json),
            plaintext,
        )
        .expect("encrypt");
        let decrypted = decrypt_secret(
            &master_key,
            "gnome-keyring",
            1,
            Some(action_json),
            &encrypted,
        )
        .expect("decrypt");

        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn test_aad_prevents_swapping() {
        let master_key = generate_master_key();

        let encrypted_a =
            encrypt_secret(&master_key, "secret-a", 1, None, b"value-a").expect("encrypt");

        // Try to decrypt with wrong secret_id
        let result = decrypt_secret(&master_key, "secret-b", 1, None, &encrypted_a);
        assert!(
            matches!(result, Err(CryptoError::DecryptionFailed)),
            "Expected DecryptionFailed for wrong secret_id"
        );
    }

    #[test]
    fn test_aad_prevents_version_rollback() {
        let master_key = generate_master_key();

        let encrypted =
            encrypt_secret(&master_key, "secret-a", 1, None, b"value").expect("encrypt");

        // Try to decrypt with wrong version
        let result = decrypt_secret(&master_key, "secret-a", 2, None, &encrypted);
        assert!(
            matches!(result, Err(CryptoError::DecryptionFailed)),
            "Expected DecryptionFailed for wrong version"
        );
    }

    #[test]
    fn test_aad_prevents_action_substitution() {
        let master_key = generate_master_key();
        let action_a = r#"{"type":"unlock-keyring","collection":"login"}"#;
        let action_b = r#"{"type":"run-cmd","command":["malicious"]}"#;

        let encrypted =
            encrypt_secret(&master_key, "secret-a", 1, Some(action_a), b"value").expect("encrypt");

        // Decrypt with different action
        let result = decrypt_secret(&master_key, "secret-a", 1, Some(action_b), &encrypted);
        assert!(
            matches!(result, Err(CryptoError::DecryptionFailed)),
            "Expected DecryptionFailed for wrong action"
        );
    }

    #[test]
    fn test_aad_no_action_vs_action() {
        let master_key = generate_master_key();
        let action = r#"{"type":"unlock-keyring"}"#;

        // Encrypt without action
        let enc_no_action =
            encrypt_secret(&master_key, "secret-a", 1, None, b"value").expect("encrypt");

        // Try to decrypt with action — should fail
        let result = decrypt_secret(&master_key, "secret-a", 1, Some(action), &enc_no_action);
        assert!(matches!(result, Err(CryptoError::DecryptionFailed)));

        // Encrypt with action
        let enc_with_action =
            encrypt_secret(&master_key, "secret-a", 1, Some(action), b"value").expect("encrypt");

        // Try to decrypt without action — should fail
        let result = decrypt_secret(&master_key, "secret-a", 1, None, &enc_with_action);
        assert!(matches!(result, Err(CryptoError::DecryptionFailed)));
    }
}
