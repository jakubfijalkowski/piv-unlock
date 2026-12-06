use super::error::CryptoError;
use super::gcm;
use super::types::{EncryptedSecret, MasterKey, SecretValue};

/// Build the AAD (Additional Authenticated Data) for secret encryption.
///
/// AAD = `secret_id` || version (big-endian u32) || tag byte || optional action JSON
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
        None => aad.push(0x00), // tag: no action
    }
    aad
}

/// Encrypt a secret value using AES-256-GCM with the master key.
///
/// The `secret_id`, version, and optional action JSON are included as AAD
/// to prevent ciphertext swapping, version rollback, and action substitution.
pub fn encrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    action_json: Option<&str>,
    plaintext: &[u8],
) -> Result<EncryptedSecret, CryptoError> {
    gcm::seal(
        master_key,
        plaintext,
        &build_aad(secret_id, version, action_json),
    )
}

/// Decrypt a secret value using AES-256-GCM with the master key.
///
/// The `secret_id`, version, and `action_json` must match the values used during
/// encryption, or decryption will fail (AAD mismatch).
pub fn decrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    action_json: Option<&str>,
    encrypted: &EncryptedSecret,
) -> Result<SecretValue, CryptoError> {
    gcm::open(
        master_key,
        &encrypted.nonce,
        &encrypted.ciphertext,
        &build_aad(secret_id, version, action_json),
    )
}

#[cfg(test)]
mod tests {
    use super::super::util::generate_master_key;
    use super::*;
    use zeroize::Zeroizing;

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

    /// Ciphertexts written by earlier builds must keep decrypting: this pins
    /// the AAD layout and the AES-GCM framing of stored secrets.
    #[test]
    fn test_decrypts_known_vectors() {
        let master_key = Zeroizing::new([0x42; 32]);

        let with_action = EncryptedSecret {
            nonce: "/WdHLXJi/iaGelH/".to_string(),
            ciphertext: "IfepUYdTrMYUTVvd+XWa0ktMAzV0ogI=".to_string(),
        };
        let decrypted = decrypt_secret(
            &master_key,
            "gnome-keyring",
            3,
            Some(r#"["gnome-keyring-daemon","--unlock"]"#),
            &with_action,
        )
        .expect("decrypt secret with action");
        assert_eq!(&decrypted[..], b"hunter2");

        let without_action = EncryptedSecret {
            nonce: "E5sXvl4lO09bVkmu".to_string(),
            ciphertext: "+HlHHAmVkrN7KT+TVChI8X8f2oFAIRY7IQ==".to_string(),
        };
        let decrypted = decrypt_secret(&master_key, "plain", 1, None, &without_action)
            .expect("decrypt secret without action");
        assert_eq!(&decrypted[..], b"no action");
    }

    #[test]
    fn test_decrypt_invalid_nonce_length() {
        let master_key = generate_master_key();
        let mut encrypted = encrypt_secret(&master_key, "s", 1, None, b"value").expect("encrypt");
        encrypted.nonce = "AAAAAAAAAAA=".to_string(); // 8 bytes instead of 12

        let result = decrypt_secret(&master_key, "s", 1, None, &encrypted);
        assert!(
            matches!(result, Err(CryptoError::InvalidNonceLength(8))),
            "Expected InvalidNonceLength(8), got: {result:?}"
        );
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
