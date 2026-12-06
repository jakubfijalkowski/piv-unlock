//! AES-256-GCM with a random 96-bit nonce, shared by the master-key and secret layers.

use aes_gcm::aead::{Aead, Nonce, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use rand::TryRng;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

use super::error::CryptoError;
use super::types::EncryptedSecret;
use super::util::{base64_decode, base64_encode};

/// Length of the GCM authentication tag appended to every ciphertext.
const TAG_LEN: usize = 16;

/// Encrypt `plaintext` under `key` with a fresh random nonce, authenticating `aad`.
pub(super) fn seal(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedSecret, CryptoError> {
    let mut nonce = Nonce::<Aes256Gcm>::default();
    SysRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| CryptoError::RandomGeneration(e.to_string()))?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedSecret {
        nonce: base64_encode(&nonce),
        ciphertext: base64_encode(&ciphertext),
    })
}

/// Decrypt a base64 `nonce` and `ciphertext` (tag appended) under `key`, checking `aad`.
pub(super) fn open(
    key: &[u8; 32],
    nonce: &str,
    ciphertext: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let nonce = base64_decode(nonce)?;
    let nonce = Nonce::<Aes256Gcm>::try_from(nonce.as_slice())
        .map_err(|_| CryptoError::InvalidNonceLength(nonce.len()))?;

    let ciphertext = base64_decode(ciphertext)?;
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::InvalidCiphertext);
    }

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::DecryptionFailed)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::DecryptionFailed)
}
