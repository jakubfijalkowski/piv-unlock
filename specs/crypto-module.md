# Crypto Module Specification

This specification describes the cryptographic module for `piv-keyring-unlock`. The module implements ECIES (Elliptic Curve Integrated Encryption Scheme) for master key encryption and AES-256-GCM for secret encryption, providing the complete two-stage encryption model.

## Overview

The crypto module provides:

1. **ECIES encryption/decryption** - Encrypts the master key to a recipient's P-256 public key
2. **AES-256-GCM secret encryption** - Encrypts individual secrets with the master key
3. **Key generation utilities** - Master key generation, public key fingerprinting
4. **Secure memory handling** - All sensitive data uses zeroizing types

## Dependencies

```toml
[dependencies]
# Elliptic curve cryptography (pinned pre-release versions for yubikey crate compatibility)
p256 = { version = "=0.14.0-pre.11", features = ["ecdh", "arithmetic"] }
elliptic-curve = { version = "=0.14.0-rc.14", features = ["sec1"] }

# Symmetric encryption
aes-gcm = "0.10"

# Key derivation (pinned pre-release for digest compatibility)
hkdf = "=0.13.0-rc.1"
sha2 = "=0.11.0-rc.2"

# Random number generation
rand = "0.9"

# Secure memory
zeroize = { version = "1", features = ["zeroize_derive"] }

# Encoding
base64 = "0.22"

# Error handling
thiserror = "2"
```

See `DIVERGE.md` for details on the pre-release version pinning required by the `yubikey` git dependency.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      crypto module                          │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────────────┐    ┌─────────────────────────────┐ │
│  │   ECIES Layer       │    │   Symmetric Layer           │ │
│  │                     │    │                             │ │
│  │  encrypt_for_pubkey │    │  encrypt_secret             │ │
│  │  decrypt_with_      │    │  decrypt_secret             │ │
│  │    shared_secret    │    │                             │ │
│  └─────────────────────┘    └─────────────────────────────┘ │
│              │                          │                   │
│              ▼                          ▼                   │
│  ┌─────────────────────────────────────────────────────────┐│
│  │              Internal Primitives                        ││
│  │  ECDH (P-256)  │  HKDF-SHA256  │  AES-256-GCM          ││
│  └─────────────────────────────────────────────────────────┘│
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────────────────────────────────────┐│
│  │              Utilities                                  ││
│  │  generate_master_key  │  fingerprint  │  Zeroizing<T>  ││
│  └─────────────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────┘
```

## Type Definitions

### Core Types

```rust
use p256::{PublicKey, ecdh::SharedSecret};
use zeroize::Zeroizing;

/// 32-byte AES-256 master key, automatically zeroized on drop
pub type MasterKey = Zeroizing<[u8; 32]>;

/// Decrypted secret value, automatically zeroized on drop
pub type SecretValue = Zeroizing<Vec<u8>>;
```

### Encrypted Data Structures

```rust
/// ECIES-encrypted data (used for master key encryption)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EciesEncryptedData {
    /// Ephemeral public key in uncompressed SEC1 format (65 bytes), base64-encoded
    pub ephemeral_pubkey: String,

    /// 12-byte AES-GCM nonce, base64-encoded
    pub nonce: String,

    /// Ciphertext with 16-byte authentication tag appended, base64-encoded
    pub ciphertext: String,
}

/// AES-GCM encrypted data (used for secret encryption)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSecret {
    /// 12-byte AES-GCM nonce, base64-encoded
    pub nonce: String,

    /// Ciphertext with 16-byte authentication tag appended, base64-encoded
    pub ciphertext: String,
}
```

### Error Types

```rust
use thiserror::Error;

#[derive(Error, Debug)]
pub enum CryptoError {
    /// Failed to generate random bytes
    #[error("random number generation failed: {0}")]
    RandomGeneration(String),

    /// Invalid public key format or point not on curve
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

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
```

## ECIES Implementation

### Algorithm Parameters

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Curve | NIST P-256 (secp256r1) | YubiKey PIV compatibility, widely supported |
| Key Agreement | ECDH (ephemeral-static) | Fresh ephemeral key per encryption |
| KDF | HKDF-SHA256 | RFC 5869 compliant, secure extraction and expansion |
| HKDF Salt | None (zero-length) | Simplified, security margin from info parameter |
| HKDF Info | `b"piv-keyring-unlock-ecies-v1"` | Domain separation, versioning |
| Symmetric | AES-256-GCM | AEAD with 128-bit authentication tag |
| Nonce | Random 12 bytes | Standard AES-GCM nonce size |
| Pubkey Format | Uncompressed SEC1 (65 bytes) | Wider compatibility, easier debugging |

### ECIES Encryption Flow

```
┌──────────────────────────────────────────────────────────────────────┐
│                        ECIES Encryption                              │
├──────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  Input: plaintext (master key), recipient_pubkey                     │
│                                                                      │
│  1. Generate ephemeral P-256 key pair                                │
│     ephemeral_sk, ephemeral_pk = generate_keypair()                  │
│                                                                      │
│  2. Compute ECDH shared secret                                       │
│     shared_point = ephemeral_sk * recipient_pubkey                   │
│     shared_secret = x-coordinate of shared_point (32 bytes)          │
│                                                                      │
│  3. Derive AES key using HKDF-SHA256                                 │
│     aes_key = HKDF-Expand(                                           │
│         prk = HKDF-Extract(salt=None, ikm=shared_secret),            │
│         info = b"piv-keyring-unlock-ecies-v1",                       │
│         len = 32                                                     │
│     )                                                                │
│                                                                      │
│  4. Generate random 12-byte nonce                                    │
│     nonce = random_bytes(12)                                         │
│                                                                      │
│  5. Encrypt with AES-256-GCM                                         │
│     ciphertext = AES-256-GCM-Encrypt(                                │
│         key = aes_key,                                               │
│         nonce = nonce,                                               │
│         plaintext = plaintext,                                       │
│         aad = empty                                                  │
│     )                                                                │
│                                                                      │
│  6. Encode output                                                    │
│     ephemeral_pubkey = base64(SEC1_uncompressed(ephemeral_pk))       │
│     nonce = base64(nonce)                                            │
│     ciphertext = base64(ciphertext || auth_tag)                      │
│                                                                      │
│  Output: EciesEncryptedData { ephemeral_pubkey, nonce, ciphertext }  │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

### ECIES Decryption Flow

```
┌──────────────────────────────────────────────────────────────────────┐
│                        ECIES Decryption                              │
├──────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  Input: EciesEncryptedData, shared_secret (from YubiKey ECDH)        │
│                                                                      │
│  Note: The shared_secret is computed externally by the YubiKey:      │
│        shared_secret = yubikey.ecdh(ephemeral_pubkey)                │
│        This keeps the YubiKey's private key secure in hardware.      │
│                                                                      │
│  1. Derive AES key using HKDF-SHA256                                 │
│     aes_key = HKDF-Expand(                                           │
│         prk = HKDF-Extract(salt=None, ikm=shared_secret),            │
│         info = b"piv-keyring-unlock-ecies-v1",                       │
│         len = 32                                                     │
│     )                                                                │
│                                                                      │
│  2. Decode inputs                                                    │
│     nonce = base64_decode(encrypted.nonce)                           │
│     ciphertext = base64_decode(encrypted.ciphertext)                 │
│                                                                      │
│  3. Decrypt with AES-256-GCM                                         │
│     plaintext = AES-256-GCM-Decrypt(                                 │
│         key = aes_key,                                               │
│         nonce = nonce,                                               │
│         ciphertext = ciphertext,  // includes auth tag               │
│         aad = empty                                                  │
│     )                                                                │
│                                                                      │
│  Output: MasterKey (zeroized on drop)                                │
│                                                                      │
└──────────────────────────────────────────────────────────────────────┘
```

### Public API

```rust
/// Encrypt data to a recipient's public key using ECIES.
///
/// This function:
/// 1. Generates an ephemeral P-256 key pair
/// 2. Performs ECDH with the recipient's public key
/// 3. Derives an AES-256 key using HKDF-SHA256
/// 4. Encrypts the plaintext with AES-256-GCM
///
/// The ephemeral public key is included in the output so the recipient
/// can compute the same shared secret using their private key.
///
/// # Arguments
/// * `plaintext` - Data to encrypt (typically a 32-byte master key)
/// * `recipient_pubkey` - Recipient's P-256 public key
///
/// # Returns
/// * `EciesEncryptedData` containing ephemeral public key, nonce, and ciphertext
///
/// # Errors
/// * `CryptoError::RandomGeneration` - RNG failure
/// * `CryptoError::KeyDerivationFailed` - HKDF key derivation failed
/// * `CryptoError::EncryptionFailed` - AES-GCM encryption failed
pub fn encrypt_for_pubkey(
    plaintext: &[u8],
    recipient_pubkey: &PublicKey,
) -> Result<EciesEncryptedData, CryptoError>;

/// Decrypt ECIES-encrypted data using a pre-computed shared secret.
///
/// The shared secret must be computed externally (typically by a YubiKey
/// performing ECDH with the ephemeral public key from the encrypted data).
///
/// This separation allows the private key to remain secure in hardware
/// while the crypto module handles key derivation and symmetric decryption.
///
/// Internally, the raw 32-byte x-coordinate is extracted from the
/// `SharedSecret` via `.raw_secret_bytes()` and fed into HKDF-SHA256.
///
/// # Arguments
/// * `encrypted` - ECIES encrypted data structure
/// * `shared_secret` - Pre-computed ECDH shared secret (32 bytes)
///
/// # Returns
/// * `MasterKey` - Decrypted data wrapped in zeroizing type
///
/// # Errors
/// * `CryptoError::Base64DecodeFailed` - Invalid base64 in encrypted data
/// * `CryptoError::InvalidNonceLength` - Nonce is not 12 bytes
/// * `CryptoError::InvalidCiphertext` - Ciphertext too short
/// * `CryptoError::DecryptionFailed` - Authentication failed (wrong key or tampered)
pub fn decrypt_with_shared_secret(
    encrypted: &EciesEncryptedData,
    shared_secret: &SharedSecret,
) -> Result<MasterKey, CryptoError>;

/// Parse an ephemeral public key from ECIES encrypted data.
///
/// This is needed to pass the ephemeral public key to the YubiKey
/// for ECDH computation.
///
/// # Arguments
/// * `encrypted` - ECIES encrypted data containing the ephemeral public key
///
/// # Returns
/// * `PublicKey` - Parsed P-256 public key
///
/// # Errors
/// * `CryptoError::Base64DecodeFailed` - Invalid base64 encoding
/// * `CryptoError::InvalidPublicKey` - Invalid SEC1 format or point not on curve
pub fn parse_ephemeral_pubkey(encrypted: &EciesEncryptedData) -> Result<PublicKey, CryptoError>;
```

## Secret Encryption (AES-256-GCM)

The second stage uses AES-256-GCM directly with the master key for encrypting individual secrets. This layer includes AAD (Additional Authenticated Data) to bind ciphertexts to their context.

### Algorithm Parameters

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Algorithm | AES-256-GCM | AEAD, hardware acceleration available |
| Key Size | 256 bits | Maximum AES key size |
| Nonce Size | 96 bits (12 bytes) | Standard GCM nonce |
| Nonce Generation | Random | Fresh nonce per encryption |
| Tag Size | 128 bits (16 bytes) | Full GCM tag |
| AAD | secret_id \|\| version (big-endian u32) \|\| tag_byte \|\| action_json | Prevents swapping/replay/action tampering |

### AAD Construction

The AAD binds each ciphertext to its identity, version, and action configuration:

```rust
fn build_aad(secret_id: &str, version: u32, action_json: Option<&str>) -> Vec<u8> {
    let mut aad = secret_id.as_bytes().to_vec();
    aad.extend_from_slice(&version.to_be_bytes());
    // Include action in AAD to prevent action substitution attacks.
    // An attacker who can modify vault.json could otherwise change
    // a secret's action command without detection.
    //
    // A tag byte (0x01 or 0x00) separates version from action_json,
    // preventing confusion between no-action and empty-action states.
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
```

The caller is responsible for serializing the action command array to JSON before passing it. The CLI layer uses `serde_json::to_string(action_cmd)` to produce the canonical JSON string.

This ensures:
- Ciphertexts cannot be swapped between different secrets
- Old versions cannot be replayed after an update
- Modifications to secret_id or version will cause decryption to fail
- Action command cannot be tampered with without re-encryption

**Consequence:** Changing a secret's action requires removing and re-adding the secret (which re-encrypts with updated AAD).

### Public API

```rust
/// Encrypt a secret value using AES-256-GCM with the master key.
///
/// The secret_id, version, and action are included as AAD to prevent
/// ciphertext swapping, version rollback, and action substitution attacks.
///
/// # Arguments
/// * `master_key` - 32-byte AES-256 key
/// * `secret_id` - Unique identifier for this secret (e.g., "gnome-keyring")
/// * `version` - Version counter for this secret (incremented on updates)
/// * `action_json` - Optional pre-serialized action JSON string (included in AAD)
/// * `plaintext` - Secret data to encrypt
///
/// # Returns
/// * `EncryptedSecret` containing nonce and ciphertext (both base64-encoded)
///
/// # Errors
/// * `CryptoError::RandomGeneration` - RNG failure for nonce
/// * `CryptoError::EncryptionFailed` - AES-GCM encryption failed
pub fn encrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    action_json: Option<&str>,
    plaintext: &[u8],
) -> Result<EncryptedSecret, CryptoError>;

/// Decrypt a secret value using AES-256-GCM with the master key.
///
/// The secret_id, version, and action must match the values used during
/// encryption, or decryption will fail (AAD mismatch).
///
/// # Arguments
/// * `master_key` - 32-byte AES-256 key
/// * `secret_id` - Unique identifier for this secret
/// * `version` - Version counter for this secret
/// * `action_json` - Optional pre-serialized action JSON string (must match encryption-time value)
/// * `encrypted` - Encrypted secret data
///
/// # Returns
/// * `SecretValue` - Decrypted secret wrapped in zeroizing type
///
/// # Errors
/// * `CryptoError::Base64DecodeFailed` - Invalid base64 encoding
/// * `CryptoError::InvalidNonceLength` - Nonce is not 12 bytes
/// * `CryptoError::InvalidCiphertext` - Ciphertext too short
/// * `CryptoError::DecryptionFailed` - Authentication failed (wrong key, wrong AAD, or tampered)
pub fn decrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    action_json: Option<&str>,
    encrypted: &EncryptedSecret,
) -> Result<SecretValue, CryptoError>;
```

## Utility Functions

```rust
/// Generate a cryptographically secure random master key.
///
/// # Returns
/// * `MasterKey` - 32 random bytes wrapped in zeroizing type
///
/// # Panics
/// Panics if the system RNG is unavailable (catastrophic failure).
pub fn generate_master_key() -> MasterKey;

/// Compute the SHA-256 fingerprint of a public key.
///
/// The fingerprint is computed over the uncompressed SEC1 encoding
/// of the public key (65 bytes: 0x04 || x || y).
///
/// # Arguments
/// * `pubkey` - P-256 public key
///
/// # Returns
/// * Fingerprint string in format "sha256:hex_digest"
///
/// # Example
/// ```
/// let fp = fingerprint(&pubkey);
/// // Returns: "sha256:a1b2c3d4e5f6..."
/// ```
pub fn fingerprint(pubkey: &PublicKey) -> String;

/// Encode bytes as base64 using standard alphabet with padding.
pub fn base64_encode(data: &[u8]) -> String;

/// Decode base64 string to bytes.
pub fn base64_decode(encoded: &str) -> Result<Vec<u8>, CryptoError>;
```

## Module Structure

```
src/
├── crypto/
│   ├── mod.rs           // Module exports and re-exports
│   ├── ecies.rs         // ECIES encryption/decryption
│   ├── symmetric.rs     // AES-256-GCM secret encryption
│   ├── kdf.rs           // HKDF key derivation (crate-internal)
│   ├── types.rs         // Type definitions and structures
│   ├── util.rs          // Utility functions (key gen, fingerprint, base64)
│   └── error.rs         // CryptoError enum
└── ...
```

### mod.rs Exports

```rust
pub mod ecies;
pub mod error;
pub(crate) mod kdf;
pub mod symmetric;
pub mod types;
pub mod util;

// Re-export public API
pub use ecies::{decrypt_with_shared_secret, encrypt_for_pubkey, parse_ephemeral_pubkey};
pub use symmetric::{decrypt_secret, encrypt_secret};
pub use util::{fingerprint, generate_master_key};
```

Types (`MasterKey`, `SecretValue`, `EciesEncryptedData`, `EncryptedSecret`) and `CryptoError` are accessed through their submodules (e.g., `crypto::types::MasterKey`, `crypto::error::CryptoError`) rather than being re-exported at the top level. The `base64_encode` and `base64_decode` utility functions are `pub` within `util.rs` but not re-exported from `mod.rs` — they are used internally by `ecies.rs` and `symmetric.rs`.

## Security Considerations

### Memory Safety

All sensitive data types implement secure cleanup:

```rust
use zeroize::{Zeroize, ZeroizeOnDrop};

// MasterKey uses Zeroizing<[u8; 32]> - zeroized on drop
// SecretValue uses Zeroizing<Vec<u8>> - zeroized on drop
// Intermediate buffers in crypto operations are zeroized after use
```

### Memory Protection (mlock)

To prevent sensitive data from being written to swap or included in core dumps, the following protections are applied:

**Process-level (applied once at startup):**
- `prctl(PR_SET_DUMPABLE, 0)` — prevents ptrace attachment and core dump generation
- `madvise(MADV_DONTDUMP)` is used on all sensitive allocations

**Per-allocation (applied to sensitive buffers):**
- `MasterKey` and `SecretValue` buffers are locked into physical memory via `mlock()` to prevent paging to swap
- PIN buffers collected from pinentry are `mlock()`'d before use and `munlock()`'d after zeroization
- Intermediate HKDF-derived AES keys are stack-allocated and zeroized; `mlock()` is not required for short-lived stack values on `mlockall`-free systems, but the process-level `PR_SET_DUMPABLE=0` prevents their exposure via core dumps

**Implementation notes:**
- `mlock()` may fail if the user's `RLIMIT_MEMLOCK` is too low; the application should log a warning and continue (defense-in-depth, not a hard requirement)
- On Linux, the default `RLIMIT_MEMLOCK` is typically 64 KB, which is sufficient for the small buffers used here

### Constant-Time Operations

The p256 and aes-gcm crates use constant-time implementations to prevent timing side-channels:

- ECDH scalar multiplication is constant-time
- AES-GCM uses hardware instructions (AES-NI) when available
- Comparison operations use constant-time equality checks

### Random Number Generation

All random values are generated using `rand_core::OsRng` (via `TryRngCore` in rand_core 0.9):

- Ephemeral ECDH private keys
- AES-GCM nonces
- Master keys

The system RNG (`/dev/urandom` on Linux) provides cryptographically secure randomness.

### Error Messages

Error messages are designed to avoid leaking sensitive information:

- `DecryptionFailed` does not distinguish between wrong key, wrong AAD, or tampered ciphertext
- No timing differences between error paths
- Public key parsing errors include details (safe to expose)

## Test Vectors

### ECIES Round-Trip Test

```rust
#[test]
fn test_ecies_roundtrip() {
    use p256::{SecretKey, PublicKey};

    // Generate recipient key pair (simulating YubiKey)
    let recipient_sk = SecretKey::random(&mut OsRng);
    let recipient_pk = recipient_sk.public_key();

    // Original master key
    let master_key = generate_master_key();

    // Encrypt to recipient
    let encrypted = encrypt_for_pubkey(&master_key, &recipient_pk).unwrap();

    // Parse ephemeral public key
    let ephemeral_pk = parse_ephemeral_pubkey(&encrypted).unwrap();

    // Simulate YubiKey ECDH (normally done in hardware)
    let shared_secret = recipient_sk.diffie_hellman(&ephemeral_pk);

    // Decrypt
    let decrypted = decrypt_with_shared_secret(&encrypted, &shared_secret).unwrap();

    assert_eq!(&master_key[..], &decrypted[..]);
}
```

### Secret Encryption Round-Trip Test

```rust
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
    let action_json = r#"["gnome-keyring-daemon","--unlock"]"#;

    let encrypted = encrypt_secret(
        &master_key, "gnome-keyring", 1, Some(action_json), plaintext,
    ).expect("encrypt");
    let decrypted = decrypt_secret(
        &master_key, "gnome-keyring", 1, Some(action_json), &encrypted,
    ).expect("decrypt");

    assert_eq!(&decrypted[..], plaintext);
}
```

### AAD Binding Test

```rust
#[test]
fn test_aad_prevents_swapping() {
    let master_key = generate_master_key();

    let encrypted_a =
        encrypt_secret(&master_key, "secret-a", 1, None, b"value-a").expect("encrypt");

    // Try to decrypt with wrong secret_id - should fail
    let result = decrypt_secret(&master_key, "secret-b", 1, None, &encrypted_a);
    assert!(matches!(result, Err(CryptoError::DecryptionFailed)));

    // Try to decrypt with wrong version - should fail
    let result = decrypt_secret(&master_key, "secret-a", 2, None, &encrypted_a);
    assert!(matches!(result, Err(CryptoError::DecryptionFailed)));
}

#[test]
fn test_aad_prevents_action_substitution() {
    let master_key = generate_master_key();
    let action_a = r#"["ssh-add","/home/user/.ssh/id"]"#;
    let action_b = r#"["malicious-cmd"]"#;

    // Encrypt with ssh-add action
    let encrypted =
        encrypt_secret(&master_key, "secret-a", 1, Some(action_a), b"value").expect("encrypt");

    // Decrypt with different action - should fail
    let result = decrypt_secret(&master_key, "secret-a", 1, Some(action_b), &encrypted);
    assert!(matches!(result, Err(CryptoError::DecryptionFailed)));

    // Decrypt with no action - should also fail
    let result = decrypt_secret(&master_key, "secret-a", 1, None, &encrypted);
    assert!(matches!(result, Err(CryptoError::DecryptionFailed)));
}
```

### Fingerprint Consistency Test

```rust
#[test]
fn test_fingerprint_deterministic() {
    let sk = SecretKey::random(&mut OsRng);
    let pk = sk.public_key();

    let fp1 = fingerprint(&pk);
    let fp2 = fingerprint(&pk);

    assert_eq!(fp1, fp2);
    assert!(fp1.starts_with("sha256:"));
    assert_eq!(fp1.len(), 7 + 64); // "sha256:" + 64 hex chars
}
```

## Integration with YubiKey

The crypto module is designed to integrate cleanly with the YubiKey PIV module:

```rust
// Example usage with YubiKey (in vault module)
use crate::crypto::{encrypt_for_pubkey, decrypt_with_shared_secret, parse_ephemeral_pubkey};
use crate::piv::PivManager;

fn encrypt_master_key_for_device(
    master_key: &MasterKey,
    device_pubkey: &PublicKey,
) -> Result<EciesEncryptedData, Error> {
    // Pure crypto operation - no YubiKey needed for encryption
    encrypt_for_pubkey(master_key, device_pubkey)
        .map_err(Error::Crypto)
}

fn decrypt_master_key_with_yubikey(
    piv: &PivManager,
    yubikey: &mut YubiKey,
    pin: Option<&[u8]>,
    encrypted: &EciesEncryptedData,
) -> Result<MasterKey, Error> {
    // Parse ephemeral public key from encrypted data
    let ephemeral_pk = parse_ephemeral_pubkey(encrypted)
        .map_err(Error::Crypto)?;

    // YubiKey performs ECDH in hardware
    let shared_secret = piv.ecdh(yubikey, pin, &ephemeral_pk)
        .map_err(Error::Piv)?;

    // Derive key and decrypt
    decrypt_with_shared_secret(encrypted, &shared_secret)
        .map_err(Error::Crypto)
}
```

## Serialization Format

All base64 encoding uses the standard alphabet with padding (`+`, `/`, `=`). This matches the `base64::STANDARD` engine.

### EciesEncryptedData JSON Example

```json
{
  "ephemeral_pubkey": "BDmB7k+bQpvCq2E8uK3J5KxN...(base64, 88 chars for 65 bytes)...",
  "nonce": "dGhpcyBpcyAxMg==",
  "ciphertext": "ZW5jcnlwdGVkX21hc3Rlcl9rZXlfZGF0YS4uLg=="
}
```

### EncryptedSecret JSON Example

```json
{
  "nonce": "dW5pcXVlbm9uY2Ux",
  "ciphertext": "c2VjcmV0X2RhdGFfZW5jcnlwdGVk"
}
```

## Performance Characteristics

| Operation | Approximate Time | Notes |
|-----------|------------------|-------|
| `generate_master_key` | ~1 μs | System RNG read |
| `encrypt_for_pubkey` | ~500 μs | ECDH + HKDF + AES-GCM |
| `decrypt_with_shared_secret` | ~50 μs | HKDF + AES-GCM (ECDH done externally) |
| `encrypt_secret` | ~10 μs | AES-GCM only |
| `decrypt_secret` | ~10 μs | AES-GCM only |
| `fingerprint` | ~5 μs | SHA-256 of 65 bytes |

Note: YubiKey ECDH operation (not in this module) takes ~100-200ms due to hardware communication.
