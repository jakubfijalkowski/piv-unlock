# Secret Management Specification

## Overview

This specification describes how `piv-keyring-unlock` manages secrets using a two-stage encryption model. Secrets are encrypted with a master key, which is itself encrypted for each enrolled YubiKey. This allows adding/removing YubiKeys and modifying secrets independently.

## Goals

1. **Never store plaintext secrets**: All secrets encrypted at rest
2. **Hardware-bound decryption**: Only enrolled YubiKeys can decrypt the master key
3. **Efficient secret management**: Change secrets without re-encrypting for all YubiKeys
4. **Efficient device management**: Add/remove YubiKeys without re-encrypting all secrets
5. **Multi-secret support**: Store arbitrary named secrets (keyring password, SSH passphrases, etc.)
6. **Memory safety**: Zeroize sensitive data immediately after use

## Architecture

### Two-Stage Encryption Model

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         MASTER KEY LAYER                                │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│   Random AES-256 Master Key (generated once at vault creation)          │
│            │                                                            │
│            ├──► ECIES encrypt with YubiKey 12345678 ──► encrypted_mk_1  │
│            ├──► ECIES encrypt with YubiKey 87654321 ──► encrypted_mk_2  │
│            └──► ECIES encrypt with YubiKey NNNNNNNN ──► encrypted_mk_N  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         SECRETS LAYER                                   │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│   Master Key encrypts each secret with AES-256-GCM                      │
│       │                                                                 │
│       ├──► "gnome-keyring" (version 1) ──► ciphertext + tag             │
│       ├──► "ssh/id_ed25519" (version 3) ──► ciphertext + tag            │
│       └──► "my-custom-secret" (version 1) ──► ciphertext + tag          │
│                                                                         │
│   AAD = secret_id + version (prevents swapping/replay)                  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### Encryption Algorithms

| Layer | Component | Algorithm | Details |
|-------|-----------|-----------|---------|
| Master Key | Curve | NIST P-256 | secp256r1 |
| Master Key | Key Agreement | ECDH | Ephemeral-static Diffie-Hellman |
| Master Key | KDF | HKDF-SHA256 | RFC 5869 compliant |
| Master Key | Encryption | AES-256-GCM | Wraps the 32-byte master key |
| Secrets | Encryption | AES-256-GCM | 256-bit key, 96-bit nonce |
| Secrets | AAD | secret_id + version | Binds ciphertext to entry |

### Operation Efficiency

| Operation | What happens |
|-----------|--------------|
| Add YubiKey | Decrypt master key with existing YubiKey, encrypt for new YubiKey |
| Remove YubiKey | Delete device entry from vault |
| Add/modify secret | Decrypt master key, encrypt secret with AES-GCM |
| Delete secret | Remove secret entry from vault |
| Rotate master key | Decrypt all secrets, generate new master key, re-encrypt everything |

## Data Storage

### Vault File

Location: `~/.local/share/piv-keyring-unlock/vault.json`

```json
{
  "version": 1,
  "created_at": "2026-01-18T12:00:00Z",
  "modified_at": "2026-01-18T14:30:00Z",

  "master_key_id": "a1b2c3d4",

  "devices": {
    "12345678": {
      "name": "Primary YubiKey",
      "enrolled_at": "2026-01-18T12:00:00Z",
      "public_key_fingerprint": "sha256:abc123def456...",
      "encrypted_master_key": {
        "ephemeral_pubkey": "AjmB7k...base64...",
        "nonce": "dGhpcyBpcyAxMg==",
        "ciphertext": "ZW5jcnlwdGVkX21r..."
      }
    },
    "87654321": {
      "name": "Backup YubiKey",
      "enrolled_at": "2026-01-18T12:30:00Z",
      "public_key_fingerprint": "sha256:789abc012def...",
      "encrypted_master_key": {
        "ephemeral_pubkey": "A4nC8l...base64...",
        "nonce": "YW5vdGhlcjEyYnl0",
        "ciphertext": "ZGlmZmVyZW50X21r..."
      }
    }
  },

  "secrets": {
    "gnome-keyring": {
      "description": "GNOME Keyring login password",
      "created_at": "2026-01-18T12:00:00Z",
      "modified_at": "2026-01-18T12:00:00Z",
      "version": 1,
      "nonce": "dW5pcXVlbm9uY2Ux",
      "ciphertext": "c2VjcmV0X2RhdGFfaGVyZQ=="
    },
    "ssh/id_ed25519": {
      "description": "SSH key passphrase",
      "created_at": "2026-01-18T13:00:00Z",
      "modified_at": "2026-01-18T15:00:00Z",
      "version": 3,
      "nonce": "dW5pcXVlbm9uY2Uy",
      "ciphertext": "c3NoX3Bhc3NwaHJhc2U="
    }
  }
}
```

### Field Descriptions

**Top-level:**
- `version`: Vault format version (for future migrations)
- `created_at`: When vault was first created
- `modified_at`: Last modification timestamp
- `master_key_id`: Random identifier for current master key (changes on rotation)

**Device entry:**
- `name`: User-friendly name
- `enrolled_at`: Enrollment timestamp
- `public_key_fingerprint`: SHA-256 of public key (for integrity verification)
- `encrypted_master_key.ephemeral_pubkey`: Compressed P-256 point (base64)
- `encrypted_master_key.nonce`: 12-byte AES-GCM nonce (base64)
- `encrypted_master_key.ciphertext`: Encrypted master key + auth tag (base64)

**Secret entry:**
- `description`: Human-readable description
- `created_at`: When secret was first added
- `modified_at`: Last modification timestamp
- `version`: Incremented on each modification (used in AAD)
- `nonce`: 12-byte AES-GCM nonce (base64)
- `ciphertext`: Encrypted secret + auth tag (base64)

### File Permissions

| Path | Mode | Rationale |
|------|------|-----------|
| `~/.local/share/piv-keyring-unlock/` | 0700 | User-only directory access |
| `vault.json` | 0600 | Contains encrypted secrets |

## CLI Commands

### `piv-keyring-unlock init`

Initialize a new vault with the first YubiKey.

```
$ piv-keyring-unlock init

No vault found. Creating new vault...

Found 1 connected YubiKey:
  [1] Serial: 12345678, Slot R1: Empty

Select YubiKey [1]: 1

Slot R1 is empty. Generate new key? [Y/n]: y

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Generating ECC P-256 key in slot R1...
Key generated successfully.

Enter a name for this YubiKey: Primary YubiKey

Generating master key...
Encrypting master key for YubiKey...

Vault created successfully at ~/.local/share/piv-keyring-unlock/vault.json
```

Note: PIN entry is handled by `pinentry` (GUI dialog or curses), not stdin.

### `piv-keyring-unlock secret add <id>`

Add or update a secret.

```
$ piv-keyring-unlock secret add gnome-keyring

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Enter description []: GNOME Keyring login password

[Pinentry dialog: "Enter secret value for gnome-keyring" with confirmation]

Secret "gnome-keyring" added successfully.
```

### `piv-keyring-unlock secret get <id>`

Retrieve and display a secret.

```
$ piv-keyring-unlock secret get gnome-keyring

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Secret "gnome-keyring": ********

# Or with --show flag to reveal:
$ piv-keyring-unlock secret get gnome-keyring --show
Secret "gnome-keyring": mysecretpassword
```

### `piv-keyring-unlock secret list`

List all secrets (without decrypting).

```
$ piv-keyring-unlock secret list

Secrets in vault:
  ID                  Description                  Modified
  ─────────────────────────────────────────────────────────
  gnome-keyring       GNOME Keyring login password 2026-01-18
  ssh/id_ed25519      SSH key passphrase           2026-01-18
```

### `piv-keyring-unlock secret remove <id>`

Remove a secret.

```
$ piv-keyring-unlock secret remove ssh/id_ed25519

Remove secret "ssh/id_ed25519"? [y/N]: y

Secret removed.
```

### `piv-keyring-unlock device add`

Enroll a new YubiKey.

```
$ piv-keyring-unlock device add

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Now insert the NEW YubiKey to enroll...
Found: Serial 87654321, Slot R1: Empty

Generate new key in slot R1? [Y/n]: y

[Pinentry dialog: "Enter PIN for YubiKey 87654321"]

Generating ECC P-256 key...
Enter a name for this YubiKey: Backup YubiKey

Encrypting master key for new YubiKey...
Done! YubiKey "Backup YubiKey" (87654321) enrolled.
```

### `piv-keyring-unlock device list`

List enrolled devices.

```
$ piv-keyring-unlock device list

Enrolled YubiKeys:
  Serial      Name             Enrolled
  ──────────────────────────────────────
  12345678    Primary YubiKey  2026-01-18
  87654321    Backup YubiKey   2026-01-18
```

### `piv-keyring-unlock device remove <serial>`

Remove a YubiKey enrollment.

```
$ piv-keyring-unlock device remove 87654321

Remove YubiKey "Backup YubiKey" (87654321)? [y/N]: y

WARNING: Ensure you have another enrolled YubiKey before removing this one!
Continue? [y/N]: y

Device removed from vault.
Note: The key in slot R1 on the YubiKey itself was NOT deleted.
```

### `piv-keyring-unlock rotate-master-key`

Rotate the master key (re-encrypts everything).

```
$ piv-keyring-unlock rotate-master-key

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

This will:
  - Generate a new master key
  - Re-encrypt all 2 secrets
  - Re-encrypt master key for all 2 enrolled YubiKeys

Continue? [y/N]: y

Generating new master key...
Re-encrypting secrets:
  [1/2] gnome-keyring... done
  [2/2] ssh/id_ed25519... done

Re-encrypting master key for devices:
  [1/2] 12345678 (Primary YubiKey)... done
  [2/2] 87654321 (Backup YubiKey)...

  Insert YubiKey 87654321 or press Enter to skip:
  Skipped (will need to re-enroll later)

Master key rotated successfully.
WARNING: Device 87654321 was skipped and can no longer decrypt the vault.
         Re-enroll it with: piv-keyring-unlock device add
```

### `piv-keyring-unlock unlock-keyring`

Convenience command: decrypt gnome-keyring secret and unlock GNOME Keyring.

```
$ piv-keyring-unlock unlock-keyring

Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Decrypting keyring secret...
Unlocking GNOME Keyring...

Keyring unlocked successfully.
```

## Systemd Integration

The application is designed to run as a user systemd service, triggered at login.

### Service Unit

Location: `~/.config/systemd/user/piv-keyring-unlock.service`

```ini
[Unit]
Description=Unlock GNOME Keyring with PIV YubiKey
After=graphical-session.target
Wants=graphical-session.target

[Service]
Type=oneshot
ExecStart=/usr/bin/piv-keyring-unlock unlock-keyring
Environment=DISPLAY=%I
# Inherit WAYLAND_DISPLAY, DBUS_SESSION_BUS_ADDRESS from session
PassEnvironment=WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS

[Install]
WantedBy=graphical-session.target
```

### Activation

Enable the service to run at graphical login:

```
$ systemctl --user enable piv-keyring-unlock.service
$ systemctl --user start piv-keyring-unlock.service  # Test now
```

### Environment Requirements

For pinentry GUI to work under systemd, the service needs access to:
- `DISPLAY` or `WAYLAND_DISPLAY` - for GUI pinentry
- `DBUS_SESSION_BUS_ADDRESS` - for GNOME Keyring communication
- `GNOME_KEYRING_CONTROL` - for keyring socket (if set)

These are typically available after `graphical-session.target`.

## Library API

### Module: `vault`

```rust
use std::path::PathBuf;
use std::collections::HashMap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The master key (zeroized on drop)
pub type MasterKey = Zeroizing<[u8; 32]>;

/// A decrypted secret (zeroized on drop)
pub type SecretValue = Zeroizing<Vec<u8>>;

/// ECIES-encrypted data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedData {
    /// Ephemeral public key (compressed P-256, base64)
    pub ephemeral_pubkey: String,
    /// AES-GCM nonce (base64)
    pub nonce: String,
    /// Ciphertext + auth tag (base64)
    pub ciphertext: String,
}

/// AES-GCM encrypted data (for secrets)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSecret {
    /// Human-readable description
    pub description: String,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp
    pub modified_at: DateTime<Utc>,
    /// Version counter (incremented on each update)
    pub version: u32,
    /// AES-GCM nonce (base64)
    pub nonce: String,
    /// Ciphertext + auth tag (base64)
    pub ciphertext: String,
}

/// Enrolled device information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// User-friendly name
    pub name: String,
    /// Enrollment timestamp
    pub enrolled_at: DateTime<Utc>,
    /// SHA-256 fingerprint of public key
    pub public_key_fingerprint: String,
    /// Master key encrypted for this device
    pub encrypted_master_key: EncryptedData,
}

/// The vault structure (serialized to JSON)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vault {
    /// Format version
    pub version: u32,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp
    pub modified_at: DateTime<Utc>,
    /// Current master key identifier (changes on rotation)
    pub master_key_id: String,
    /// Enrolled devices, keyed by serial number
    pub devices: HashMap<String, Device>,
    /// Encrypted secrets, keyed by secret ID
    pub secrets: HashMap<String, EncryptedSecret>,
}

impl Vault {
    /// Current vault format version
    pub const VERSION: u32 = 1;

    /// Load vault from default path
    pub fn load() -> Result<Self, VaultError>;

    /// Load vault from specific path
    pub fn load_from(path: &Path) -> Result<Self, VaultError>;

    /// Save vault to default path
    pub fn save(&self) -> Result<(), VaultError>;

    /// Save vault to specific path
    pub fn save_to(&self, path: &Path) -> Result<(), VaultError>;

    /// Create a new empty vault
    pub fn new() -> Self;

    /// Check if a device is enrolled
    pub fn has_device(&self, serial: u32) -> bool;

    /// Check if a secret exists
    pub fn has_secret(&self, id: &str) -> bool;

    /// Get list of device serials
    pub fn device_serials(&self) -> Vec<u32>;

    /// Get list of secret IDs
    pub fn secret_ids(&self) -> Vec<&str>;
}
```

### Module: `crypto`

```rust
use p256::PublicKey;
use yubikey::YubiKey;

/// Encrypt the master key for a device using ECIES
pub fn encrypt_master_key(
    master_key: &MasterKey,
    recipient_pubkey: &PublicKey,
) -> Result<EncryptedData, CryptoError>;

/// Decrypt the master key using a YubiKey
pub fn decrypt_master_key(
    yubikey: &mut YubiKey,
    pin: &[u8],
    encrypted: &EncryptedData,
) -> Result<MasterKey, CryptoError>;

/// Encrypt a secret with the master key
/// AAD = secret_id + version (as bytes)
pub fn encrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    plaintext: &[u8],
) -> Result<(String, String), CryptoError>; // Returns (nonce, ciphertext)

/// Decrypt a secret with the master key
/// AAD = secret_id + version (as bytes)
pub fn decrypt_secret(
    master_key: &MasterKey,
    secret_id: &str,
    version: u32,
    nonce: &str,
    ciphertext: &str,
) -> Result<SecretValue, CryptoError>;

/// Generate a new random master key
pub fn generate_master_key() -> MasterKey;

/// Generate a random master key ID
pub fn generate_master_key_id() -> String;

/// Compute public key fingerprint
pub fn fingerprint(pubkey: &PublicKey) -> String;
```

### Module: `keyring`

```rust
/// Result of keyring unlock attempt
pub enum UnlockResult {
    Success,
    AlreadyUnlocked,
    WrongPassword,
    DaemonNotRunning,
    Error(String),
}

/// GNOME Keyring manager
pub struct KeyringManager;

impl KeyringManager {
    /// Check if the default keyring is locked
    pub fn is_locked() -> Result<bool, KeyringError>;

    /// Unlock the keyring with a password
    pub fn unlock(password: &[u8]) -> Result<UnlockResult, KeyringError>;

    /// Check if gnome-keyring-daemon is running
    pub fn daemon_running() -> bool;
}
```

## PIN Entry via Pinentry

Since `piv-keyring-unlock` runs as a systemd service without a TTY, PIN collection is delegated to the `pinentry` program (from GnuPG). This provides:

- Secure PIN entry via GUI (pinentry-gtk, pinentry-qt) or curses fallback
- Integration with desktop environments
- Consistent UX with GPG/SSH agent

### Pinentry Protocol

Communication uses the Assuan protocol over stdin/stdout:

```
< OK Pleased to meet you
> SETDESC Unlock PIV Keyring%0AYubiKey: Primary YubiKey (12345678)
< OK
> SETPROMPT PIN:
< OK
> GETPIN
< D 123456
< OK
> BYE
< OK closing connection
```

### Library API: `pinentry` module

```rust
use zeroize::Zeroizing;

/// PIN entry request configuration
pub struct PinRequest {
    /// Description shown to user
    pub description: String,
    /// Prompt label (e.g., "PIN:")
    pub prompt: String,
    /// Window title
    pub title: String,
    /// Error message (for retry after wrong PIN)
    pub error: Option<String>,
}

/// Request PIN via pinentry
pub async fn get_pin(request: &PinRequest) -> Result<Zeroizing<String>, PinentryError>;

/// Request secret value via pinentry (for adding secrets)
pub async fn get_secret(request: &PinRequest, confirm: bool) -> Result<Zeroizing<String>, PinentryError>;

#[derive(Debug, thiserror::Error)]
pub enum PinentryError {
    #[error("Pinentry not found. Install pinentry-gtk2, pinentry-gnome3, or pinentry-curses")]
    NotFound,

    #[error("User cancelled PIN entry")]
    Cancelled,

    #[error("Pinentry protocol error: {0}")]
    Protocol(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}
```

### Pinentry Selection

The program searches for pinentry in this order:
1. `$PINENTRY_PROGRAM` environment variable
2. `pinentry-gnome3` (GNOME integration)
3. `pinentry-gtk-2` (GTK fallback)
4. `pinentry-qt` (KDE/Qt)
5. `pinentry-curses` (terminal fallback)
6. `pinentry` (system default)

### Environment Variables

For GUI pinentry to work under systemd:
- `DISPLAY` must be set (for X11)
- `WAYLAND_DISPLAY` must be set (for Wayland)
- These are typically inherited from the user session

## Security Considerations

### Memory Handling

All sensitive data uses `zeroize`:

```rust
use zeroize::{Zeroize, Zeroizing};

// Master key is automatically zeroized on drop
let master_key: MasterKey = decrypt_master_key(...)?;

// Secret values are automatically zeroized on drop
let secret: SecretValue = decrypt_secret(...)?;
```

### AAD Construction

For each secret, the AAD is constructed as:

```rust
fn build_aad(secret_id: &str, version: u32) -> Vec<u8> {
    let mut aad = secret_id.as_bytes().to_vec();
    aad.extend_from_slice(&version.to_be_bytes());
    aad
}
```

This ensures:
1. Ciphertexts cannot be swapped between secrets
2. Old versions cannot be replayed after update

### PIN Security

- PINs are collected via `pinentry` (secure input, not echoed)
- PINs are never stored or logged
- PINs are zeroized from memory immediately after YubiKey authentication
- PIN transmission to YubiKey occurs over PC/SC (local, not network)
- After 3 failed PIN attempts, YubiKey locks (hardware enforced)

### Threat Analysis

| Threat | Mitigation |
|--------|------------|
| **Vault file stolen** | Useless without physical YubiKey |
| **YubiKey stolen** | PIN required; 3 attempts then lock |
| **Both stolen** | Attacker has 3 PIN guesses |
| **Memory forensics** | All secrets zeroized after use |
| **Ciphertext swapping** | AAD includes secret ID |
| **Version rollback** | AAD includes version counter |
| **Device impersonation** | Public key fingerprint verified |
| **Master key compromise** | Rotate master key, re-encrypt all |

### Backup Recommendations

1. Enroll at least 2 YubiKeys
2. Store backup YubiKey securely (different location)
3. Test backup YubiKey periodically
4. Back up `vault.json` (encrypted, safe to store)

## Error Handling

```rust
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("Vault not found at {0}")]
    NotFound(PathBuf),

    #[error("Vault already exists at {0}")]
    AlreadyExists(PathBuf),

    #[error("Invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("Unsupported vault version {0} (expected {1})")]
    UnsupportedVersion(u32, u32),

    #[error("Device {0} not found in vault")]
    DeviceNotFound(u32),

    #[error("Secret '{0}' not found in vault")]
    SecretNotFound(String),

    #[error("No enrolled devices in vault")]
    NoDevices,

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("Decryption failed (wrong key or corrupted data)")]
    DecryptionFailed,

    #[error("Invalid public key")]
    InvalidPublicKey,

    #[error("Invalid ciphertext format")]
    InvalidCiphertext,

    #[error("Wrong PIN ({attempts_remaining} attempts remaining)")]
    WrongPin { attempts_remaining: u8 },

    #[error("PIN is locked")]
    PinLocked,

    #[error("YubiKey error: {0}")]
    YubiKey(String),
}
```

## Dependencies

```toml
[dependencies]
# Cryptography
p256 = { version = "0.13", features = ["ecdh"] }
aes-gcm = "0.10"
hkdf = "0.12"
sha2 = "0.10"
rand = "0.8"

# Security
zeroize = { version = "1.7", features = ["zeroize_derive"] }

# YubiKey
yubikey = "0.8"

# Serialization
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"

# Date/time
chrono = { version = "0.4", features = ["serde"] }

# Error handling
thiserror = "1.0"

# Encoding
base64 = "0.21"

# Async runtime (for pinentry communication)
tokio = { version = "1", features = ["process", "io-util"] }
```

## Future Considerations

1. **Vault encryption at rest**: Optionally encrypt entire vault.json with a passphrase
2. **Secret metadata**: Tags, categories for organizing secrets
3. **Secret expiry**: Optional expiration dates with warnings
4. **Audit log**: Track access and modifications
5. **Systemd integration**: Socket activation for PAM integration
6. **Secret sharing**: Shamir's secret sharing across multiple YubiKeys
