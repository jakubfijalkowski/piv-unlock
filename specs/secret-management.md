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
│   AAD = secret_id + version + action_json (prevents swapping/replay)    │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### Encryption Algorithms

See `crypto-module.md` for detailed algorithm specifications. Summary:
- **Master Key Layer**: ECIES with NIST P-256, HKDF-SHA256, AES-256-GCM
- **Secrets Layer**: AES-256-GCM with AAD binding (secret_id + version + action)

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

  "devices": [
    {
      "serial": 12345678,
      "name": "Primary YubiKey",
      "enrolled_at": "2026-01-18T12:00:00+00:00",
      "public_key_fingerprint": "sha256:abc123def456...",
      "encrypted_master_key": {
        "ephemeral_pubkey": "AjmB7k...base64...",
        "nonce": "dGhpcyBpcyAxMg==",
        "ciphertext": "ZW5jcnlwdGVkX21r..."
      }
    },
    {
      "serial": 87654321,
      "name": "Backup YubiKey",
      "enrolled_at": "2026-01-18T12:30:00+00:00",
      "public_key_fingerprint": "sha256:789abc012def...",
      "encrypted_master_key": {
        "ephemeral_pubkey": "A4nC8l...base64...",
        "nonce": "YW5vdGhlcjEyYnl0",
        "ciphertext": "ZGlmZmVyZW50X21r..."
      }
    }
  ],

  "secrets": {
    "gnome-keyring": {
      "description": "GNOME Keyring login password",
      "created_at": "2026-01-18T12:00:00Z",
      "modified_at": "2026-01-18T12:00:00Z",
      "version": 1,
      "nonce": "dW5pcXVlbm9uY2Ux",
      "ciphertext": "c2VjcmV0X2RhdGFfaGVyZQ==",
      "action": ["gnome-keyring-daemon", "--unlock"],
      "action_order": 10
    },
    "ssh/id_ed25519": {
      "description": "SSH key passphrase",
      "created_at": "2026-01-18T13:00:00Z",
      "modified_at": "2026-01-18T15:00:00Z",
      "version": 3,
      "nonce": "dW5pcXVlbm9uY2Uy",
      "ciphertext": "c3NoX3Bhc3NwaHJhc2U=",
      "action": ["ssh-add", "/home/user/.ssh/id_ed25519"],
      "action_order": 20
    },
    "backup-encryption": {
      "description": "Backup encryption passphrase",
      "created_at": "2026-01-18T14:00:00Z",
      "modified_at": "2026-01-18T14:00:00Z",
      "version": 1,
      "nonce": "dW5pcXVlbm9uY2Uz",
      "ciphertext": "YmFja3VwX3Bhc3NwaHJhc2U="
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
- `devices`: Map of enrolled devices, keyed by YubiKey serial number (stored as u32 in JSON, corresponds to `Serial` type from yubikey crate via `u32::from(serial)`)
- `secrets`: Map of encrypted secrets, keyed by secret ID

**Device entry:**
- Key: YubiKey serial number as u32 (e.g., `12345678`)
- `name`: User-friendly name
- `enrolled_at`: Enrollment timestamp
- `public_key_fingerprint`: SHA-256 of public key (for integrity verification)
- `encrypted_master_key.ephemeral_pubkey`: Uncompressed P-256 point, 65 bytes (base64)
- `encrypted_master_key.nonce`: 12-byte AES-GCM nonce (base64)
- `encrypted_master_key.ciphertext`: Encrypted master key + auth tag (base64)

**Secret entry:**
- `description`: Human-readable description
- `created_at`: When secret was first added
- `modified_at`: Last modification timestamp
- `version`: Incremented on each modification (used in AAD)
- `nonce`: 12-byte AES-GCM nonce (base64)
- `ciphertext`: Encrypted secret + auth tag (base64)
- `action`: Optional command array to execute during `unlock` (e.g., `["ssh-add", "/path/to/key"]`)
- `action_order`: Optional explicit ordering key for action execution (lower runs first)

### File Permissions

| Path | Mode | Rationale |
|------|------|-----------|
| `~/.local/share/piv-keyring-unlock/` | 0700 | User-only directory access |
| `vault.json` | 0600 | Contains encrypted secrets |

### Atomic Write Semantics

The `Vault::save()` and `Vault::save_to()` methods use write-fsync-rename to prevent vault corruption on crash or power loss:

1. Serialize vault to JSON with `serde_json::to_string_pretty()`
2. Write to a temporary file in the same directory (`vault.json.tmp`)
3. Call `fsync()` on the temporary file to ensure data reaches disk
4. Atomic `rename()` from `vault.json.tmp` to `vault.json`

This guarantees that `vault.json` is always either the old complete vault or the new complete vault — never a partial write. The rename is atomic on POSIX filesystems (ext4, btrfs, xfs) when source and destination are on the same filesystem.

### DateTime Serialization

All `DateTime<Utc>` fields are serialized using chrono's `to_rfc3339()` method, which produces RFC 3339 format (e.g., `"2026-01-18T12:00:00.000000000+00:00"`). Both forms (with and without fractional seconds) are accepted when reading.

## CLI Commands

### `piv-keyring-unlock init`

Initialize a new vault with the first YubiKey.

**Fail-fast behavior:**
- If a vault already exists at the default path: error immediately with `VaultError::AlreadyExists`
- If no YubiKey is connected: error immediately with `PivError::NoDeviceFound`

**Required flags:**
- `--pin-policy <POLICY>` - PIN policy for generated key (`never`, `once`, `always`). **Mandatory.**
- `--touch-policy <POLICY>` - Touch policy for generated key (`never`, `always`, `cached`). **Mandatory.**

The `default` policy value is **not accepted**. Users must make an explicit choice.

```
$ piv-keyring-unlock init --pin-policy once --touch-policy never

No vault found. Creating new vault...

Found 1 connected YubiKey:
  [1] Serial: 12345678, Slot R1: Empty

Select YubiKey [1]: 1

Slot R1 is empty. Generate new key? [Y/n]: y

Management key (hex): ████████████████████████████████████████████████

Generating ECC P-256 key in slot R1 (PIN: once, Touch: never)...
Key generated successfully.

Enter a name for this YubiKey: Primary YubiKey

Generating master key...
Encrypting master key for YubiKey...

Vault created successfully at ~/.local/share/piv-keyring-unlock/vault.json
```

The management key is collected via interactive stdin prompt with hidden input (not echoed). Empty input is not accepted.

### `piv-keyring-unlock secret add <ID> [OPTIONS] [-- <ACTION_CMD>...]`

Add or update a secret. The secret value is read from stdin. An optional action command can be specified after `--`.

**Arguments:**
- `<ID>` - Secret identifier (e.g., `gnome-keyring`, `ssh/id_ed25519`)

**Options:**
- `--description <TEXT>` - Human-readable description (optional)
- `--action-order <N>` - Execution order for action (optional, lower runs first)

**Trailing arguments (after `--`):**
- `<ACTION_CMD>...` - Command and arguments to execute during `unlock`. If not provided, the secret has no action (stored for manual retrieval via `secret get` only).

**Secret value input:**
- If stdin is a TTY: prompt interactively with hidden input (echo disabled), then prompt a second time for confirmation
- If stdin is piped: read all bytes until EOF silently (no prompt)

```
$ piv-keyring-unlock secret add gnome-keyring --description "GNOME Keyring login password" --action-order 10 -- gnome-keyring-daemon --unlock

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)
PIN Policy: Once

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Secret value: ████████████████
Confirm secret value: ████████████████

Secret "gnome-keyring" added successfully.
```

Piped input example:

```
$ echo -n "my-password" | piv-keyring-unlock secret add gnome-keyring --description "GNOME Keyring login password" -- gnome-keyring-daemon --unlock

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Secret "gnome-keyring" added successfully.
```

If a secret with the same ID already exists, its version is incremented and the value is re-encrypted.

**To change a secret's action:** remove the secret with `secret remove`, then re-add it with the new action. There is no `set-action` command.

### `piv-keyring-unlock secret get <ID>`

Retrieve and display a secret value. The raw secret bytes are written to stdout.

**Arguments:**
- `<ID>` - Secret identifier

```
$ piv-keyring-unlock secret get gnome-keyring

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

my-secret-password
```

The output is the raw secret value followed by a newline. This supports piping to other commands:

```
$ piv-keyring-unlock secret get gnome-keyring | some-command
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

### `piv-keyring-unlock secret remove <ID>`

Remove a secret.

```
$ piv-keyring-unlock secret remove ssh/id_ed25519

Remove secret "ssh/id_ed25519"? [y/N]: y

Secret removed.
```

### `piv-keyring-unlock secret show <ID>`

Show secret details including its action (without decrypting the secret value).

```
$ piv-keyring-unlock secret show gnome-keyring

Secret: gnome-keyring
  Description: GNOME Keyring login password
  Created: 2026-01-18 12:00:00 UTC
  Modified: 2026-01-18 12:00:00 UTC
  Version: 1
  Action: gnome-keyring-daemon --unlock
  Order: 10
```

For secrets without an action:

```
$ piv-keyring-unlock secret show backup-encryption

Secret: backup-encryption
  Description: Backup encryption passphrase
  Created: 2026-01-18 14:00:00 UTC
  Modified: 2026-01-18 14:00:00 UTC
  Version: 1
  Action: (none)
```

### `piv-keyring-unlock device add`

Enroll a new YubiKey.

**Required flags:**
- `--pin-policy <POLICY>` - PIN policy for generated key (`never`, `once`, `always`). **Mandatory.**
- `--touch-policy <POLICY>` - Touch policy for generated key (`never`, `always`, `cached`). **Mandatory.**

The `default` policy value is **not accepted**. Users must make an explicit choice.

```
$ piv-keyring-unlock device add --pin-policy once --touch-policy never

Insert enrolled YubiKey to unlock vault.
Found: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Now insert the NEW YubiKey to enroll...
Found: Serial 87654321, Slot R1: Empty

Generate new key in slot R1? [Y/n]: y

Management key (hex): ████████████████████████████████████████████████

Generating ECC P-256 key (PIN: once, Touch: never)...
Enter a name for this YubiKey: Backup YubiKey

Encrypting master key for new YubiKey...
Done! YubiKey "Backup YubiKey" (87654321) enrolled.
```

The management key is collected via interactive stdin prompt with hidden input. Empty input is not accepted.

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

WARNING: The key in slot R1 on the YubiKey itself was NOT deleted.
WARNING: If this device was compromised, you should rotate the master key:
           piv-keyring-unlock rotate-master-key
         Without rotation, anyone with this YubiKey and an old vault backup
         can still decrypt your secrets.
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

### `piv-keyring-unlock unlock`

Execute all configured actions by decrypting their secrets.

**Options:**
- `--dry-run` - Show what would be executed without actually running anything

```
$ piv-keyring-unlock unlock

Found: Primary YubiKey (12345678)
PIN Policy: Once

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Decrypting master key...
Executing 2 configured actions:

  [1/2] gnome-keyring (gnome-keyring-daemon --unlock)
        ✓ Command completed (exit 0)

  [2/2] ssh/id_ed25519 (ssh-add /home/user/.ssh/id_ed25519)
        ✓ Command completed (exit 0)

Unlock complete: 2 succeeded, 0 failed
```

**Dry-run mode:**

```
$ piv-keyring-unlock unlock --dry-run

Dry run - the following actions would be executed:

  [1/2] gnome-keyring
        Action: gnome-keyring-daemon --unlock

  [2/2] ssh/id_ed25519
        Action: ssh-add /home/user/.ssh/id_ed25519

  [skip] backup-encryption
         No action configured

2 actions would be executed, 1 secret has no action
```

**Error handling**: Failures are logged but do not stop execution of remaining actions (silent failure + log pattern).

### `piv-keyring-unlock unlock <ID>`

Execute the action for a single secret by decrypting it.

**Arguments:**
- `<ID>` - Secret identifier

The secret must have an action configured. If it does not, the command errors.

```
$ piv-keyring-unlock unlock gnome-keyring

Found: Primary YubiKey (12345678)
PIN Policy: Once

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Decrypting secret "gnome-keyring"...
Executing: gnome-keyring-daemon --unlock
✓ Command completed (exit 0)
```

If the secret has no action:

```
$ piv-keyring-unlock unlock backup-encryption

Error: Secret "backup-encryption" has no action configured.
Use 'secret get' to retrieve the value, or add an action by re-adding the secret.
```

### Removed Commands

The following commands do **not** exist:

- **`unlock-keyring`** — There is no special-casing for GNOME Keyring or any other specific secret type. To unlock the GNOME Keyring, users add a secret with the action `gnome-keyring-daemon --unlock` and use `unlock` or `unlock <id>`.

- **`secret set-action`** — To change a secret's action, users must `secret remove` and then `secret add` with the new action. This is simpler and avoids the complexity of re-encryption with updated AAD in-place.

- **`piv status`**, **`piv test`**, **`piv change-pin`**, **`piv change-mgm-key`** — This is not a general-purpose YubiKey management tool. Users should use `ykman` for these operations.

## Library API

### Module: `vault`

```rust
use std::path::PathBuf;
use std::collections::HashMap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// Re-export crypto types used in vault
pub use crate::crypto::{MasterKey, SecretValue, EciesEncryptedData};

// Re-export Serial type from piv module (originally from yubikey crate)
pub use crate::piv::Serial;

/// Secret entry in vault (wraps crypto layer's encrypted data with metadata)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntry {
    /// Human-readable description
    pub description: String,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp
    pub modified_at: DateTime<Utc>,
    /// Version counter (incremented on each update, used in AAD)
    pub version: u32,
    /// AES-GCM nonce (base64)
    pub nonce: String,
    /// Ciphertext + auth tag (base64)
    pub ciphertext: String,
    /// Optional command to execute when this secret is unlocked.
    /// The first element is the program, remaining elements are arguments.
    /// Example: ["ssh-add", "/home/user/.ssh/id_ed25519"]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Vec<String>>,
    /// Explicit action ordering key (lower values execute first)
    ///
    /// Only relevant when `action` is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_order: Option<u32>,
}

/// Enrolled device information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// YubiKey serial number (u32, obtained via `u32::from(serial)`)
    pub serial: u32,
    /// User-friendly name
    pub name: String,
    /// Enrollment timestamp
    pub enrolled_at: DateTime<Utc>,
    /// SHA-256 fingerprint of public key (format: "sha256:hex...")
    pub public_key_fingerprint: String,
    /// Master key encrypted for this device (ECIES)
    pub encrypted_master_key: EciesEncryptedData,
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
    /// Enrolled devices (serial number stored as u32 inside each Device)
    pub devices: Vec<Device>,
    /// Encrypted secrets, keyed by secret ID.
    ///
    /// Execution order for actions is not derived from map iteration. See
    /// `action_order` in `SecretEntry` and the "Execution Order" section.
    pub secrets: HashMap<String, SecretEntry>,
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

    /// Check if a device is enrolled (by serial number as u32)
    pub fn has_device(&self, serial: u32) -> bool;

    /// Check if a secret exists
    pub fn has_secret(&self, id: &str) -> bool;

    /// Get list of device serials
    pub fn device_serials(&self) -> Vec<u32>;

    /// Get list of secret IDs
    pub fn secret_ids(&self) -> Vec<&str>;

    /// Get a device by serial number
    pub fn get_device(&self, serial: u32) -> Option<&Device>;

    /// Add or update a device (matched by serial field)
    pub fn set_device(&mut self, device: Device);

    /// Remove a device by serial number
    pub fn remove_device(&mut self, serial: u32) -> Option<Device>;
}
```

### Module: `crypto`

See `crypto-module.md` for the complete crypto module specification.

The vault module uses these crypto functions:

```rust
use crate::crypto::{
    // ECIES operations (master key encryption)
    encrypt_for_pubkey,
    decrypt_with_shared_secret,
    parse_ephemeral_pubkey,

    // Secret encryption (AES-256-GCM)
    encrypt_secret,
    decrypt_secret,

    // Utilities
    generate_master_key,
    fingerprint,

    // Types
    MasterKey,
    SecretValue,
    EciesEncryptedData,
    EncryptedSecret as CryptoEncryptedSecret,
    CryptoError,
};

/// Generate a random master key ID (8 hex characters)
pub fn generate_master_key_id() -> String {
    use rand::Rng;
    let bytes: [u8; 4] = rand::thread_rng().gen();
    hex::encode(bytes)
}
```

**Integration with YubiKey**: The crypto module accepts a pre-computed `SharedSecret` from YubiKey ECDH operations. This separation keeps YubiKey-specific code in the `piv` module while the `crypto` module handles key derivation and symmetric encryption.

## PIN Entry via Pinentry

PIN collection is **conditionally** delegated to the `pinentry` program based on the key's `PinPolicy`:

| PinPolicy | Behavior |
|-----------|----------|
| `Never` | No PIN prompt - ECDH proceeds without authentication |
| `Once` | PIN prompted once per session via pinentry |
| `Always` | PIN prompted before each ECDH operation via pinentry |

When PIN is required, pinentry provides:

- Secure PIN entry via GUI (pinentry-gtk, pinentry-qt) or curses fallback
- Integration with desktop environments
- Consistent UX with GPG/SSH agent

**Pinentry is used exclusively for PIN collection.** It is never used for secret values, management keys, or any other input.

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

/// Request PIN via pinentry (blocking)
pub fn get_pin(request: &PinRequest) -> Result<Zeroizing<String>, PinentryError>;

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

## Secret Value Input

Secret values are collected via stdin, **never via pinentry**.

### TTY Mode (Interactive)

When stdin is a TTY (terminal), the application prompts the user interactively with hidden input:

```
Secret value: ████████████████
Confirm secret value: ████████████████
```

Terminal echo is disabled during input (using `termios` or equivalent). The user types the secret, presses Enter, then confirms by typing it again. If the two inputs don't match, the user is prompted to retry.

The input is read as a UTF-8 string, trimmed of the trailing newline, and stored as bytes.

### Pipe Mode (Non-Interactive)

When stdin is not a TTY (piped or redirected), the application reads all bytes from stdin until EOF:

```
$ echo -n "my-password" | piv-keyring-unlock secret add my-secret
```

No prompt is displayed. No confirmation is requested. The raw bytes (up to EOF) are used as the secret value.

### Memory Safety

In both modes, the secret value is wrapped in `Zeroizing<Vec<u8>>` and securely erased from memory after encryption.

## Management Key Input

Management keys are collected via interactive stdin prompt with hidden input (echo disabled), **never via pinentry**.

```
Management key (hex): ████████████████████████████████████████████████
```

The user must provide a hex-encoded management key string. Empty input is **not accepted** — there is no "use factory default" shortcut.

The hex string is parsed based on its length to determine the algorithm:

| Hex Length | Key Length | Algorithm |
|------------|-----------|-----------|
| 32 chars | 16 bytes | AES-128 |
| 48 chars | 24 bytes | 3DES or AES-192 (disambiguated by firmware version) |
| 64 chars | 32 bytes | AES-256 |
| Other | Invalid | Error: re-prompt |

See `piv-management.md` for detailed management key handling.

## Security Considerations

### Memory Handling

All sensitive data uses `zeroize`. See `crypto-module.md` for details on secure memory handling.

```rust
use zeroize::{Zeroize, Zeroizing};

// Master key is automatically zeroized on drop
let master_key: MasterKey = decrypt_with_shared_secret(&encrypted, &shared_secret)?;

// Secret values are automatically zeroized on drop
let secret: SecretValue = decrypt_secret(&master_key, secret_id, version, &encrypted)?;
```

### AAD Construction

See `crypto-module.md` for AAD implementation details. The AAD binds each secret's ciphertext to its `secret_id`, `version`, and `action`, preventing:
1. Ciphertexts from being swapped between secrets
2. Old versions from being replayed after update
3. Action commands from being substituted without re-encryption

**Consequence:** Changing a secret's action requires removing and re-adding the secret (which re-encrypts with updated AAD).

### PIN Security

- **Conditional prompting**: PINs are only collected when the key's `PinPolicy` requires it (not `Never`)
- When required, PINs are collected via `pinentry` (secure input, not echoed)
- PINs are never stored or logged
- PINs are zeroized from memory immediately after YubiKey authentication
- PIN transmission to YubiKey occurs over PC/SC (local, not network)
- After 3 failed PIN attempts, YubiKey locks (hardware enforced)

### Input Separation

To prevent confusion and potential security issues, different types of sensitive input use different collection mechanisms:

| Input Type | Collection Method | Rationale |
|-----------|-------------------|-----------|
| YubiKey PIN | `pinentry` (GUI/curses) | Secure, consistent with GPG/SSH, supports retry with error messages |
| Secret value | stdin (TTY prompt or pipe) | Supports both interactive and scripted workflows |
| Management key | stdin (TTY prompt, hex) | Explicit hex input, no default fallback |

### Touch Notification

When a key requires physical touch (`TouchPolicy::Always` or `TouchPolicy::Cached`):
- A desktop notification is sent via notify-send before the ECDH operation
- Notification uses critical urgency to ensure visibility
- If notify-send is unavailable, operation proceeds without notification (graceful degradation)

See `piv-management.md` for the `notify` module specification.

### Threat Analysis

| Threat | Mitigation |
|--------|------------|
| **Vault file stolen** | Useless without physical YubiKey |
| **YubiKey stolen (with PIN)** | PIN required; 3 attempts then lock |
| **YubiKey stolen (no PIN)** | Physical possession grants access - use touch policy for additional protection |
| **Both stolen** | Attacker has 3 PIN guesses (if PIN enabled) |
| **Memory forensics** | All secrets zeroized after use |
| **Ciphertext swapping** | AAD includes secret ID |
| **Version rollback** | AAD includes version counter |
| **Action substitution** | AAD includes action command JSON |
| **Device impersonation** | Public key fingerprint verified |
| **Master key compromise** | Rotate master key, re-encrypt all |

### Device Selection Strategy

When multiple YubiKeys are enrolled and connected, the `unlock` command uses a **try-all** strategy:

1. Enumerate all connected YubiKeys via PC/SC
2. Filter to those enrolled in the vault (match by serial number)
3. Iterate enrolled+connected devices in enrollment order
4. For each device, attempt ECDH to decrypt the master key:
   - If PIN is required, prompt via pinentry
   - If touch is required, show notification
   - If decryption succeeds, use this device and stop iterating
   - If decryption fails (wrong PIN, touch timeout, hardware error), log the failure and try the next device
5. If no device succeeds, return an error listing all attempted devices and their failure reasons

This strategy provides transparent failover: if the primary YubiKey has a hardware issue, the backup automatically takes over without user intervention.

### Disaster Recovery

**If all enrolled YubiKeys are lost, secrets are irrecoverable.** The master key can only be decrypted by an enrolled YubiKey's private key, which never leaves the hardware. There is no recovery key, no passphrase backup, and no administrative override.

**Mitigation:** Enroll at least 2 YubiKeys and store the backup in a separate physical location.

### Backup Recommendations

1. Enroll at least 2 YubiKeys
2. Store backup YubiKey securely (different location)
3. Test backup YubiKey periodically
4. Back up `vault.json` (encrypted, safe to store)

## Error Handling

```rust
use crate::piv::Serial;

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
    DeviceNotFound(Serial),

    #[error("Secret '{0}' not found in vault")]
    SecretNotFound(String),

    #[error("No enrolled devices in vault")]
    NoDevices,

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

// CryptoError is defined in crypto-module.md
// PIN-related errors (WrongPin, PinLocked) are in PivError (see piv-management.md)
```

## Dependencies

Cryptographic dependencies are specified in `crypto-module.md`. Additional dependencies for vault and pinentry:

```toml
[dependencies]
# Serialization
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"

# Date/time
chrono = { version = "0.4", features = ["serde"] }

# Error handling
thiserror = "1.0"

# Encoding
hex = "0.4"

# Logging
log = "0.4"

# PATH lookup for external commands
which = "7"
```

See also:
- `crypto-module.md` for cryptographic dependencies (p256, aes-gcm, hkdf, sha2, rand, zeroize, base64)
- `piv-management.md` for YubiKey and notification dependencies (yubikey)

## Secret Actions

Secrets can have an **action** associated with them — a command that is executed when the secret is unlocked. The action is simply a command array (program + arguments). The decrypted secret value is written to the command's stdin.

### Action Model

The action is stored directly as a JSON array of strings on the `SecretEntry`:

```rust
/// Secret entry fields related to actions:
pub struct SecretEntry {
    // ... other fields ...

    /// Optional command to execute when this secret is unlocked.
    /// First element is the program, remaining elements are arguments.
    /// Example: vec!["ssh-add".into(), "/home/user/.ssh/id_ed25519".into()]
    pub action: Option<Vec<String>>,

    /// Explicit action ordering key (lower values execute first)
    pub action_order: Option<u32>,
}
```

There is no tagged-union action type enum. All actions are command executions — the decrypted secret is written to the command's stdin, then stdin is closed (EOF). If a user wants to unlock a GNOME Keyring, they use `gnome-keyring-daemon --unlock` as the command.

### Vault Schema Examples

**Secret with action:**
```json
{
  "gnome-keyring": {
    "description": "GNOME Keyring login password",
    "created_at": "2026-01-18T12:00:00Z",
    "modified_at": "2026-01-18T12:00:00Z",
    "version": 1,
    "nonce": "dW5pcXVlbm9uY2Ux",
    "ciphertext": "c2VjcmV0X2RhdGFfaGVyZQ==",
    "action": ["gnome-keyring-daemon", "--unlock"],
    "action_order": 10
  }
}
```

**Secret without action (for manual retrieval only):**
```json
{
  "backup-encryption": {
    "description": "Backup encryption passphrase",
    "created_at": "2026-01-18T14:00:00Z",
    "modified_at": "2026-01-18T14:00:00Z",
    "version": 1,
    "nonce": "dW5pcXVlbm9uY2Uz",
    "ciphertext": "YmFja3VwX3Bhc3NwaHJhc2U="
  }
}
```

### Command Execution

When an action is executed, the application:

1. Spawns the command as a child process (no shell interpretation, direct `execve()`)
2. Writes the decrypted secret to the command's stdin, followed by a newline
3. Closes stdin (sends EOF)
4. Waits for the command to complete
5. Captures stderr for error reporting; stdout is discarded

```rust
/// Result of command execution
#[derive(Debug)]
pub struct CmdResult {
    /// Whether the command succeeded (exit code 0)
    pub success: bool,
    /// Exit code if available
    pub exit_code: Option<i32>,
    /// Stderr output (for error reporting)
    pub stderr: String,
}

/// Execute a command with the secret written to its stdin
pub fn run_command_with_secret(
    command: &[String],
    secret: &[u8],
) -> Result<CmdResult, std::io::Error>;
```

### Execution Order

Actions are executed in deterministic order using `action_order` from each `SecretEntry`:

1. Secrets with `action_order` are executed first, sorted ascending (`0, 1, 2, ...`)
2. Secrets without `action_order` are executed afterward
3. Ties are broken by `secret_id` lexicographic order
4. Each action is executed to completion before the next begins
5. Failures do not halt execution of remaining actions

### Library API

```rust
/// Action execution engine
pub struct ActionExecutor {
    /// Whether to actually execute or just simulate (dry-run)
    dry_run: bool,
}

/// Result of executing a single action
#[derive(Debug)]
pub struct ActionResult {
    /// Secret ID this action belongs to
    pub secret_id: String,
    /// Whether the action succeeded
    pub success: bool,
    /// Human-readable status message
    pub message: String,
}

/// Summary of all action executions
#[derive(Debug)]
pub struct UnlockSummary {
    /// Results for each executed action
    pub results: Vec<ActionResult>,
    /// Number of secrets skipped (no action configured)
    pub skipped: usize,
}

impl ActionExecutor {
    /// Create a new executor
    pub fn new(dry_run: bool) -> Self;

    /// Execute a single action with its decrypted secret (blocking)
    pub fn execute_action(
        &self,
        secret_id: &str,
        action: &[String],
        secret_value: &SecretValue,
    ) -> ActionResult;

    /// Execute all configured actions from the vault (blocking)
    ///
    /// Secrets are processed in deterministic order:
    /// 1. `action_order` ascending (if present)
    /// 2. `secret_id` lexicographic ascending (tie-breaker)
    ///
    /// Secrets with no `action_order` are processed after all ordered actions.
    /// Secrets without actions are skipped silently.
    /// Failures are logged but don't stop subsequent actions.
    pub fn execute_all(
        &self,
        vault: &Vault,
        master_key: &MasterKey,
    ) -> UnlockSummary;
}
```

### Security Considerations

**Secret Handling:**
- Decrypted secrets are passed to stdin, not command-line arguments (prevents `ps aux` exposure)
- Secrets are zeroized from memory immediately after being written to stdin
- The secret value is followed by a newline then EOF (stdin close)

**Command Execution:**
- Commands run with the same privileges as `piv-keyring-unlock`
- Stdout is discarded; stderr is captured for error reporting
- No shell interpretation - commands are executed directly via `execve()`
- Command arguments are passed as-is (no template substitution or shell expansion)

**Failure Isolation:**
- Each action runs independently
- One action's failure doesn't affect others
- All failures are logged for post-mortem analysis

**Dry-Run Safety:**
- `--dry-run` never decrypts secrets
- `--dry-run` never executes commands
- Shows exactly what would happen without side effects

### Error Types

```rust
#[derive(Debug, thiserror::Error)]
pub enum ActionError {
    #[error("No action configured for secret '{0}'")]
    NoAction(String),

    #[error("Command execution failed: {0}")]
    CommandFailed(String),

    #[error("Command not found: {0}")]
    CommandNotFound(String),

    #[error("Invalid action configuration: {0}")]
    InvalidConfig(String),
}
```

### Example Configurations

**Minimal: Just keyring unlock**
```json
{
  "secrets": {
    "keyring-password": {
      "description": "GNOME Keyring password",
      "action": ["gnome-keyring-daemon", "--unlock"]
    }
  }
}
```

**Full workstation setup**
```json
{
  "secrets": {
    "keyring-password": {
      "description": "GNOME Keyring login password",
      "action": ["gnome-keyring-daemon", "--unlock"],
      "action_order": 10
    },
    "ssh-work": {
      "description": "Work SSH key passphrase",
      "action": ["ssh-add", "/home/user/.ssh/id_work"],
      "action_order": 20
    },
    "ssh-personal": {
      "description": "Personal SSH key passphrase",
      "action": ["ssh-add", "/home/user/.ssh/id_personal"],
      "action_order": 20
    },
    "backup-encryption": {
      "description": "Backup encryption passphrase"
    }
  }
}
```

Note: The `backup-encryption` secret has no action — it's stored for manual retrieval via `secret get` but not auto-executed during `unlock`.

## Future Considerations

1. **Vault encryption at rest**: Optionally encrypt entire vault.json with a passphrase
2. **Secret metadata**: Tags, categories for organizing secrets
3. **Secret expiry**: Optional expiration dates with warnings
4. **Audit log**: Track access and modifications
5. **Parallel execution**: Optional `--parallel` flag for concurrent action execution
6. **Action conditions**: Only run action if certain conditions are met (e.g., process not running)
