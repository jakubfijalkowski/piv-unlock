# PIV Management Specification

## Overview

This specification describes the PIV (Personal Identity Verification) management functionality for the Gnome Keyring unlocker. The system uses YubiKey smartcards via the `yubikey` crate to securely store encryption keys that protect the keyring unlock secret.

## Goals

1. **Non-invasive**: Use retired PIV slots (R1-R20) to avoid interfering with existing PIV configurations
2. **Multi-device support**: Allow enrollment of multiple YubiKeys for redundancy/backup
3. **Simple UX**: Minimize user interaction while maintaining security
4. **PIN protection**: Require PIN entry for cryptographic operations

## Architecture

### Slot Selection Strategy

YubiKey PIV provides 20 "retired" slots (R1-R20) intended for legacy key management. These slots are rarely used in practice, making them ideal for our purpose:

| Slot Range | Our Usage |
|------------|-----------|
| R1 | Primary slot for keyring unlock key |
| R2-R20 | Reserved for future use |

We use a single retired slot per YubiKey to store an ECC key used for encryption/decryption of the keyring secret.

### Key Algorithm

- **Algorithm**: ECDH with NIST P-256 (secp256r1)
- **Rationale**: Fast, secure, and widely supported on YubiKey 4/5 series

### Device Identification

Each YubiKey is identified by:
- **Serial number**: Unique hardware identifier
- **Public key fingerprint**: SHA-256 hash of the public key in the configured slot

This allows the system to:
1. Detect which enrolled YubiKeys are connected
2. Verify key integrity hasn't changed

## Data Model

All device and secret data is stored in a single vault file. See `secret-management.md` for the full vault specification.

Location: `~/.local/share/piv-keyring-unlock/vault.json`

Device entries in the vault contain:
- Serial number (as key)
- User-friendly name
- Public key fingerprint
- Enrollment timestamp
- Encrypted master key (ECIES-encrypted for this device's public key)

## CLI Commands

Device enrollment and management commands are documented in `secret-management.md` under the `device` subcommand group:
- `piv-keyring-unlock device add` - Enroll a new YubiKey
- `piv-keyring-unlock device list` - List enrolled devices
- `piv-keyring-unlock device remove <serial>` - Remove enrollment

The following PIV-specific commands provide hardware interaction:

### `piv-keyring-unlock piv status`

Show PIV status for all connected YubiKeys.

```
$ piv-keyring-unlock piv status

Connected YubiKeys:
  [1] Serial: 12345678 (Primary YubiKey)
      Slot R1: ECC P-256 key present
      Status: Enrolled ✓

  [2] Serial: 87654321
      Slot R1: Empty
      Status: Not enrolled
```

### `piv-keyring-unlock piv test`

Test decryption with a connected YubiKey.

```
$ piv-keyring-unlock piv test

Found enrolled YubiKey: Primary YubiKey (12345678)

[Pinentry dialog: "Enter PIN for YubiKey 12345678"]

Testing decryption... Success!
```

### `piv-keyring-unlock piv change-pin`

Change PIN on a YubiKey (convenience wrapper).

```
$ piv-keyring-unlock piv change-pin

Select YubiKey:
  [1] 12345678 (Primary YubiKey)

Selection [1]: 1

[Pinentry dialog: "Enter current PIN"]
[Pinentry dialog: "Enter new PIN" with confirmation]

PIN changed successfully.
```

Note: All PIN entry is handled via `pinentry` (GUI or curses) to support running as a systemd service.

### Key Generation Behavior

When enrolling a device via `device add`:
- If slot R1 is empty: Offer to generate a new key
- If slot R1 has a key: Offer to use existing key OR generate new one (with warning)
- Never silently overwrite existing keys

## Library API

### Module: `piv`

```rust
use yubikey::{YubiKey, Serial};
use yubikey::piv::{SlotId, RetiredSlotId};
use p256::PublicKey;

/// Configuration for PIV operations
pub struct PivConfig {
    pub slot: RetiredSlotId,
}

impl Default for PivConfig {
    fn default() -> Self {
        Self { slot: RetiredSlotId::R1 }
    }
}

/// Information about a connected YubiKey
pub struct YubiKeyInfo {
    pub serial: u32,
    pub has_key_in_slot: bool,
    pub public_key: Option<PublicKey>,
}

/// Manager for PIV operations
pub struct PivManager {
    config: PivConfig,
}

impl PivManager {
    /// Create a new PIV manager with default config
    pub fn new() -> Self;

    /// Create with custom config
    pub fn with_config(config: PivConfig) -> Self;

    /// List all connected YubiKeys with their status
    pub fn list_connected(&self) -> Result<Vec<YubiKeyInfo>, PivError>;

    /// Open a specific YubiKey by serial
    pub fn open(&self, serial: u32) -> Result<YubiKey, PivError>;

    /// Check if a specific YubiKey has a key in our slot
    pub fn check_slot(&self, yubikey: &mut YubiKey) -> Result<Option<PublicKey>, PivError>;

    /// Generate a new key in the configured slot
    /// Requires PIN authentication
    pub fn generate_key(
        &self,
        yubikey: &mut YubiKey,
        pin: &[u8],
    ) -> Result<PublicKey, PivError>;

    /// Perform ECDH key agreement using YubiKey
    /// Returns the shared secret (used internally by ECIES decryption)
    pub fn ecdh(
        &self,
        yubikey: &mut YubiKey,
        pin: &[u8],
        ephemeral_pubkey: &PublicKey,
    ) -> Result<SharedSecret, PivError>;

    /// Change PIN on a YubiKey
    pub fn change_pin(
        &self,
        yubikey: &mut YubiKey,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<(), PivError>;
}
```

Note: Device enrollment and secret management are handled by the `vault` and `crypto` modules. See `secret-management.md` for those APIs.

## Security Considerations

### PIN Handling

- PINs are collected via `pinentry` program (supports GUI and curses modes)
- PINs are never stored on disk
- PINs are zeroized from memory after use (use `zeroize` crate)
- PIN retry counter is managed by YubiKey hardware (default: 3 attempts)

See `secret-management.md` for pinentry protocol details.

### Key Storage

- Private keys never leave the YubiKey
- Only public keys (fingerprints) are stored in the vault
- Master key is encrypted separately for each enrolled device
- Secrets are encrypted with the master key using AES-256-GCM

### Threat Model

| Threat | Mitigation |
|--------|------------|
| Lost/stolen YubiKey | PIN required for decryption; PUK can reset after lockout |
| Compromised vault file | Contains only public key fingerprints and encrypted data |
| Memory dump | Sensitive data zeroized after use |
| Slot collision | Use rarely-used retired slots; warn before overwriting |

See `secret-management.md` for comprehensive threat analysis of the encryption model.

### Backup Recommendations

Users should:
1. Enroll at least 2 YubiKeys
2. Store backup YubiKey in a secure location
3. Test backup YubiKey periodically
4. Back up `vault.json` (encrypted, safe to store)

## Error Handling

### Error Types

```rust
#[derive(Debug, thiserror::Error)]
pub enum PivError {
    #[error("No YubiKey connected")]
    NoDeviceFound,

    #[error("Multiple YubiKeys connected: {0:?}")]
    MultipleDevices(Vec<u32>),

    #[error("YubiKey {0} not found")]
    DeviceNotFound(u32),

    #[error("Wrong PIN ({attempts_remaining} attempts remaining)")]
    WrongPin { attempts_remaining: u8 },

    #[error("PIN is locked (too many failed attempts)")]
    PinLocked,

    #[error("Slot {0:?} is empty")]
    SlotEmpty(RetiredSlotId),

    #[error("Slot {0:?} already has a key")]
    SlotOccupied(RetiredSlotId),

    #[error("Key mismatch: expected {expected}, found {found}")]
    KeyMismatch { expected: String, found: String },

    #[error("ECDH operation failed")]
    EcdhFailed,

    #[error("YubiKey communication error: {0}")]
    DeviceError(String),

    #[error("PC/SC error: {0}")]
    PcscError(String),
}
```

## Dependencies

```toml
[dependencies]
yubikey = "0.8"           # YubiKey PIV operations
p256 = "0.13"             # NIST P-256 curve operations
sha2 = "0.10"             # SHA-256 for fingerprints
zeroize = "1.7"           # Secure memory cleanup
thiserror = "1.0"         # Error handling
```

See `secret-management.md` for the full dependency list including cryptography and serialization crates.

## Future Considerations

1. **Touch policy**: Optionally require physical touch for operations
2. **Management key**: Support custom management keys (currently assumes default)
3. **Key rotation**: Re-encrypt secrets with new keys
4. **HSM support**: Extend to other PKCS#11 devices
5. **Additional slots**: Use multiple slots per YubiKey for different purposes
