# PIV Management Specification

## Overview

This specification describes the PIV (Personal Identity Verification) management functionality for the Gnome Keyring unlocker. The system uses YubiKey smartcards via the `yubikey` crate to securely store encryption keys that protect the keyring unlock secret.

## Goals

1. **Non-invasive**: Use retired PIV slots (R1-R20) to avoid interfering with existing PIV configurations
2. **Multi-device support**: Allow enrollment of multiple YubiKeys for redundancy/backup
3. **Simple UX**: Minimize user interaction while maintaining security
4. **Conditional PIN protection**: Only prompt for PIN when the key's policy requires it

## Architecture

### Slot Selection Strategy

YubiKey PIV provides 20 "retired" slots (R1-R20) intended for legacy key management. These slots are rarely used in practice, making them ideal for our purpose:

| Slot Range | Our Usage |
|------------|-----------|
| R1 | Primary slot for keyring unlock key |
| R2-R20 | Reserved for future use |

We use a single retired slot per YubiKey to store an ECC key used for encryption/decryption of the keyring secret.

### Key Algorithm

- **Algorithm**: ECC P-256 (NIST secp256r1) via `AlgorithmId::EccP256`
- **Key Agreement**: ECDH performed via `piv::decrypt_data()` with ephemeral public key
- **Rationale**: Fast, secure, and widely supported on YubiKey 4/5 series

### PIN and Touch Policies

Keys are generated with configurable access policies using types from the `yubikey` crate.

**PinPolicy** (from `yubikey::piv::PinPolicy`):
| Variant | Description |
|---------|-------------|
| `Never` | PIN not required for private key operations |
| `Once` | PIN required once per session |
| `Always` | PIN required before each operation |

**TouchPolicy** (from `yubikey::piv::TouchPolicy`):
| Variant | Description |
|---------|-------------|
| `Never` | Physical touch not required |
| `Always` | Touch required for each operation |
| `Cached` | Touch cached for 15 seconds (YubiKey 4.3+) |

The `Default` variant from the `yubikey` crate is **never used** by this application. Both `--pin-policy` and `--touch-policy` are mandatory CLI flags on `init` and `device add` commands. The user must always make an explicit choice.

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

This module does **not** expose any direct PIV CLI commands (no `piv status`, `piv test`, `piv change-pin`, `piv change-mgm-key`). This application is not a general-purpose YubiKey management tool. Users should use `ykman` for direct YubiKey administration tasks (status checks, PIN changes, management key changes, resets).

Device enrollment and management commands are documented in `secret-management.md` under the `device` subcommand group:
- `piv-keyring-unlock device add` - Enroll a new YubiKey
- `piv-keyring-unlock device list` - List enrolled devices
- `piv-keyring-unlock device remove <serial>` - Remove enrollment

### Key Generation Behavior

Key generation requires **management key authentication** (not PIN). The management key is a separate credential from the PIN used for administrative operations like key generation and certificate management.

When enrolling a device via `init` or `device add`:
- If slot R1 is empty: Offer to generate a new key
- If slot R1 has a key: Offer to use existing key OR generate new one (with warning)
- Never silently overwrite existing keys

**Management Key Handling:**
- Management key is **always explicitly provided** — there is no "use default" shortcut
- Management key is collected via interactive stdin prompt (hidden input, not echoed)
- The management key is never collected via pinentry (pinentry is reserved exclusively for PIN)

**Policy Selection:**
- `--pin-policy` and `--touch-policy` are **mandatory** flags on `init` and `device add`
- The `Default` policy variant is never used
- Policies are set at key generation time and cannot be changed afterward

## Library API

### Module: `piv`

This module wraps the `yubikey` crate, re-exporting its types where appropriate.

```rust
// Re-export types from yubikey crate
pub use yubikey::{
    YubiKey,
    Serial,
    MgmKey,
    MgmAlgorithmId,
    piv::{
        SlotId,
        RetiredSlotId,
        AlgorithmId,
        PinPolicy,
        TouchPolicy,
    },
};

use p256::PublicKey;
use p256::ecdh::SharedSecret;

/// Configuration for PIV operations
pub struct PivConfig {
    /// Slot to use for key storage (default: R1)
    pub slot: RetiredSlotId,
    /// Timeout in seconds for touch operations (default: 15)
    /// Can be overridden via `--touch-timeout` CLI flag.
    pub touch_timeout_secs: u64,
}

/// Information about a connected YubiKey
pub struct YubiKeyInfo {
    /// Device serial number
    pub serial: Serial,
    /// Whether the configured slot contains a key
    pub has_key_in_slot: bool,
    /// Public key if present (parsed from slot)
    pub public_key: Option<PublicKey>,
    /// Slot metadata if key is present
    pub slot_info: Option<SlotInfo>,
}

/// Metadata about a key in a slot
pub struct SlotInfo {
    /// Algorithm of the key
    pub algorithm: AlgorithmId,
    /// PIN policy configured for this key
    pub pin_policy: PinPolicy,
    /// Touch policy configured for this key
    pub touch_policy: TouchPolicy,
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
    pub fn open(&self, serial: Serial) -> Result<YubiKey, PivError>;

    /// Check if a specific YubiKey has a key in our slot
    /// Returns the public key and slot metadata if present
    pub fn check_slot(&self, yubikey: &mut YubiKey) -> Result<Option<(PublicKey, SlotInfo)>, PivError>;

    /// Generate a new ECC P-256 key in the configured slot
    ///
    /// Requires management key authentication (not PIN).
    /// The provided pin_policy and touch_policy are applied to the generated key.
    ///
    /// # Arguments
    /// * `yubikey` - Open YubiKey device
    /// * `mgm_key` - Management key for authentication
    /// * `pin_policy` - PIN policy to apply to the key (must not be Default)
    /// * `touch_policy` - Touch policy to apply to the key (must not be Default)
    ///
    /// # Returns
    /// The public key of the generated key pair
    pub fn generate_key(
        &self,
        yubikey: &mut YubiKey,
        mgm_key: &MgmKey,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<PublicKey, PivError>;

    /// Perform ECDH key agreement using YubiKey's private key
    ///
    /// Internally calls `piv::decrypt_data()` with the ephemeral public key.
    /// If a PIN is required by policy, callers should provide it in `pin`.
    ///
    /// This method does not manage user interaction concerns (notifications or prompts).
    /// If TouchPolicy requires touch, this call blocks until touch is completed.
    ///
    /// # Arguments
    /// * `yubikey` - Open YubiKey device
    /// * `pin` - User PIN for authentication (None when PIN is not required)
    /// * `ephemeral_pubkey` - Other party's public key for ECDH
    ///
    /// # Returns
    /// Shared secret for use with `crypto::decrypt_with_shared_secret()`
    pub fn ecdh(
        &self,
        yubikey: &mut YubiKey,
        pin: Option<&[u8]>,
        ephemeral_pubkey: &PublicKey,
    ) -> Result<SharedSecret, PivError>;

    /// Change PIN on a YubiKey
    pub fn change_pin(
        &self,
        yubikey: &mut YubiKey,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<(), PivError>;

    /// Change management key on a YubiKey
    pub fn change_mgm_key(
        &self,
        yubikey: &mut YubiKey,
        current_mgm_key: &MgmKey,
        new_mgm_key: &MgmKey,
    ) -> Result<(), PivError>;
}
```

Note: The `PivConfig` no longer includes `pin_policy` or `touch_policy` fields. These are passed directly to `generate_key()` since they are per-enrollment parameters that must always be explicitly specified.

Note: Device enrollment and secret management are handled by the `vault` and `crypto` modules. See `secret-management.md` for those APIs.

### Module: `notify`

Desktop notification support for touch prompts via notify-send.

```rust
/// Desktop notification for user interaction prompts
pub struct Notifier;

impl Notifier {
    /// Create a new notifier
    ///
    /// Checks if notify-send is available.
    pub fn new() -> Result<Self, NotifyError>;

    /// Send a touch notification
    ///
    /// Displays a desktop notification prompting the user to touch their YubiKey.
    /// The notification is marked as critical urgency and does not auto-dismiss.
    ///
    /// # Arguments
    /// * `device_name` - Optional YubiKey name for the notification body
    ///
    /// # Returns
    /// * Process ID of the notify-send process, or None on failure
    pub fn notify_touch_required(&self, device_name: Option<&str>) -> Option<u32>;
}

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("notify-send not found")]
    NotAvailable,

    #[error("Failed to send notification: {0}")]
    SendFailed(String),
}
```

**Notification Details:**

| Property | Value |
|----------|-------|
| App name | `piv-keyring-unlock` |
| Summary | `YubiKey Touch Required` |
| Body | `Touch your YubiKey to unlock secrets` (or with device name) |
| Icon | `security-high` |
| Urgency | Critical |
| Timeout | 0 (no auto-dismiss) |

**Usage Pattern:**

```rust
// Before ECDH when touch is required
let notifier = Notifier::new().ok();
if slot_info.touch_policy != TouchPolicy::Never {
    if let Some(ref n) = notifier {
        n.notify_touch_required(Some(&device.name));
    }
}

// Perform ECDH (blocks waiting for touch if required)
let shared_secret = piv_manager.ecdh(yubikey, pin, ephemeral_pk)?;
```

**Graceful Degradation:**

If notify-send is unavailable:
- Log a warning but continue operation
- The ECDH will still block waiting for touch
- User must know to touch without visual prompt

## Security Considerations

### PIN Handling

- **Conditional prompting**: PIN is only requested via `pinentry` if the key's `PinPolicy` requires it
  - `PinPolicy::Never` - No PIN prompt, ECDH proceeds without authentication
  - `PinPolicy::Once` - PIN prompted once per session
  - `PinPolicy::Always` - PIN prompted before each ECDH operation
- PINs are collected **exclusively** via `pinentry` program (supports GUI and curses modes)
- PINs are never stored on disk
- PINs are zeroized from memory after use (via `zeroize` crate)
- PIN retry counter is managed by YubiKey hardware (default: 3 attempts)

See `secret-management.md` for pinentry protocol details.

### Touch Notification

When a key requires physical touch (`TouchPolicy::Always` or `TouchPolicy::Cached`), a desktop notification is sent via notify-send before the operation:

- **Notification summary**: "YubiKey Touch Required"
- **Notification body**: "Touch your YubiKey to unlock secrets"
- **Urgency**: Critical (to ensure visibility)

This provides visual feedback even when running without a terminal.

See the `notify` module specification above for implementation details.

### Touch Timeout

When a key has `TouchPolicy::Always` or `TouchPolicy::Cached`, the ECDH operation blocks waiting for the user to physically touch the YubiKey. The application enforces an application-level timeout to avoid indefinite hangs:

| Setting | Value |
|---------|-------|
| Default timeout | 15 seconds |
| CLI override | `--touch-timeout <SECONDS>` |
| Minimum | 5 seconds |
| Maximum | 120 seconds |

The timeout is implemented by spawning the ECDH call on a separate thread and joining with a deadline. If the deadline expires, `PivError::TouchTimeout { timeout_secs }` is returned. The YubiKey session may need to be re-established after a timeout.

### Management Key Handling

- Management key is required for key generation (not PIN)
- Management key is **always explicitly provided** by the user — there is no "use factory default" option
- Management key is collected via interactive stdin prompt with hidden input (not echoed)
- Management key is **never** collected via pinentry (pinentry is reserved for PIN only)
- Management key is zeroized from memory after use
- Users should use `ykman` to change their management key if needed

**Management Key Input:**

The management key is collected via an interactive stdin prompt. The prompt reads a hex-encoded key string with terminal echo disabled:

```
Management key (hex): ████████████████████████████████████████████████
```

The input is not echoed. The hex string length is validated against the algorithm specified by the `--mgm-algorithm` CLI flag:

| Algorithm (from `--mgm-algorithm`) | Expected Hex Length | Key Length |
|-------------------------------------|---------------------|-----------|
| `tdes` | 48 chars | 24 bytes |
| `aes128` | 32 chars | 16 bytes |
| `aes192` | 48 chars | 24 bytes |
| `aes256` | 64 chars | 32 bytes |

There is **no automatic algorithm detection**. The user must specify the correct algorithm via `--mgm-algorithm`. This avoids ambiguity between 3DES and AES-192 (both 24-byte keys) and ensures correctness regardless of firmware version.

### Key Storage

- Private keys never leave the YubiKey
- Only public keys (fingerprints) are stored in the vault
- Master key is ECIES-encrypted separately for each enrolled device (see `crypto-module.md`)
- Secrets are encrypted with the master key using AES-256-GCM (see `crypto-module.md`)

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

    #[error("Multiple YubiKeys connected: {serials:?}")]
    MultipleDevices { serials: Vec<Serial> },

    #[error("YubiKey {0} not found")]
    DeviceNotFound(Serial),

    #[error("Wrong PIN ({attempts_remaining} attempts remaining)")]
    WrongPin { attempts_remaining: u8 },

    #[error("PIN is locked (too many failed attempts)")]
    PinLocked,

    #[error("Wrong management key")]
    WrongMgmKey,

    #[error("Management key is locked")]
    MgmKeyLocked,

    #[error("Slot {0:?} is empty")]
    SlotEmpty(RetiredSlotId),

    #[error("Slot {0:?} already has a key (use --force to overwrite)")]
    SlotOccupied(RetiredSlotId),

    #[error("Key mismatch: expected {expected}, found {found}")]
    KeyMismatch { expected: String, found: String },

    #[error("Unsupported algorithm in slot: {0:?}")]
    UnsupportedAlgorithm(AlgorithmId),

    #[error("ECDH operation failed")]
    EcdhFailed,

    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),

    #[error("Touch required - please touch the YubiKey")]
    TouchRequired,

    #[error("Operation timed out waiting for touch ({}s)", timeout_secs)]
    TouchTimeout { timeout_secs: u64 },

    #[error("YubiKey communication error: {0}")]
    DeviceError(String),

    #[error("PC/SC error: {0}")]
    PcscError(String),

    /// Wraps errors from the yubikey crate
    #[error("YubiKey error: {0}")]
    YubiKey(#[from] yubikey::Error),
}
```

## Dependencies

```toml
[dependencies]
# YubiKey PIV operations - git version required for AES management key support
yubikey = { git = "https://github.com/iqlusioninc/yubikey.rs", branch = "main" }
p256 = "0.13"             # NIST P-256 curve operations
sha2 = "0.10"             # SHA-256 for fingerprints
zeroize = "1.7"           # Secure memory cleanup
thiserror = "1.0"         # Error handling
```

**Note on yubikey crate version:** The git main branch is required because the released v0.8.0 only supports 3DES management keys. The unreleased version adds `MgmAlgorithmId` enum and multi-algorithm support (AES-128/192/256). Once a new version is released with these features, the dependency should be updated to the published crate.

See `crypto-module.md` for cryptographic dependencies and `secret-management.md` for serialization crates.

## YubiKey Initialization (Key Generation)

This section specifies the precise behavior of YubiKey initialization when generating a new key in slot R1. "Initialization" here refers to the process of creating a new ECC P-256 key pair on the YubiKey for use with this application.

### Management Key Requirement

Key generation on YubiKey PIV **requires management key authentication**. This is a mandatory step that must be performed before any key generation operation.

**Supported Management Key Algorithms:**

| Algorithm | Byte ID | Key Length | Firmware Support |
|-----------|---------|------------|------------------|
| 3DES (TDES) | `0x03` | 24 bytes | All versions |
| AES-128 | `0x08` | 16 bytes | 5.4.2+ |
| AES-192 | `0x0a` | 24 bytes | 5.4.2+ |
| AES-256 | `0x0c` | 32 bytes | 5.4.2+ |

### Management Key Validation

**Important**: This application **does not perform internal management key validation**. Validation is handled entirely by:

1. **The YubiKey device itself** - The hardware validates the management key through a challenge-response protocol
2. **The `yubikey` crate** - The `YubiKey::authenticate()` method sends APDU commands to the device and returns `Error::AuthenticationError` if validation fails

**Authentication Flow (handled by yubikey crate):**

```
┌─────────────┐                              ┌─────────────┐
│ Application │                              │   YubiKey   │
└──────┬──────┘                              └──────┬──────┘
       │                                            │
       │  1. GENERAL AUTHENTICATE APDU              │
       │    P1 = algorithm (0x03/0x08/0x0a/0x0c)    │
       │    P2 = 0x9B (management key slot)         │
       │    Data = [0x7C, 0x02, 0x80, 0x00]         │
       │───────────────────────────────────────────>│
       │                                            │
       │  2. Challenge response                     │
       │    [0x7C, len, 0x80, challenge_len, ...]   │
       │<───────────────────────────────────────────│
       │                                            │
       │  3. Decrypt challenge locally with         │
       │     provided management key, generate      │
       │     host challenge, encrypt it             │
       │                                            │
       │  4. GENERAL AUTHENTICATE APDU              │
       │    Data = [card_response, host_challenge]  │
       │───────────────────────────────────────────>│
       │                                            │
       │  5. Device validates card response,        │
       │     encrypts host challenge, returns       │
       │<───────────────────────────────────────────│
       │                                            │
       │  6. Verify host challenge response         │
       │     (constant-time comparison)             │
       │                                            │
       ▼                                            ▼
```

The `yubikey` crate performs this entire sequence. If validation fails at any step, `Error::AuthenticationError` is returned. The application **must not** attempt to pre-validate or cache validation state.

### Initialization Sequence

When initializing a YubiKey for use with this application (generating a key in slot R1):

```rust
// 1. Open the YubiKey device
let mut yubikey = YubiKey::open_by_serial(serial)?;

// 2. Collect management key from user via interactive stdin prompt
//    User MUST provide the key; there is no default fallback
let mgm_key = collect_mgm_key_from_stdin()?;

// 3. Authenticate with the YubiKey
//    This is where the device validates the management key
//    If wrong, Error::AuthenticationError is returned
yubikey.authenticate(mgm_key)?;

// 4. Generate key in slot R1
//    Authentication state from step 3 is required
//    pin_policy and touch_policy come from mandatory CLI flags
let public_key = yubikey::piv::generate(
    &mut yubikey,
    SlotId::Retired(RetiredSlotId::R1),
    AlgorithmId::EccP256,
    pin_policy,
    touch_policy,
)?;

// 5. Extract and return the public key for enrollment
```

**Critical Points:**

1. **authenticate() MUST be called** - Key generation will fail without prior authentication
2. **No internal key validation** - The `mgm_key` bytes are passed directly to `authenticate()`
3. **Device rejects wrong keys** - The YubiKey hardware performs cryptographic validation
4. **Error propagation** - Authentication errors from the crate are propagated as `PivError::WrongMgmKey`

### Management Key Collection

Management keys are collected via an interactive stdin prompt with hidden input:

```
Management key (hex):
```

The terminal echo is disabled during input. The user enters a hex-encoded management key string.

**Input Processing:**

| Algorithm (from `--mgm-algorithm`) | Expected Hex Length | Key Length |
|-------------------------------------|---------------------|-----------|
| `tdes` | 48 chars | 24 bytes |
| `aes128` | 32 chars | 16 bytes |
| `aes192` | 48 chars | 24 bytes |
| `aes256` | 64 chars | 32 bytes |
| Any | Other | Error: re-prompt |

Empty input is **not accepted** — the user must provide a management key.

The algorithm is determined exclusively by the `--mgm-algorithm` CLI flag. There is no firmware-version-based heuristic or automatic detection.

### Error Handling

| Error Condition | Source | Application Response |
|-----------------|--------|---------------------|
| Wrong management key | `yubikey::Error::AuthenticationError` | Map to `PivError::WrongMgmKey`, prompt to retry |
| Management key locked | `yubikey::Error::AuthenticationError` (after 3 failures) | Map to `PivError::MgmKeyLocked`, inform user device is locked |
| Invalid key format | Input parsing | Show format error, re-prompt |
| Slot already occupied | `yubikey::piv::generate()` | Map to `PivError::SlotOccupied`, require `--force` |
| Device communication error | PC/SC layer | Map to `PivError::DeviceError` |

**Management Key Lock Behavior:**

The YubiKey PIV applet locks the management key after **3 consecutive failed authentication attempts**. Once locked:
- The management key cannot be used until the device is reset
- A full PIV reset (via `ykman piv reset`) is required, which **destroys all PIV keys and data**
- This is a hardware security feature; the application cannot bypass it

### PIN-Protected Management Key Mode

This application **does not support** PIN-protected management key mode. Only explicitly-provided management keys (via stdin prompt) are accepted.

### No Automatic Algorithm Detection

The management key algorithm is **always** specified explicitly by the user via `--mgm-algorithm`. The application does **not** infer the algorithm from firmware version or key length. This avoids the ambiguity between 3DES and AES-192 (both 24-byte keys) and ensures that users with non-default management key algorithms on older firmware are fully supported.

### API Additions

The `PivManager` struct gains the following method for initialization:

```rust
impl PivManager {
    /// Initialize a YubiKey slot with a new ECC P-256 key
    ///
    /// This method:
    /// 1. Authenticates with the provided management key (device validates)
    /// 2. Generates a new key pair in the configured slot with specified policies
    /// 3. Returns the public key for enrollment
    ///
    /// # Arguments
    /// * `yubikey` - Open YubiKey device
    /// * `mgm_key` - Management key (not validated internally; device validates)
    /// * `pin_policy` - PIN policy to apply (must not be Default)
    /// * `touch_policy` - Touch policy to apply (must not be Default)
    ///
    /// # Errors
    /// * `PivError::WrongMgmKey` - Device rejected the management key
    /// * `PivError::MgmKeyLocked` - Management key locked after too many failures
    /// * `PivError::SlotOccupied` - Slot already has a key (check first or use force)
    /// * `PivError::KeyGenerationFailed` - Key generation failed on device
    pub fn initialize_slot(
        &self,
        yubikey: &mut YubiKey,
        mgm_key: &MgmKey,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<PublicKey, PivError>;

    /// Parse a hex-encoded management key string
    ///
    /// # Arguments
    /// * `hex_string` - Hex-encoded key (length must match algorithm)
    /// * `algorithm` - Management key algorithm (from `--mgm-algorithm` CLI flag)
    ///
    /// # Returns
    /// Parsed MgmKey with the specified algorithm
    pub fn parse_mgm_key(
        hex_string: &str,
        algorithm: MgmAlgorithmId,
    ) -> Result<MgmKey, PivError>;
}
```

### Security Properties

| Property | Guarantee |
|----------|-----------|
| Management key never stored | Collected via stdin, used once, zeroized |
| Validation on hardware | Application cannot bypass device authentication |
| Constant-time comparison | yubikey crate uses `subtle::ConstantTimeEq` for challenge verification |
| Lock after failures | Device locks management key after 3 wrong attempts |
| No algorithm downgrade | Key algorithm specified explicitly by user via `--mgm-algorithm` |

## Future Considerations

1. **Key rotation**: Re-encrypt secrets with new keys when YubiKey key is regenerated
2. **HSM support**: Extend to other PKCS#11 devices
3. **Additional slots**: Use multiple slots per YubiKey for different purposes
4. **Key attestation**: Verify keys were generated on-device using attestation certificates
