# Implementation Plan: piv-keyring-unlock

## Overview

This document outlines the implementation plan for `piv-keyring-unlock`, a tool that uses YubiKey PIV smartcards to securely unlock GNOME Keyring. The implementation follows a vertical slice approach, building complete features end-to-end.

## Architecture Summary

```
┌─────────────────────────────────────────────────────────────┐
│                         CLI Layer                            │
│  (clap-based commands: init, device, secret, unlock-keyring) │
└──────────────────────────┬──────────────────────────────────┘
                           │
┌──────────────────────────┴──────────────────────────────────┐
│                     Application Layer                        │
│  ┌─────────┐  ┌─────────┐  ┌──────────┐  ┌───────────────┐  │
│  │   piv   │  │  vault  │  │  crypto  │  │   pinentry    │  │
│  └─────────┘  └─────────┘  └──────────┘  └───────────────┘  │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │                      keyring                            │ │
│  └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

## Implementation Phases

---

## Phase 0: Project Foundation

### Task 0.1: Add Dependencies to Cargo.toml

- [ ] **Add all required dependencies:**
  ```toml
  [dependencies]
  # CLI
  clap = { version = "4", features = ["derive"] }

  # Cryptography
  p256 = { version = "0.13", features = ["ecdh"] }
  aes-gcm = "0.10"
  hkdf = "0.12"
  sha2 = "0.10"
  rand = "0.9"

  # YubiKey
  yubikey = "0.8"

  # Serialization
  serde = { version = "1.0", features = ["derive"] }
  serde_json = "1.0"
  chrono = { version = "0.4", features = ["serde"] }
  base64 = "0.22"

  # Security
  zeroize = { version = "1.8", features = ["derive"] }

  # Error handling
  thiserror = "2.0"
  anyhow = "1.0"

  # Async (for pinentry)
  tokio = { version = "1", features = ["process", "io-util", "rt"] }

  # Directories
  dirs = "6.0"

  [dev-dependencies]
  tempfile = "3"
  mockall = "0.14"
  ```

**Acceptance Criteria:**
- [ ] `cargo check` passes without errors
- [ ] All dependencies resolve correctly

---

### Task 0.2: Create Module Structure

- [ ] **Create the following module files:**
  - `src/lib.rs` - Library root, re-exports public API
  - `src/error.rs` - Unified error types
  - `src/piv.rs` - YubiKey PIV operations (trait + mock)
  - `src/vault.rs` - Vault file management
  - `src/crypto.rs` - ECIES and AES-GCM operations
  - `src/pinentry.rs` - Pinentry communication (trait + mock)
  - `src/keyring.rs` - GNOME Keyring integration (trait + mock)
  - `src/cli.rs` - CLI argument parsing with clap
  - `src/main.rs` - Entry point, CLI dispatch

**Acceptance Criteria:**
- [ ] `cargo check` passes with empty module stubs
- [ ] All modules are declared in `lib.rs`
- [ ] `main.rs` imports from the library crate

---

### Task 0.3: Define Error Types

- [ ] **Implement error types in `src/error.rs`:**

```rust
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault not found at {0}")]
    NotFound(PathBuf),
    #[error("vault already exists at {0}")]
    AlreadyExists(PathBuf),
    #[error("invalid vault format: {0}")]
    InvalidFormat(String),
    #[error("unsupported vault version {found}, expected {expected}")]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("device with serial {0} not found in vault")]
    DeviceNotFound(u32),
    #[error("secret '{0}' not found")]
    SecretNotFound(String),
    #[error("no devices enrolled in vault")]
    NoDevices,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid ciphertext")]
    InvalidCiphertext,
    #[error("wrong PIN, {attempts_remaining} attempts remaining")]
    WrongPin { attempts_remaining: u8 },
    #[error("PIN locked after too many failed attempts")]
    PinLocked,
    #[error("YubiKey error: {0}")]
    YubiKey(String),
}

#[derive(Debug, thiserror::Error)]
pub enum PivError {
    #[error("no YubiKey device found")]
    NoDeviceFound,
    #[error("multiple YubiKey devices found: {0:?}")]
    MultipleDevices(Vec<u32>),
    #[error("YubiKey with serial {0} not found")]
    DeviceNotFound(u32),
    #[error("wrong PIN, {attempts_remaining} attempts remaining")]
    WrongPin { attempts_remaining: u8 },
    #[error("PIN locked")]
    PinLocked,
    #[error("slot {0:?} is empty")]
    SlotEmpty(RetiredSlotId),
    #[error("slot {0:?} already has a key")]
    SlotOccupied(RetiredSlotId),
    #[error("key mismatch: expected {expected}, found {found}")]
    KeyMismatch { expected: String, found: String },
    #[error("ECDH operation failed")]
    EcdhFailed,
    #[error("device error: {0}")]
    DeviceError(String),
    #[error("PC/SC error: {0}")]
    PcscError(String),
}

#[derive(Debug, thiserror::Error)]
pub enum PinentryError {
    #[error("pinentry program not found")]
    NotFound,
    #[error("user cancelled PIN entry")]
    Cancelled,
    #[error("pinentry protocol error: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    #[error("keyring daemon not running")]
    DaemonNotRunning,
    #[error("unlock failed: {0}")]
    UnlockFailed(String),
    #[error("D-Bus error: {0}")]
    DBus(String),
}
```

**Acceptance Criteria:**
- [ ] All error types compile and derive Debug, Error
- [ ] Error messages are human-readable
- [ ] `From` implementations allow `?` operator usage
- [ ] Unit test: each error variant can be created and displayed

---

## Phase 1: Vault Initialization (`init` Command)

This phase implements the complete `piv-keyring-unlock init` flow.

### Task 1.1: Implement Vault Data Structures

- [ ] **Implement vault data structures in `src/vault.rs`:**

```rust
pub const VAULT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vault {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub master_key_id: String,
    pub devices: HashMap<String, DeviceEntry>,  // key = serial as string
    pub secrets: HashMap<String, SecretEntry>,  // key = secret_id
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub name: String,
    pub enrolled_at: DateTime<Utc>,
    pub public_key_fingerprint: String,  // hex-encoded SHA-256
    pub encrypted_master_key: EncryptedMasterKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedMasterKey {
    pub ephemeral_pubkey: String,  // base64-encoded compressed P-256 point
    pub nonce: String,             // base64-encoded 12-byte nonce
    pub ciphertext: String,        // base64-encoded ciphertext + tag
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntry {
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
    pub version: u32,
    pub nonce: String,      // base64-encoded 12-byte nonce
    pub ciphertext: String, // base64-encoded ciphertext + tag
}
```

**Acceptance Criteria:**
- [ ] All structs serialize/deserialize to JSON correctly
- [ ] Unit test: round-trip serialization preserves all fields
- [ ] Unit test: example vault JSON can be parsed
- [ ] DateTime fields use ISO 8601 format in JSON

---

### Task 1.2: Implement Vault File Operations

- [ ] **Implement vault file I/O in `src/vault.rs`:**

```rust
impl Vault {
    pub fn vault_path() -> PathBuf;  // ~/.local/share/piv-keyring-unlock/vault.json
    pub fn exists() -> bool;
    pub fn load() -> Result<Self, VaultError>;
    pub fn save(&self) -> Result<(), VaultError>;
    pub fn create_new(master_key_id: String) -> Self;
}
```

**Acceptance Criteria:**
- [ ] `vault_path()` returns correct XDG data directory path
- [ ] `exists()` correctly detects vault presence
- [ ] `load()` returns `VaultError::NotFound` when file missing
- [ ] `load()` returns `VaultError::UnsupportedVersion` for wrong version
- [ ] `save()` creates parent directories with mode 0700
- [ ] `save()` writes file with mode 0600
- [ ] Unit test: create, save, load round-trip
- [ ] Unit test: load non-existent file returns NotFound
- [ ] Unit test: load corrupted JSON returns InvalidFormat

---

### Task 1.3: Implement ECIES Encryption (Crypto Module)

- [ ] **Implement ECIES encryption in `src/crypto.rs`:**

```rust
/// ECIES encryption using P-256, HKDF-SHA256, AES-256-GCM
pub fn ecies_encrypt(
    recipient_pubkey: &p256::PublicKey,
    plaintext: &[u8],
) -> Result<EncryptedMasterKey, CryptoError>;

/// Derive shared secret from ECDH result using HKDF
fn derive_aes_key(shared_secret: &SharedSecret) -> [u8; 32];

/// Generate random master key
pub fn generate_master_key() -> Zeroizing<[u8; 32]>;

/// Generate random master key ID
pub fn generate_master_key_id() -> String;

/// Calculate SHA-256 fingerprint of public key (SEC1 compressed encoding)
pub fn pubkey_fingerprint(pubkey: &p256::PublicKey) -> String;
```

**Acceptance Criteria:**
- [ ] ECIES encryption produces valid EncryptedMasterKey struct
- [ ] Ephemeral key is randomly generated for each encryption
- [ ] Nonce is randomly generated (12 bytes)
- [ ] Fingerprint matches expected format (64 hex chars)
- [ ] Unit test: encrypt same plaintext twice produces different ciphertexts
- [ ] Unit test: fingerprint is deterministic for same key
- [ ] Unit test: master key is 32 bytes
- [ ] Unit test: master key ID is non-empty random string

---

### Task 1.4: Implement PIV Manager Trait and Mock

- [ ] **Define PIV manager trait in `src/piv.rs`:**

```rust
#[derive(Debug, Clone)]
pub struct YubiKeyInfo {
    pub serial: u32,
    pub has_key_in_slot: bool,
    pub public_key: Option<p256::PublicKey>,
}

#[derive(Debug, Clone, Copy)]
pub struct PivConfig {
    pub slot: RetiredSlotId,  // Default: R1
}

impl Default for PivConfig {
    fn default() -> Self {
        Self { slot: RetiredSlotId::R1 }
    }
}

#[cfg_attr(test, mockall::automock)]
pub trait PivManager: Send + Sync {
    fn list_connected(&self) -> Result<Vec<YubiKeyInfo>, PivError>;
    fn open(&self, serial: u32) -> Result<Box<dyn PivDevice>, PivError>;
}

#[cfg_attr(test, mockall::automock)]
pub trait PivDevice: Send + Sync {
    fn serial(&self) -> u32;
    fn check_slot(&self, config: &PivConfig) -> Result<Option<p256::PublicKey>, PivError>;
    fn generate_key(&self, config: &PivConfig, pin: &str) -> Result<p256::PublicKey, PivError>;
    fn ecdh(
        &self,
        config: &PivConfig,
        pin: &str,
        ephemeral_pubkey: &p256::PublicKey,
    ) -> Result<SharedSecret, PivError>;
}
```

**Acceptance Criteria:**
- [ ] Trait compiles and can be mocked with mockall
- [ ] Mock can simulate YubiKey with/without key in slot
- [ ] Mock can simulate PIN errors (wrong PIN, locked)
- [ ] Mock can simulate multiple devices
- [ ] Unit test: mock returns configured YubiKeyInfo list
- [ ] Unit test: mock open() returns device or DeviceNotFound

---

### Task 1.5: Implement Real PIV Manager (YubiKey Integration)

- [ ] **Implement real YubiKey communication in `src/piv.rs`:**

```rust
pub struct RealPivManager;

impl PivManager for RealPivManager {
    fn list_connected(&self) -> Result<Vec<YubiKeyInfo>, PivError>;
    fn open(&self, serial: u32) -> Result<Box<dyn PivDevice>, PivError>;
}

pub struct RealPivDevice {
    yubikey: yubikey::YubiKey,
}

impl PivDevice for RealPivDevice {
    // ... implementations using yubikey crate
}
```

**Acceptance Criteria:**
- [ ] `list_connected()` enumerates all connected YubiKeys via PC/SC
- [ ] `open()` connects to specific YubiKey by serial
- [ ] `check_slot()` reads public key from retired slot R1
- [ ] `generate_key()` generates P-256 key in slot (requires PIN)
- [ ] `ecdh()` performs ECDH key agreement (requires PIN)
- [ ] Handles PC/SC errors gracefully
- [ ] Handles YubiKey-specific errors (wrong PIN, locked)
- [ ] Integration test (skipped in CI): enumerate real YubiKey

---

### Task 1.6: Implement Pinentry Trait and Mock

- [ ] **Define pinentry trait in `src/pinentry.rs`:**

```rust
#[cfg_attr(test, mockall::automock)]
pub trait Pinentry: Send + Sync {
    fn get_pin(&self, prompt: &str, description: &str) -> Result<Zeroizing<String>, PinentryError>;
    fn get_secret(&self, prompt: &str, description: &str) -> Result<Zeroizing<String>, PinentryError>;
    fn confirm(&self, prompt: &str, description: &str) -> Result<bool, PinentryError>;
}
```

**Acceptance Criteria:**
- [ ] Trait compiles and can be mocked
- [ ] Mock can return configured PIN/secret
- [ ] Mock can simulate cancellation
- [ ] Unit test: mock returns expected PIN
- [ ] Unit test: mock simulates cancellation

---

### Task 1.7: Implement Real Pinentry (Assuan Protocol)

- [ ] **Implement real pinentry communication in `src/pinentry.rs`:**

```rust
pub struct RealPinentry {
    program: String,  // Path to pinentry binary
}

impl RealPinentry {
    pub fn new() -> Result<Self, PinentryError>;  // Auto-detect pinentry
    pub fn with_program(program: &str) -> Self;
}

impl Pinentry for RealPinentry {
    // Implement using Assuan protocol over stdin/stdout
}
```

**Acceptance Criteria:**
- [ ] Auto-detects pinentry-gnome3, pinentry-gtk-2, pinentry-qt, pinentry-curses
- [ ] Communicates using Assuan protocol (GETPIN, CONFIRM commands)
- [ ] Handles user cancellation (ERR 83886179)
- [ ] Properly escapes special characters in prompts
- [ ] Unit test: parse OK response
- [ ] Unit test: parse ERR response
- [ ] Unit test: parse D (data) response
- [ ] Integration test (skipped in CI): real pinentry dialog

---

### Task 1.8: Implement `init` CLI Command

- [ ] **Implement CLI structure in `src/cli.rs`:**

```rust
#[derive(Parser)]
#[command(name = "piv-keyring-unlock")]
#[command(about = "Unlock GNOME Keyring using YubiKey PIV")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Initialize a new vault with the first YubiKey
    Init {
        /// Name for this YubiKey device
        #[arg(short, long)]
        name: Option<String>,
    },
    // ... other commands added later
}
```

- [ ] **Implement `init` handler in `src/main.rs`:**

```rust
async fn cmd_init(name: Option<String>) -> Result<()> {
    // 1. Check vault doesn't exist
    // 2. List connected YubiKeys
    // 3. If multiple, ask user to select (or error)
    // 4. Check if slot has key, offer to use existing or generate new
    // 5. Get PIN via pinentry
    // 6. Generate master key
    // 7. Encrypt master key with ECIES using YubiKey public key
    // 8. Create and save vault
    // 9. Print success message with device info
}
```

**Acceptance Criteria:**
- [ ] `piv-keyring-unlock init` creates new vault
- [ ] Fails with clear error if vault already exists
- [ ] Fails with clear error if no YubiKey connected
- [ ] Fails with clear error if multiple YubiKeys (shows serials)
- [ ] Prompts for PIN via pinentry
- [ ] Handles wrong PIN with retry count
- [ ] Handles PIN locked state
- [ ] Generates key if slot empty
- [ ] Uses existing key if slot occupied (with user confirmation)
- [ ] Saves vault with correct permissions (dir 0700, file 0600)
- [ ] Unit test: init with mocked PIV and pinentry succeeds
- [ ] Unit test: init fails if vault exists
- [ ] Unit test: init fails with no device
- [ ] Unit test: init handles wrong PIN

---

## Phase 2: Device Management (`device` Commands)

### Task 2.1: Implement ECIES Decryption

- [ ] **Implement ECIES decryption in `src/crypto.rs`:**

```rust
/// ECIES decryption using ECDH shared secret
pub fn ecies_decrypt(
    encrypted: &EncryptedMasterKey,
    shared_secret: &SharedSecret,
) -> Result<Zeroizing<[u8; 32]>, CryptoError>;
```

**Acceptance Criteria:**
- [ ] Decrypts ciphertext encrypted with `ecies_encrypt`
- [ ] Returns CryptoError::DecryptionFailed for invalid ciphertext
- [ ] Returns CryptoError::InvalidCiphertext for malformed input
- [ ] Result is wrapped in Zeroizing for memory safety
- [ ] Unit test: encrypt then decrypt round-trip
- [ ] Unit test: decryption fails with wrong key
- [ ] Unit test: decryption fails with tampered ciphertext

---

### Task 2.2: Implement `device add` Command

- [ ] **Add command to CLI:**

```rust
#[derive(Subcommand)]
pub enum DeviceCommands {
    /// Enroll a new YubiKey device
    Add {
        #[arg(short, long)]
        name: Option<String>,
    },
    // ...
}
```

- [ ] **Implement handler:**
  1. Load existing vault (fail if not initialized)
  2. List connected YubiKeys
  3. Filter out already-enrolled devices
  4. If no new devices, show error
  5. Get PIN for existing enrolled device (to decrypt master key)
  6. Decrypt master key using existing device
  7. Get PIN for new device (to generate/access key)
  8. Get/generate public key from new device
  9. Encrypt master key for new device using ECIES
  10. Add device entry to vault
  11. Save vault

**Acceptance Criteria:**
- [ ] Adds new YubiKey to existing vault
- [ ] Fails if vault doesn't exist
- [ ] Fails if device already enrolled
- [ ] Requires PIN for both existing and new device
- [ ] Handles key generation if slot empty
- [ ] Uses existing key if slot occupied
- [ ] Updates vault modified_at timestamp
- [ ] Unit test: add second device with mocks
- [ ] Unit test: add fails if device already enrolled
- [ ] Unit test: add fails if no vault

---

### Task 2.3: Implement `device list` Command

- [ ] **Add command and handler:**

```rust
DeviceCommands::List => {
    // 1. Load vault
    // 2. List connected YubiKeys
    // 3. Print table showing:
    //    - Serial, Name, Enrolled date
    //    - Status: Connected/Disconnected
    //    - Public key fingerprint (truncated)
}
```

**Acceptance Criteria:**
- [ ] Lists all enrolled devices
- [ ] Shows connection status for each device
- [ ] Shows enrollment date
- [ ] Shows truncated fingerprint
- [ ] Fails gracefully if vault doesn't exist
- [ ] Unit test: list with mocked vault data

---

### Task 2.4: Implement `device remove` Command

- [ ] **Add command and handler:**

```rust
DeviceCommands::Remove {
    serial: u32,
}
```

Handler:
1. Load vault
2. Check device exists in vault
3. Check at least one other device will remain
4. Confirm removal via pinentry
5. Remove device entry
6. Save vault

**Acceptance Criteria:**
- [ ] Removes device from vault
- [ ] Fails if device not enrolled
- [ ] Fails if removing last device (prevents lockout)
- [ ] Requires confirmation
- [ ] Updates vault modified_at timestamp
- [ ] Unit test: remove device with mocks
- [ ] Unit test: remove fails for last device
- [ ] Unit test: remove fails for unknown serial

---

## Phase 3: Secret Management (`secret` Commands)

### Task 3.1: Implement AES-GCM Secret Encryption

- [ ] **Implement in `src/crypto.rs`:**

```rust
/// Encrypt secret with AES-256-GCM
pub fn encrypt_secret(
    master_key: &[u8; 32],
    secret_id: &str,
    version: u32,
    plaintext: &[u8],
) -> Result<(String, String), CryptoError>;  // Returns (nonce_b64, ciphertext_b64)

/// Build AAD from secret_id and version
fn build_aad(secret_id: &str, version: u32) -> Vec<u8>;
```

**Acceptance Criteria:**
- [ ] Encrypts with AES-256-GCM
- [ ] AAD includes secret_id and version
- [ ] Nonce is randomly generated (12 bytes)
- [ ] Output is base64 encoded
- [ ] Unit test: encryption produces valid base64 output
- [ ] Unit test: same plaintext produces different ciphertext (random nonce)

---

### Task 3.2: Implement AES-GCM Secret Decryption

- [ ] **Implement in `src/crypto.rs`:**

```rust
/// Decrypt secret with AES-256-GCM
pub fn decrypt_secret(
    master_key: &[u8; 32],
    secret_id: &str,
    version: u32,
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
```

**Acceptance Criteria:**
- [ ] Decrypts ciphertext encrypted with `encrypt_secret`
- [ ] Verifies AAD (fails if secret_id or version mismatch)
- [ ] Returns CryptoError::DecryptionFailed for invalid data
- [ ] Result is wrapped in Zeroizing
- [ ] Unit test: encrypt/decrypt round-trip
- [ ] Unit test: decryption fails with wrong secret_id (AAD mismatch)
- [ ] Unit test: decryption fails with wrong version (AAD mismatch)
- [ ] Unit test: decryption fails with tampered ciphertext

---

### Task 3.3: Implement Master Key Decryption Flow

- [ ] **Implement helper in `src/vault.rs` or new `src/operations.rs`:**

```rust
/// Decrypt master key using any connected enrolled device
pub async fn decrypt_master_key(
    vault: &Vault,
    piv: &dyn PivManager,
    pinentry: &dyn Pinentry,
    config: &PivConfig,
) -> Result<Zeroizing<[u8; 32]>, Error>;
```

Logic:
1. List connected YubiKeys
2. Find first one that's enrolled in vault
3. Get PIN via pinentry
4. Perform ECDH on YubiKey
5. Decrypt master key using ECIES

**Acceptance Criteria:**
- [ ] Decrypts master key using first available enrolled device
- [ ] Fails with NoDevices if no enrolled device connected
- [ ] Handles PIN errors with retry count
- [ ] Unit test: decrypt with mocked device succeeds
- [ ] Unit test: decrypt fails when no enrolled device connected
- [ ] Unit test: decrypt handles wrong PIN

---

### Task 3.4: Implement `secret add` Command

- [ ] **Add command:**

```rust
SecretCommands::Add {
    id: String,
    #[arg(short, long)]
    description: Option<String>,
}
```

Handler:
1. Load vault
2. Decrypt master key (requires YubiKey + PIN)
3. Get secret value via pinentry (getpin with secure input)
4. If secret exists: increment version, update modified_at
5. If new: create entry with version 1
6. Encrypt secret with AES-GCM
7. Save vault

**Acceptance Criteria:**
- [ ] Adds new secret to vault
- [ ] Updates existing secret (increments version)
- [ ] Requires YubiKey and PIN to decrypt master key
- [ ] Gets secret via secure pinentry input
- [ ] Stores description if provided
- [ ] Unit test: add new secret with mocks
- [ ] Unit test: update existing secret increments version
- [ ] Unit test: add fails if no device available

---

### Task 3.5: Implement `secret get` Command

- [ ] **Add command:**

```rust
SecretCommands::Get {
    id: String,
    #[arg(long)]
    show: bool,  // Show plaintext (default: copy to clipboard or mask)
}
```

Handler:
1. Load vault
2. Find secret entry
3. Decrypt master key
4. Decrypt secret
5. If --show: print to stdout
6. Otherwise: print masked or info only

**Acceptance Criteria:**
- [ ] Retrieves and decrypts secret
- [ ] `--show` displays plaintext
- [ ] Without `--show`, displays masked or metadata only
- [ ] Fails if secret doesn't exist
- [ ] Requires YubiKey and PIN
- [ ] Unit test: get secret with mocks
- [ ] Unit test: get non-existent secret fails

---

### Task 3.6: Implement `secret list` Command

Handler:
1. Load vault
2. Print table of secrets (id, description, modified_at, version)
3. NO decryption needed (metadata only)

**Acceptance Criteria:**
- [ ] Lists all secret IDs and metadata
- [ ] Does NOT require YubiKey (no decryption)
- [ ] Shows description, modified date, version
- [ ] Unit test: list with mocked vault

---

### Task 3.7: Implement `secret remove` Command

Handler:
1. Load vault
2. Check secret exists
3. Confirm via pinentry
4. Remove secret entry
5. Save vault

**Acceptance Criteria:**
- [ ] Removes secret from vault
- [ ] Fails if secret doesn't exist
- [ ] Requires confirmation
- [ ] Does NOT require YubiKey (no decryption needed)
- [ ] Unit test: remove secret with mocks
- [ ] Unit test: remove non-existent secret fails

---

## Phase 4: GNOME Keyring Integration (`unlock-keyring`)

### Task 4.1: Implement Keyring Manager Trait and Mock

- [ ] **Define trait in `src/keyring.rs`:**

```rust
#[derive(Debug)]
pub enum UnlockResult {
    Success,
    AlreadyUnlocked,
    WrongPassword,
    DaemonNotRunning,
}

#[cfg_attr(test, mockall::automock)]
pub trait KeyringManager: Send + Sync {
    fn unlock(&self, password: &str) -> Result<UnlockResult, KeyringError>;
    fn is_locked(&self) -> Result<bool, KeyringError>;
}
```

**Acceptance Criteria:**
- [ ] Trait compiles and can be mocked
- [ ] Unit test: mock returns configured UnlockResult

---

### Task 4.2: Implement Real Keyring Manager (D-Bus)

- [ ] **Implement GNOME Keyring communication:**

```rust
pub struct RealKeyringManager;

impl KeyringManager for RealKeyringManager {
    fn unlock(&self, password: &str) -> Result<UnlockResult, KeyringError>;
    fn is_locked(&self) -> Result<bool, KeyringError>;
}
```

Use D-Bus Secret Service API or gnome-keyring-daemon CLI.

**Acceptance Criteria:**
- [ ] Connects to GNOME Keyring via D-Bus
- [ ] Unlocks default keyring with password
- [ ] Detects if keyring is already unlocked
- [ ] Handles daemon not running
- [ ] Handles wrong password
- [ ] Integration test (skipped in CI): unlock with test keyring

---

### Task 4.3: Implement `unlock-keyring` Command

Handler:
1. Load vault
2. Get "gnome-keyring" secret (or configurable ID)
3. Decrypt master key (requires YubiKey + PIN)
4. Decrypt keyring password
5. Unlock GNOME Keyring
6. Print result

**Acceptance Criteria:**
- [ ] Unlocks GNOME Keyring using stored password
- [ ] Requires YubiKey and PIN
- [ ] Handles "already unlocked" gracefully
- [ ] Handles wrong password (stored password is incorrect)
- [ ] Handles daemon not running
- [ ] Unit test: unlock with mocks succeeds
- [ ] Unit test: unlock fails if secret missing
- [ ] Unit test: unlock handles already unlocked

---

## Phase 5: PIV Utility Commands

### Task 5.1: Implement `piv status` Command

Handler:
1. List all connected YubiKeys
2. For each: show serial, slot status, public key fingerprint
3. If vault exists: show enrollment status

**Acceptance Criteria:**
- [ ] Shows all connected YubiKeys
- [ ] Shows slot R1 status (empty/occupied)
- [ ] Shows public key fingerprint if key exists
- [ ] Shows enrollment status if vault exists
- [ ] Works even if vault doesn't exist
- [ ] Unit test: status with mocked devices

---

### Task 5.2: Implement `piv test` Command

Handler:
1. Load vault
2. Find enrolled connected device
3. Attempt to decrypt master key
4. Report success/failure

**Acceptance Criteria:**
- [ ] Verifies YubiKey can decrypt vault
- [ ] Requires PIN
- [ ] Reports success or specific error
- [ ] Unit test: test with mocks

---

### Task 5.3: Implement `piv change-pin` Command

Handler:
1. List connected YubiKeys
2. Select device (or error if multiple)
3. Get current PIN via pinentry
4. Get new PIN via pinentry (with confirmation)
5. Change PIN on YubiKey

**Acceptance Criteria:**
- [ ] Changes YubiKey PIN
- [ ] Requires current PIN
- [ ] Confirms new PIN (enter twice)
- [ ] Handles wrong current PIN
- [ ] Unit test: change-pin with mocks

---

## Phase 6: Master Key Rotation

### Task 6.1: Implement `rotate-master-key` Command

Handler:
1. Load vault
2. Decrypt current master key
3. Generate new master key and ID
4. Re-encrypt all secrets with new master key
5. For each enrolled device:
   - Ask if should re-encrypt (device may not be connected)
   - If yes and connected: get PIN, encrypt new master key
   - If skipped: device can no longer decrypt vault
6. Remove skipped devices from vault
7. Save vault

**Acceptance Criteria:**
- [ ] Generates new master key
- [ ] Re-encrypts all secrets
- [ ] Re-encrypts master key for each available device
- [ ] Allows skipping unavailable devices (with warning)
- [ ] Removes skipped devices from vault
- [ ] Updates master_key_id
- [ ] Unit test: rotation with mocked devices
- [ ] Unit test: rotation with skipped device removes it

---

## Testing Strategy

### Unit Tests (All Phases)
- All modules have unit tests with mocked dependencies
- Test both success and error paths
- Test edge cases (empty vault, multiple devices, etc.)

### Integration Tests (Optional, Manual)
- Real YubiKey operations (marked `#[ignore]` for CI)
- Real pinentry dialogs
- Real GNOME Keyring operations

### Test Utilities
- [ ] Create `src/test_utils.rs` with:
  - Mock factory functions
  - Test vault generation
  - Temporary file helpers

---

## Dependency Injection Strategy

All operations use trait objects for testability:

```rust
pub struct AppContext {
    pub piv: Box<dyn PivManager>,
    pub pinentry: Box<dyn Pinentry>,
    pub keyring: Box<dyn KeyringManager>,
    pub config: PivConfig,
}

impl AppContext {
    pub fn new_real() -> Result<Self, Error>;

    #[cfg(test)]
    pub fn new_mock(
        piv: MockPivManager,
        pinentry: MockPinentry,
        keyring: MockKeyringManager,
    ) -> Self;
}
```
