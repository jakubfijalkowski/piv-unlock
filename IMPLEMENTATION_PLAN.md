# Implementation Plan

## [x] Phase 1: Development Environment Infrastructure

Podman-based dev environment per `specs/dev-environment.md`. Created `dev/Containerfile` (Arch Linux base with pcsclite, Rust, Claude Code), `dev/gitconfig` (credential store + HTTPS rewrite), `dev/compose.yaml` (userns keep-id, pcscd socket, workspace mount), and `justfile` (build-image, dev, shell, build, test, clean recipes). Built and verified the container image with all toolchain checks. Divergences documented in `DIVERGE.md`: shared Rust toolchain paths (`RUSTUP_HOME=/opt/rustup`, `CARGO_HOME=/opt/cargo`), `x-podman: in_pod: false` to avoid userns conflict, and `cargo-cache` named volume for writable cargo home.

## [x] Phase 2: PIV Management Module

Library-only phase implementing the `piv` module for YubiKey interaction and the `pinentry` module for secure credential collection. After this phase, integration tests can generate keys, perform ECDH, and change PINs/management keys on a real YubiKey.

### [x] Task 2.1: Project structure, dependencies, and error types

Set up the module hierarchy and add PIV-related dependencies to `Cargo.toml`.

**Work:**
- Add dependencies: `p256` (with `ecdh` + `arithmetic` features), `sha2`, `zeroize` (with `zeroize_derive`), `thiserror`, `elliptic-curve` (with `sec1`), `rand`, `log`
- Create `src/piv/mod.rs`, `src/piv/error.rs`, `src/piv/types.rs`
- Implement `PivError` enum per `specs/piv-management.md` (all variants: `NoDeviceFound`, `MultipleDevices`, `DeviceNotFound`, `WrongPin`, `PinLocked`, `WrongMgmKey`, `MgmKeyLocked`, `SlotEmpty`, `SlotOccupied`, `KeyMismatch`, `UnsupportedAlgorithm`, `EcdhFailed`, `KeyGenerationFailed`, `TouchRequired`, `TouchTimeout`, `DeviceError`, `PcscError`, `YubiKey`)
- Implement `PivConfig` struct with `Default` impl (slot=R1, pin_policy=Once, touch_policy=Never, touch_timeout_secs=15)
- Implement `YubiKeyInfo` and `SlotInfo` structs
- Re-export `yubikey` crate types per spec (`YubiKey`, `Serial`, `MgmKey`, `MgmAlgorithmId`, `SlotId`, `RetiredSlotId`, `AlgorithmId`, `PinPolicy`, `TouchPolicy`)
- Wire `mod piv;` in `src/main.rs`

**Testing:**
- `cargo build` compiles without errors
- Unit test: `PivConfig::default()` returns expected values (R1, Once, Never, 15s)

### [x] Task 2.2: Integration test harness and feature flag

Create the shared test harness for integration tests that require a real YubiKey.

**Work:**
- Add `[features] integration = []` to `Cargo.toml`
- Add `tempfile` as a dev-dependency
- Create `src/piv/test_defaults.rs` with `PIN`, `PUK`, and `MGMT_KEY_BYTES` constants
- Create `src/piv/test_harness.rs` with:
  - `TEST_SLOT` constant (R20)
  - `test_piv_config()` returning PivConfig with slot=R20
  - `open_test_yubikey()` that opens the first YubiKey and verifies default management key authentication; panics with descriptive message if device not found or not in factory-default state
- Gate both modules behind `#[cfg(feature = "integration")]` and `#[cfg(test)]`

**Testing:**
- `cargo test` compiles (harness modules are conditionally compiled, no errors)
- `cargo test --features integration` — `open_test_yubikey()` succeeds with a connected factory-default YubiKey (write a trivial integration test that calls it)

### [x] Task 2.3: PivManager — device discovery (list_connected, open)

Implement YubiKey enumeration and opening by serial.

**Work:**
- Create `src/piv/manager.rs` with `PivManager` struct holding `PivConfig`
- Implement `PivManager::new()` and `PivManager::with_config(config)`
- Implement `list_connected()`: use `yubikey::reader::Reader` to enumerate PC/SC readers, attempt `YubiKey::open()` for each, collect `YubiKeyInfo` entries (serial, has_key_in_slot=false initially, public_key=None, slot_info=None — slot inspection comes in Task 2.4)
- Implement `open(serial)`: call `YubiKey::open_by_serial(serial)`, map errors to `PivError::DeviceNotFound`

**Testing:**
- Integration test: `test_list_connected_yubikeys` — call `list_connected()`, assert at least 1 device, assert serial is non-empty
- Integration test: `test_open_by_serial` — get serial from `list_connected()`, then `open(serial)` succeeds
- Integration test: `test_open_nonexistent_serial` — `open(Serial::from(0u32))` returns `PivError::DeviceNotFound`

### [x] Task 2.4: PivManager — slot inspection (check_slot)

Implement reading a slot's public key and metadata.

**Work:**
- Implement `check_slot(yubikey: &mut YubiKey) -> Result<Option<(PublicKey, SlotInfo)>>`:
  - Read the certificate/key from the configured retired slot using `yubikey::piv::metadata()` or reading the certificate stored in the slot
  - Parse the public key from the slot data into `p256::PublicKey`
  - Extract `SlotInfo` (algorithm, pin_policy, touch_policy) from metadata
  - Return `None` if slot is empty
- Update `list_connected()` to call `check_slot()` and populate `YubiKeyInfo` fields

**Testing:**
- Integration test: `test_check_empty_slot` — on a fresh YubiKey, `check_slot()` on R20 returns `None` (or returns a key if one was previously generated — test both paths)
- Integration test: `test_check_slot_after_generation` — generate a key in R20 (directly via yubikey crate), then verify `check_slot()` returns `Some` with `AlgorithmId::EccP256`

### [x] Task 2.5: PivManager — key generation (generate_key)

Implement ECC P-256 key generation in a retired slot.

**Work:**
- Implement `generate_key(yubikey, mgm_key) -> Result<PublicKey>`:
  - Call `yubikey.authenticate(mgm_key.clone())` — map `AuthenticationError` to `PivError::WrongMgmKey`
  - Call `yubikey::piv::generate(yubikey, SlotId::Retired(config.slot), AlgorithmId::EccP256, config.pin_policy, config.touch_policy)` to generate key
  - Parse returned public key info into `p256::PublicKey`
  - Return the public key
- Add `generate_test_key()` to the test harness that uses `generate_key()` with default mgm key

**Testing:**
- Integration test: `test_generate_ecc_p256_key` — generate key in R20, verify SEC1 uncompressed point (65 bytes, starts with 0x04)
- Integration test: `test_generate_key_wrong_mgm` — attempt with wrong mgm key, expect `PivError::WrongMgmKey`
- Integration test: `test_check_slot_returns_key_info` — generate key, then `check_slot()` returns correct algorithm and policies

### [x] Task 2.6: PivManager — ECDH key agreement (ecdh)

Implement ECDH using the YubiKey's private key. This is the core operation for decrypting the master key.

**Work:**
- Implement `ecdh(yubikey, pin, ephemeral_pubkey) -> Result<SharedSecret>`:
  - If `pin` is `Some`, call `yubikey::piv::verify_pin(yubikey, pin)` — map errors to `PivError::WrongPin { attempts_remaining }` or `PivError::PinLocked`
  - Serialize `ephemeral_pubkey` to uncompressed SEC1 bytes
  - Call `yubikey::piv::decrypt_data(yubikey, &sec1_bytes, AlgorithmId::EccP256, SlotId::Retired(config.slot))` to perform ECDH on hardware
  - Parse the returned shared point into `p256::ecdh::SharedSecret`
  - Return the shared secret

**Testing:**
- Integration test: `test_ecdh_with_yubikey` — generate key in R20, create ephemeral key pair, perform hardware ECDH with PIN, verify result matches software ECDH (`ephemeral_sk.diffie_hellman(&device_pubkey)`)
- Integration test: `test_ecdh_without_pin` — generate key with `PinPolicy::Never`, ECDH with `pin=None` succeeds
- Integration test: `test_wrong_pin_returns_error` — generate key with `PinPolicy::Always`, ECDH with wrong PIN returns `PivError::WrongPin`, then verify correct PIN works and resets retry counter

### [x] Task 2.7: PivManager — PIN and management key changes

Implement PIN and management key change operations, plus management key helper functions.

**Work:**
- Implement `change_pin(yubikey, old_pin, new_pin) -> Result<()>`:
  - Call `yubikey::piv::change_pin(yubikey, old_pin, new_pin)`
  - Map errors to `PivError::WrongPin` or `PivError::PinLocked`
- Implement `change_mgm_key(yubikey, current_mgm_key, new_mgm_key) -> Result<()>`:
  - Authenticate with `current_mgm_key`
  - Call `yubikey.set_mgm_key(new_mgm_key)`
  - Map errors appropriately
- Implement `get_default_mgm_key(yubikey) -> MgmKey`:
  - Check firmware version: if ≥5.7.0 use AES-192, else 3DES
  - Construct `MgmKey` with default bytes and appropriate algorithm
- Implement `parse_mgm_key(hex_string, yubikey) -> Result<MgmKey>`:
  - 32 hex chars → AES-128
  - 48 hex chars → 3DES or AES-192 (disambiguate by firmware version)
  - 64 hex chars → AES-256
  - Invalid → `PivError::DeviceError` with format message

**Testing:**
- Integration test: `test_change_pin_and_restore` — change PIN, verify ECDH works with new PIN, restore default PIN
- Integration test: `test_change_mgm_key_and_restore` — change mgm key, verify new key authenticates, restore default
- Unit test: `test_parse_mgm_key_lengths` — verify parse_mgm_key returns correct algorithm for 32/48/64 char hex strings (mock firmware version)
- Unit test: `test_parse_mgm_key_invalid` — invalid hex returns error

### [x] Task 2.8: Pinentry module

Implement the `pinentry` module for secure PIN and secret collection via the assuan protocol.

**Work:**
- Create `src/pinentry.rs`
- Implement `PinentryError` enum (`NotFound`, `Cancelled`, `Protocol`, `Io`)
- Implement `PinRequest` struct (description, prompt, title, error)
- Implement pinentry binary discovery: search `$PINENTRY_PROGRAM`, then `pinentry-gnome3`, `pinentry-gtk-2`, `pinentry-qt`, `pinentry-curses`, `pinentry` — use `which` crate
- Add `which = "7"` to dependencies
- Implement `get_pin(request) -> Result<Zeroizing<String>>`:
  - Spawn pinentry binary
  - Send SETDESC, SETPROMPT, SETTITLE, optional SETERROR via assuan protocol
  - Send GETPIN, parse `D <value>` response
  - Send BYE
  - Return zeroized string
- Implement `get_secret(request, confirm) -> Result<Zeroizing<String>>`:
  - Same as `get_pin` but with SETREPEAT for confirmation when `confirm=true`
- Wire `mod pinentry;` in `src/main.rs`

**Testing:**
- Unit test: `test_pinentry_discovery` — verify discovery function returns a path when at least one pinentry is installed (or returns `PinentryError::NotFound` when none available)
- Unit test: `test_assuan_protocol_formatting` — verify the SETDESC/SETPROMPT/GETPIN command strings are correctly formatted (test the protocol builder, not the actual IPC)
- Unit test: `test_pin_request_with_error` — verify SETERROR is sent when `error` is Some
- Manual test: run `get_pin()` with a test request in a terminal with pinentry-curses available

## [x] Phase 3: Crypto Module

Implements the two-stage encryption system: ECIES for master key protection and AES-256-GCM for secret encryption. All operations use software-only key pairs for unit tests; integration tests with hardware ECDH validate the full round-trip.

### [x] Task 3.1: Module structure, types, and error enum

Set up the crypto module skeleton.

**Work:**
- Add dependencies: `aes-gcm = "0.10"`, `hkdf = "0.12"`, `base64 = "0.22"`
- Create `src/crypto/mod.rs`, `src/crypto/types.rs`, `src/crypto/error.rs`
- Implement `CryptoError` enum per `specs/crypto-module.md` (all variants: `RandomGeneration`, `InvalidPublicKey`, `EcdhFailed`, `KeyDerivationFailed`, `EncryptionFailed`, `DecryptionFailed`, `Base64DecodeFailed`, `InvalidNonceLength`, `InvalidCiphertext`)
- Implement type aliases: `MasterKey = Zeroizing<[u8; 32]>`, `SecretValue = Zeroizing<Vec<u8>>`
- Implement `EciesEncryptedData` struct (ephemeral_pubkey, nonce, ciphertext — all `String`, with `Serialize`/`Deserialize`)
- Implement `EncryptedSecret` struct (nonce, ciphertext — both `String`, with `Serialize`/`Deserialize`)
- Add `serde = { version = "1.0", features = ["derive"] }` and `serde_json = "1.0"` to dependencies
- Wire `mod crypto;` in `src/main.rs`

**Testing:**
- `cargo build` compiles
- Unit test: `EciesEncryptedData` serializes/deserializes to expected JSON structure
- Unit test: `EncryptedSecret` serializes/deserializes to expected JSON structure

### [x] Task 3.2: Utility functions (master key generation, fingerprint, base64)

Implement cryptographic utility functions.

**Work:**
- Create `src/crypto/util.rs`
- Implement `generate_master_key() -> MasterKey`: fill 32 bytes from `OsRng`, return as `Zeroizing<[u8; 32]>`
- Implement `fingerprint(pubkey: &PublicKey) -> String`:
  - Encode pubkey as uncompressed SEC1 (65 bytes)
  - SHA-256 hash the bytes
  - Return `"sha256:{hex_digest}"`
- Implement `base64_encode(data: &[u8]) -> String` using `base64::engine::general_purpose::STANDARD`
- Implement `base64_decode(encoded: &str) -> Result<Vec<u8>, CryptoError>` mapping `base64::DecodeError`
- Export from `mod.rs`

**Testing:**
- Unit test: `test_master_key_length` — generated key is exactly 32 bytes
- Unit test: `test_master_key_uniqueness` — two generated keys differ (probabilistic)
- Unit test: `test_fingerprint_deterministic` — same pubkey produces same fingerprint, starts with "sha256:", length = 7 + 64
- Unit test: `test_fingerprint_different_keys` — different pubkeys produce different fingerprints
- Unit test: `test_base64_roundtrip` — encode then decode returns original data
- Unit test: `test_base64_decode_invalid` — invalid base64 returns `CryptoError::Base64DecodeFailed`

### [x] Task 3.3: HKDF key derivation (internal)

Implement the internal KDF used by both ECIES and secret encryption.

**Work:**
- Create `src/crypto/kdf.rs`
- Implement `derive_aes_key(shared_secret_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError>`:
  - `HKDF::new(None, shared_secret_bytes)` — no salt
  - `hkdf.expand(b"piv-keyring-unlock-ecies-v1", &mut okm)` — 32 bytes output
  - Map HKDF errors to `CryptoError::KeyDerivationFailed`
  - Wrap output in `Zeroizing`
- Keep this module `pub(crate)` (not part of public API)

**Testing:**
- Unit test: `test_kdf_deterministic` — same input produces same output
- Unit test: `test_kdf_different_inputs` — different inputs produce different outputs
- Unit test: `test_kdf_output_length` — output is exactly 32 bytes

### [x] Task 3.4: ECIES encryption (encrypt_for_pubkey)

Implement the ECIES encryption function that encrypts data to a recipient's public key.

**Work:**
- Create `src/crypto/ecies.rs`
- Implement `encrypt_for_pubkey(plaintext: &[u8], recipient_pubkey: &PublicKey) -> Result<EciesEncryptedData, CryptoError>`:
  1. Generate ephemeral P-256 key pair using `p256::SecretKey::random(&mut OsRng)`
  2. Compute ECDH: `ephemeral_sk.diffie_hellman(recipient_pubkey)`
  3. Derive AES-256 key via `kdf::derive_aes_key(shared_secret.raw_secret_bytes())`
  4. Generate random 12-byte nonce from `OsRng`
  5. Encrypt with AES-256-GCM (no AAD for ECIES layer)
  6. Encode: ephemeral pubkey (uncompressed SEC1 → base64), nonce (base64), ciphertext+tag (base64)
  7. Return `EciesEncryptedData`

**Testing:**
- Unit test: `test_ecies_encrypt_produces_valid_structure` — encrypted data has non-empty fields, ephemeral_pubkey decodes to 65 bytes, nonce decodes to 12 bytes
- Unit test: `test_ecies_encrypt_different_each_time` — encrypt same plaintext twice, ephemeral_pubkey differs (fresh ephemeral key each time)

### [x] Task 3.5: ECIES decryption (decrypt_with_shared_secret, parse_ephemeral_pubkey)

Implement ECIES decryption using a pre-computed shared secret (from YubiKey or software).

**Work:**
- Implement `parse_ephemeral_pubkey(encrypted: &EciesEncryptedData) -> Result<PublicKey, CryptoError>`:
  - Base64-decode `encrypted.ephemeral_pubkey`
  - Parse as uncompressed SEC1 `PublicKey`
  - Map errors to `CryptoError::InvalidPublicKey`
- Implement `decrypt_with_shared_secret(encrypted: &EciesEncryptedData, shared_secret: &SharedSecret) -> Result<MasterKey, CryptoError>`:
  1. Derive AES key via `kdf::derive_aes_key(shared_secret.raw_secret_bytes())`
  2. Base64-decode nonce (verify 12 bytes) and ciphertext
  3. Decrypt with AES-256-GCM (no AAD)
  4. Verify output is 32 bytes (master key size)
  5. Return as `MasterKey`

**Testing:**
- Unit test: `test_ecies_roundtrip` — generate software key pair, encrypt master key, compute software ECDH, decrypt, verify match (full round-trip per spec test vector)
- Unit test: `test_parse_ephemeral_pubkey` — encrypt something, parse ephemeral pubkey, verify it's a valid P-256 point
- Unit test: `test_decrypt_wrong_shared_secret` — encrypt with one key pair, decrypt with different shared secret, expect `CryptoError::DecryptionFailed`
- Unit test: `test_decrypt_corrupted_ciphertext` — modify ciphertext bytes, expect `CryptoError::DecryptionFailed`
- Unit test: `test_decrypt_invalid_nonce_length` — manually construct `EciesEncryptedData` with wrong nonce length, expect `CryptoError::InvalidNonceLength`

### [x] Task 3.6: Secret encryption (encrypt_secret, decrypt_secret with AAD)

Implement AES-256-GCM secret encryption with AAD binding.

**Work:**
- Create `src/crypto/symmetric.rs`
- Add forward declaration for `SecretAction` type (will be fully defined in vault module; for now use a minimal serde-compatible definition or accept `Option<&str>` for the JSON-serialized action)
- Implement `build_aad(secret_id: &str, version: u32, action_json: Option<&str>) -> Vec<u8>`:
  - Concatenate `secret_id.as_bytes()`, `version.to_be_bytes()`, tag byte (0x01 with action JSON or 0x00), optional action JSON bytes
- Implement `encrypt_secret(master_key, secret_id, version, action_json, plaintext) -> Result<EncryptedSecret>`:
  - Build AAD
  - Generate random 12-byte nonce
  - AES-256-GCM encrypt with AAD
  - Base64-encode nonce and ciphertext+tag
- Implement `decrypt_secret(master_key, secret_id, version, action_json, encrypted) -> Result<SecretValue>`:
  - Build AAD (must match encryption)
  - Base64-decode nonce and ciphertext
  - AES-256-GCM decrypt with AAD
  - Return `SecretValue`

**Testing:**
- Unit test: `test_secret_roundtrip` — encrypt and decrypt with same parameters, verify match
- Unit test: `test_secret_roundtrip_with_action` — encrypt with action JSON, decrypt with same action JSON, verify match
- Unit test: `test_aad_prevents_swapping` — encrypt with secret_id "a", try decrypt with "b", expect `DecryptionFailed`
- Unit test: `test_aad_prevents_version_rollback` — encrypt with version 1, try decrypt with version 2, expect `DecryptionFailed`
- Unit test: `test_aad_prevents_action_substitution` — encrypt with one action, decrypt with different action, expect `DecryptionFailed`
- Unit test: `test_aad_no_action_vs_action` — encrypt without action, try decrypt with action (and vice versa), expect `DecryptionFailed`

### [x] Task 3.7: Crypto + PIV integration tests

Validate the full encryption round-trip using hardware ECDH on a real YubiKey.

**Work:**
- Implement integration tests in `src/crypto/` (or a separate integration test file):
  - `test_ecies_roundtrip_with_hardware_ecdh` — encrypt master key to device pubkey, hardware ECDH to get shared secret, decrypt, verify match
  - `test_full_secret_lifecycle_with_hardware` — generate master key, encrypt for device, encrypt a secret, drop master key, decrypt master key via hardware ECDH, decrypt secret, verify match
  - `test_ecdh_wrong_ephemeral_key_decryption_fails` — encrypt for device, perform ECDH with a *different* ephemeral key, attempt decrypt, expect `CryptoError::DecryptionFailed`
  - `test_ecdh_on_empty_slot_fails` — point PivConfig at R19 (no key), attempt ECDH, expect error

**Testing:**
- All tests above pass with `cargo test --features integration` and a connected factory-default YubiKey

## [ ] Phase 4: Vault & Device Management

After this phase, the user can run `piv-keyring-unlock init` to create a vault with their first YubiKey, and manage enrolled devices with `device add/list/remove`. The CLI framework (clap, logging, global options) is established here.

### [ ] Task 4.1: Vault data structures and serialization

Implement the vault data model types and their JSON serialization.

**Work:**
- Add dependencies: `chrono = { version = "0.4", features = ["serde"] }`, `hex = "0.4"`
- Create `src/vault/mod.rs`, `src/vault/types.rs`, `src/vault/error.rs`
- Implement `SecretAction` enum with serde `#[serde(tag = "type", rename_all = "kebab-case")]` — variants: `UnlockKeyring { collection }`, `RunCmd { command: Vec<String> }`
- Implement `SecretEntry` struct (description, created_at, modified_at, version, nonce, ciphertext, action, action_order — with `skip_serializing_if` for optionals)
- Implement `Device` struct (serial as u32, name, enrolled_at, public_key_fingerprint, encrypted_master_key as `EciesEncryptedData`)
- Implement `Vault` struct (version, created_at, modified_at, master_key_id, devices as `Vec<Device>`, secrets as `HashMap<String, SecretEntry>`)
- Implement `VaultError` enum per spec (`NotFound`, `AlreadyExists`, `InvalidFormat`, `UnsupportedVersion`, `DeviceNotFound`, `SecretNotFound`, `NoDevices`, `Io`, `Json`)
- Implement `generate_master_key_id() -> String` (random 4 bytes → 8 hex chars)
- Wire `mod vault;` in `src/main.rs`

**Testing:**
- Unit test: `test_vault_serialize_deserialize` — create a vault with 1 device and 2 secrets, serialize to JSON, deserialize, compare
- Unit test: `test_secret_action_serialize` — verify `UnlockKeyring` serializes to `{"type":"unlock-keyring","collection":"login"}` and `RunCmd` serializes to `{"type":"run-cmd","command":["ssh-add","/path"]}`
- Unit test: `test_device_serialize` — round-trip a Device struct through JSON
- Unit test: `test_secret_entry_optional_fields` — SecretEntry with `action: None` omits the field in JSON; with `action: Some(...)` includes it

### [ ] Task 4.2: Vault file I/O with atomic writes

Implement vault persistence with atomic write-fsync-rename and correct file permissions.

**Work:**
- Implement `Vault::default_path() -> PathBuf` — `dirs::data_dir() / "piv-keyring-unlock" / "vault.json"` (or `$HOME/.local/share/...`)
- Implement `Vault::load_from(path) -> Result<Self, VaultError>`:
  - Read file (map io::Error to `VaultError::Io`)
  - Deserialize JSON (map to `VaultError::Json`)
  - Validate `version == Vault::VERSION` (map to `VaultError::UnsupportedVersion`)
- Implement `Vault::load() -> Result<Self, VaultError>` — delegates to `load_from(default_path())`
- Implement `Vault::save_to(path) -> Result<(), VaultError>`:
  - Create parent directory with mode 0700 if it doesn't exist
  - Serialize to pretty JSON
  - Write to `path.with_extension("json.tmp")`
  - fsync the temp file
  - Atomic rename from tmp to final path
  - Set file permissions to 0600
- Implement `Vault::save() -> Result<(), VaultError>` — delegates to `save_to(default_path())`

**Testing:**
- Unit test: `test_save_load_roundtrip` — create vault, save to tempdir, load, compare
- Unit test: `test_load_nonexistent` — load from non-existent path returns `VaultError::NotFound`
- Unit test: `test_load_invalid_json` — write garbage to file, load returns `VaultError::Json`
- Unit test: `test_load_wrong_version` — write vault JSON with `version: 99`, expect `VaultError::UnsupportedVersion`
- Unit test: `test_directory_permissions` — after save, verify parent dir has mode 0700
- Unit test: `test_file_permissions` — after save, verify vault.json has mode 0600
- Unit test: `test_atomic_write_leaves_no_tmp` — after successful save, no `.tmp` file remains

### [ ] Task 4.3: Vault helper methods

Implement convenience methods for vault manipulation.

**Work:**
- `Vault::new() -> Self` — version=1, created_at/modified_at=now, empty devices/secrets, fresh master_key_id
- `has_device(serial: u32) -> bool`
- `has_secret(id: &str) -> bool`
- `device_serials() -> Vec<u32>`
- `secret_ids() -> Vec<&str>`
- `get_device(serial: u32) -> Option<&Device>`
- `set_device(device: Device)` — add or replace by serial
- `remove_device(serial: u32) -> Option<Device>`
- Update `modified_at` on mutating operations

**Testing:**
- Unit test: `test_new_vault_is_empty` — new vault has 0 devices, 0 secrets, version=1
- Unit test: `test_set_and_get_device` — add device, get by serial, verify fields
- Unit test: `test_set_device_replaces` — add device twice with same serial, verify replacement
- Unit test: `test_remove_device` — add then remove, verify `has_device` returns false
- Unit test: `test_device_serials` — add 3 devices, verify all serials returned
- Unit test: `test_has_secret` — insert into secrets map, verify `has_secret`
- Unit test: `test_secret_ids` — insert 2 secrets, verify both IDs returned

### [ ] Task 4.4: CLI framework and global options

Set up the clap-based CLI structure with global options and logging.

**Work:**
- Add dependencies: `clap = { version = "4", features = ["derive"] }`, `anyhow = "1"`, `env_logger = "0.11"`
- Create `src/cli/mod.rs`
- Define `Cli` struct with derive(Parser):
  - `--verbose` / `-v` (bool)
  - `--vault-path <PATH>` (Option<PathBuf>)
  - `--touch-timeout <SECS>` (Option<u64>)
  - `#[command(subcommand)] command: Commands`
- Define `Commands` enum with subcommands:
  - `Init` (with --pin-policy, --touch-policy, --mgm-algorithm options)
  - `Device { subcommand: DeviceCommands }` (Add, List, Remove)
  - `Secret { subcommand: SecretCommands }` (Add, Get, List, Remove, SetAction, Show)
  - `Piv { subcommand: PivCommands }` (Status, Test, ChangePin, ChangeMgmKey)
  - `Unlock` (with --dry-run)
  - `UnlockKeyring`
  - `RotateMasterKey`
- Implement `init_logging(verbose: bool)` per spec
- Update `src/main.rs`: parse CLI, init logging, match on subcommands (initially all return "not yet implemented" errors)
- Implement exit code handling: 0=success, 1=error, 2=usage error

**Testing:**
- `cargo build` compiles
- Manual test: `piv-keyring-unlock --help` shows all subcommands and global options
- Manual test: `piv-keyring-unlock init --help` shows init-specific options
- Manual test: `piv-keyring-unlock device --help` shows device subcommands
- Unit test: verify CLI parses `["init", "--pin-policy", "once"]` correctly

### [ ] Task 4.5: Init command implementation

Implement the `init` subcommand that creates a new vault with the first YubiKey.

**Work:**
- Create `src/cli/init.rs`
- Implement the init flow:
  1. Check vault doesn't exist at target path → `VaultError::AlreadyExists` if it does
  2. List connected YubiKeys via `PivManager::list_connected()`
  3. If no YubiKeys: `PivError::NoDeviceFound`
  4. If multiple: prompt user to select one (read from stdin)
  5. Check if selected YubiKey has a key in the configured slot
  6. If slot empty: prompt to generate (Y/n)
  7. If slot occupied: prompt to use existing or generate new (with warning)
  8. If generating: collect management key via `pinentry::get_pin()` (empty = default), generate key
  9. If using existing: read public key from slot
  10. Prompt for device name (read from stdin)
  11. Generate master key via `crypto::generate_master_key()`
  12. Encrypt master key for device via `crypto::encrypt_for_pubkey()`
  13. Create vault with device entry, save

**Testing:**
- Integration test: `test_init_creates_vault` — programmatically drive the init logic (bypass interactive prompts), verify vault.json is created with correct structure
- Integration test: `test_init_fails_if_vault_exists` — create vault first, then init should fail with `AlreadyExists`
- Integration test: `test_init_generates_key_and_enrolls` — init with empty slot, verify key generated and device enrolled

### [ ] Task 4.6: Device add command

Implement the `device add` subcommand for enrolling additional YubiKeys.

**Work:**
- Create `src/cli/device.rs`
- Implement the device add flow:
  1. Load vault
  2. Find a connected enrolled YubiKey (match by serial)
  3. Decrypt master key using existing device:
     - Get encrypted_master_key for device
     - Parse ephemeral pubkey → `crypto::parse_ephemeral_pubkey()`
     - Optionally collect PIN via `pinentry::get_pin()` based on slot's pin policy
     - Perform ECDH → `piv.ecdh()`
     - Decrypt → `crypto::decrypt_with_shared_secret()`
  4. Prompt user to insert new YubiKey (or detect if already connected and not enrolled)
  5. Check new YubiKey's slot, offer to generate key or use existing
  6. If generating: collect management key, generate key
  7. Prompt for device name
  8. Encrypt master key for new device → `crypto::encrypt_for_pubkey()`
  9. Add device to vault, save

**Testing:**
- Integration test: `test_device_add_encrypts_master_key` — programmatically create vault with one device, then add the same device again (using a different slot conceptually), verify encrypted_master_key is present for new entry
- Note: full two-device workflow requires 2 YubiKeys and is a manual test per testing spec

### [ ] Task 4.7: Device list and device remove commands

Implement `device list` and `device remove` subcommands.

**Work:**
- Implement `device list`:
  - Load vault
  - Display table: Serial, Name, Enrolled date
  - No YubiKey connection needed
- Implement `device remove <serial>`:
  - Load vault
  - Find device by serial → `VaultError::DeviceNotFound` if not found
  - Confirm removal (y/N prompt on stdin)
  - If last device: warn that vault will be unrecoverable, require extra confirmation
  - Remove device from vault, save
  - Display warnings about key rotation and slot key persistence

**Testing:**
- Unit test: `test_device_list_format` — create vault with 2 devices, verify list output contains both serials and names
- Unit test: `test_device_remove_updates_vault` — create vault with 2 devices, remove one, verify vault has 1 device
- Unit test: `test_device_remove_nonexistent` — attempt to remove non-enrolled serial, expect error
- Unit test: `test_device_remove_last_device_warning` — create vault with 1 device, attempt removal, verify warning about irrecoverable vault is produced

## [ ] Phase 5: Secret Management

After this phase, the user can store and retrieve secrets encrypted with their YubiKey, and rotate the master key. The vault is now a fully functional encrypted secret store.

### [ ] Task 5.1: Secret add command

Implement `secret add <id>` to store a new encrypted secret.

**Work:**
- Create `src/cli/secret.rs`
- Implement the secret add flow:
  1. Load vault
  2. Find and authenticate with an enrolled YubiKey (decrypt master key)
  3. If secret ID already exists: treat as update (increment version)
  4. Collect description from stdin
  5. Collect secret value via `pinentry::get_secret()` with confirmation
  6. Encrypt secret → `crypto::encrypt_secret(master_key, id, version, None, plaintext)`
  7. Create `SecretEntry` with timestamps, version, nonce, ciphertext
  8. Insert into vault secrets map, save

**Testing:**
- Integration test: `test_secret_add_and_retrieve_with_real_yubikey` — create vault, add secret, verify vault contains the secret entry with correct metadata
- Integration test: `test_secret_update_increments_version` — add secret with same ID twice, verify version is 2

### [ ] Task 5.2: Secret get command

Implement `secret get <id>` to decrypt and display a secret.

**Work:**
- Implement the secret get flow:
  1. Load vault
  2. Find secret by ID → `VaultError::SecretNotFound` if missing
  3. Decrypt master key using an enrolled YubiKey
  4. Reconstruct `EncryptedSecret` from `SecretEntry` (nonce + ciphertext)
  5. Decrypt secret → `crypto::decrypt_secret(master_key, id, version, action_json, encrypted)`
  6. Display: masked (`********`) by default, or revealed with `--show` flag
  7. Output secret value to stdout (for piping)

**Testing:**
- Integration test: `test_secret_get_returns_correct_value` — add secret, then get it, verify decrypted value matches
- Unit test: `test_secret_get_nonexistent` — attempt to get non-existent secret ID, expect error

### [ ] Task 5.3: Secret list and remove commands

Implement `secret list` and `secret remove <id>`.

**Work:**
- Implement `secret list`:
  - Load vault
  - Display table: ID, Description, Modified date
  - No decryption needed
- Implement `secret remove <id>`:
  - Load vault
  - Find secret → error if not found
  - Confirm removal (y/N)
  - Remove from vault secrets map, save

**Testing:**
- Unit test: `test_secret_list_format` — create vault with 3 secrets, verify output table contains all IDs and descriptions
- Unit test: `test_secret_remove_updates_vault` — add secret, remove it, verify vault no longer contains it
- Unit test: `test_secret_remove_nonexistent` — remove non-existent, expect error

### [ ] Task 5.4: Master key rotation command

Implement `rotate-master-key` that re-encrypts everything with a new master key.

**Work:**
- Create `src/cli/rotate.rs`
- Implement the rotation flow:
  1. Load vault
  2. Decrypt current master key using an enrolled YubiKey
  3. Decrypt ALL secrets with old master key
  4. Generate new master key and new master_key_id
  5. Re-encrypt all secrets with new master key (preserve version numbers)
  6. For each enrolled device:
     - If device's YubiKey is connected: read public key from slot, encrypt new master key
     - If not connected: prompt to insert or skip
  7. Skipped devices lose access (logged with warning)
  8. Save vault with updated encrypted_master_key entries and re-encrypted secrets

**Testing:**
- Integration test: `test_rotate_master_key` — create vault with 1 device and 2 secrets, rotate, verify master_key_id changed, verify secrets still decryptable with new master key
- Integration test: `test_rotate_preserves_secret_versions` — verify version numbers don't change during rotation
- Unit test: `test_rotate_changes_master_key_id` — verify the ID string is different after rotation

## [ ] Phase 6: Action Execution & Unlock

After this phase, the user can configure actions on secrets and run `piv-keyring-unlock unlock` to decrypt all configured secrets and execute their actions (keyring unlock, command execution). This is the primary user-facing workflow.

### [ ] Task 6.1: Action executor scaffold and ordering logic

Implement the action execution engine data structures and ordering.

**Work:**
- Create `src/action/mod.rs`, `src/action/error.rs`
- Implement `ActionError` enum (`NoAction`, `KeyringUnlock`, `CommandFailed`, `CommandNotFound`, `InvalidConfig`)
- Implement `ActionResult` struct (secret_id, success, message)
- Implement `UnlockSummary` struct (results, skipped)
- Implement `ActionExecutor` struct with `new(dry_run: bool)`
- Implement execution ordering logic:
  - Collect secrets with actions
  - Sort: `action_order` ascending (if present) first, then by `secret_id` lexicographic; secrets without `action_order` come after ordered ones
- Wire `mod action;` in main.rs

**Testing:**
- Unit test: `test_action_ordering_by_order` — secrets with action_order 10, 20, 5 are sorted to 5, 10, 20
- Unit test: `test_action_ordering_no_order_last` — secrets with no action_order come after those with
- Unit test: `test_action_ordering_tiebreak_by_id` — two secrets with same action_order are sorted alphabetically by ID
- Unit test: `test_secrets_without_actions_skipped` — secrets without actions are not included in execution list

### [ ] Task 6.2: Keyring unlock module

Implement the GNOME Keyring unlock functionality.

**Work:**
- Create `src/keyring.rs`
- Implement `KeyringUnlockResult` enum (Success, AlreadyUnlocked, WrongPassword, DaemonUnavailable, Error)
- Implement `unlock_keyring(password: &[u8], collection: &str) -> KeyringUnlockResult`:
  - Check `gnome-keyring-daemon` is in PATH via `which::which()`
  - Spawn `gnome-keyring-daemon --unlock` with piped stdin
  - Write password to stdin, close stdin
  - Wait for process to complete
  - Map exit status to result enum
  - Log warnings for non-login collections
- Wire `mod keyring;` in main.rs

**Testing:**
- Unit test: `test_unlock_keyring_daemon_not_found` — when gnome-keyring-daemon is not in PATH, returns `DaemonUnavailable` (test by temporarily manipulating PATH or testing the which check separately)
- Unit test: `test_unlock_keyring_non_login_collection_warns` — verify warning is logged for non-"login" collection
- Manual test: with a GNOME session, verify actual keyring unlock works

### [ ] Task 6.3: Command execution (run-cmd action)

Implement running arbitrary commands with secrets piped to stdin.

**Work:**
- Create `src/action/cmd.rs`
- Implement `CmdResult` struct (success, exit_code, stderr)
- Implement `run_command_with_secret(command: &[String], secret: &[u8]) -> Result<CmdResult, io::Error>`:
  - Validate command is non-empty
  - Spawn command[0] with command[1..] as args
  - Pipe secret + newline to stdin, close stdin
  - Wait for completion, capture stderr
  - Return result with exit code and stderr
- No shell interpretation — direct `execve`

**Testing:**
- Unit test: `test_run_cmd_echo_stdin` — run `cat` with secret on stdin, verify success (exit 0)
- Unit test: `test_run_cmd_empty_command` — empty command slice returns error
- Unit test: `test_run_cmd_nonexistent_command` — run a non-existent binary, expect spawn error
- Unit test: `test_run_cmd_failing_command` — run `false`, verify success=false, exit_code=Some(1)
- Unit test: `test_run_cmd_secret_on_stdin` — run `head -c N` or `wc -c` to verify correct number of bytes received on stdin

### [ ] Task 6.4: ActionExecutor — execute_action and execute_all

Wire together the action executor with keyring unlock and command execution.

**Work:**
- Implement `ActionExecutor::execute_action(secret_id, action, secret_value) -> ActionResult`:
  - Match on `SecretAction::UnlockKeyring` → call `keyring::unlock_keyring()`
  - Match on `SecretAction::RunCmd` → call `cmd::run_command_with_secret()`
  - In dry-run mode: return success without executing, with descriptive message
- Implement `ActionExecutor::execute_all(vault, master_key) -> UnlockSummary`:
  - Sort secrets by execution order
  - For each secret with an action:
    - Decrypt the secret via `crypto::decrypt_secret()`
    - Call `execute_action()`
    - Collect results
  - Count skipped (secrets without actions)
  - Return summary

**Testing:**
- Unit test: `test_execute_action_dry_run` — in dry-run mode, no commands are spawned, result indicates dry run
- Unit test: `test_execute_all_ordering` — create vault with 3 secrets with run-cmd actions at different orders, verify execution order matches ordering logic
- Unit test: `test_execute_all_failure_continues` — one action fails (non-existent command), verify subsequent actions still execute
- Integration test: `test_execute_all_with_hardware` — create vault via YubiKey, add secrets with `cat` command actions, execute_all, verify all succeed

### [ ] Task 6.5: Unlock command

Implement the `unlock` subcommand that decrypts and executes all configured actions.

**Work:**
- Create `src/cli/unlock.rs`
- Implement the unlock flow:
  1. Load vault
  2. Find and authenticate with an enrolled YubiKey (decrypt master key)
  3. Create `ActionExecutor` with dry_run flag
  4. Call `executor.execute_all(vault, master_key)`
  5. Display results: per-action status (checkmark or X), summary line
  6. Exit with code 0 if all succeeded, 1 if any failed
- Handle `--dry-run`:
  - List what would be executed (action type, details)
  - Show secrets with no action configured
  - No decryption, no execution

**Testing:**
- Integration test: `test_unlock_executes_actions` — create vault with `cat` action, verify unlock runs successfully
- Manual test: run `piv-keyring-unlock unlock --dry-run` to see planned actions

### [ ] Task 6.6: Secret set-action and show commands

Implement `secret set-action` and `secret show` subcommands.

**Work:**
- Implement `secret set-action <id> <type> [args...] --order N`:
  - Load vault, find secret
  - Parse action type: `unlock-keyring <collection>`, `run-cmd <cmd...>`, or `none` (to remove)
  - Since action is included in AAD, setting/changing action requires re-encryption:
    - Decrypt master key using enrolled YubiKey
    - Decrypt secret with old action
    - Re-encrypt secret with new action (same version, updated AAD)
  - Update secret entry's action and action_order, save vault
- Implement `secret show <id>`:
  - Load vault, find secret
  - Display metadata: ID, description, created_at, modified_at, version
  - Display action configuration if present
  - No decryption needed

**Testing:**
- Integration test: `test_set_action_reencrypts` — add secret without action, set action, verify secret is still decryptable
- Integration test: `test_set_action_change` — set action to unlock-keyring, then change to run-cmd, verify decryptable
- Integration test: `test_set_action_none_removes` — set action, then set to none, verify action is removed and secret decryptable
- Unit test: `test_show_displays_metadata` — verify show output includes correct fields

### [ ] Task 6.7: Unlock-keyring convenience command

Implement the `unlock-keyring` subcommand as a shortcut.

**Work:**
- Implement `unlock-keyring`:
  - Load vault
  - Find a secret with `SecretAction::UnlockKeyring` action
  - If none found: error "No secret with unlock-keyring action configured"
  - If multiple found: use first by action_order
  - Decrypt master key, decrypt secret, call `keyring::unlock_keyring()`
  - Display result

**Testing:**
- Unit test: `test_unlock_keyring_finds_correct_secret` — vault with 3 secrets, only one has unlock-keyring action, verify it's selected
- Unit test: `test_unlock_keyring_no_action_errors` — vault with no unlock-keyring actions, expect error
- Manual test: with GNOME session, verify end-to-end keyring unlock

## [ ] Phase 7: PIV CLI Commands & Polish

After this phase, the tool is feature-complete. Users can inspect PIV status, test decryption, change PINs/management keys, and benefit from touch notifications, touch timeout, memory protection, and automatic device selection.

### [ ] Task 7.1: PIV status command

Implement `piv status` subcommand.

**Work:**
- Create `src/cli/piv.rs`
- Implement the status flow:
  - List connected YubiKeys via `PivManager::list_connected()`
  - For each device:
    - Display serial number and device name (if enrolled)
    - Check configured slot: display key algorithm, PIN policy, touch policy
    - Display enrollment status (enrolled / not enrolled)
- Cross-reference with vault to show enrollment status

**Testing:**
- Integration test: `test_piv_status_shows_device` — with connected YubiKey, verify output contains serial number
- Manual test: verify output formatting matches spec examples

### [ ] Task 7.2: PIV test command

Implement `piv test` subcommand to test decryption with a connected YubiKey.

**Work:**
- Implement the test flow:
  - Load vault
  - Find an enrolled connected YubiKey
  - Display device info and PIN policy
  - If PIN required: collect via pinentry
  - If touch required: show notification (see Task 7.5)
  - Attempt ECDH and master key decryption
  - Report success or failure with details

**Testing:**
- Integration test: `test_piv_test_succeeds` — with enrolled device, programmatically test decryption
- Manual test: run `piv-keyring-unlock piv test` interactively

### [ ] Task 7.3: PIV change-pin and change-mgm-key commands

Implement `piv change-pin` and `piv change-mgm-key` subcommands.

**Work:**
- Implement `piv change-pin`:
  - List connected YubiKeys, prompt selection if multiple
  - Collect current PIN via pinentry
  - Collect new PIN via pinentry with confirmation
  - Call `piv.change_pin()`
  - Display success/failure
- Implement `piv change-mgm-key`:
  - List connected YubiKeys, prompt selection
  - Collect current management key via pinentry (empty = default)
  - Collect new management key via pinentry with confirmation
  - Parse hex input via `piv.parse_mgm_key()`
  - Call `piv.change_mgm_key()`
  - Display success/failure

**Testing:**
- Manual test: run `piv change-pin` with pinentry, verify PIN changes
- Manual test: run `piv change-mgm-key` with pinentry, verify management key changes
- Note: programmatic tests for the underlying operations are in Phase 2

### [ ] Task 7.4: Device selection strategy (try-all)

Implement the try-all device selection for unlock operations.

**Work:**
- Create a shared function `select_device_for_unlock(vault, piv_manager) -> Result<(YubiKey, MasterKey)>`:
  - Enumerate connected YubiKeys
  - Filter to those enrolled in vault (match by serial)
  - Iterate in enrollment order:
    - Check slot and fingerprint match
    - If PIN required: collect via pinentry
    - Attempt ECDH and master key decryption
    - On success: return device and master key
    - On failure: log and continue to next device
  - If all fail: return error with per-device failure reasons
- Integrate into all commands that need master key (init already handles single-device; this adds multi-device fallback to unlock, secret add, secret get, set-action, rotate)

**Testing:**
- Unit test: `test_device_selection_picks_first_enrolled` — mock scenario with 2 connected devices, 1 enrolled, verify enrolled one is selected
- Unit test: `test_device_selection_skips_failed` — mock scenario where first enrolled device fails ECDH, second succeeds
- Unit test: `test_device_selection_all_fail` — all enrolled devices fail, verify error contains all failure reasons

### [ ] Task 7.5: Notify module (D-Bus desktop notifications)

Implement desktop notifications for touch prompts.

**Work:**
- Add dependency: `zbus = "4"`
- Create `src/notify.rs`
- Implement `NotifyError` enum (DbusConnection, ServiceUnavailable, SendFailed)
- Implement `Notifier` struct:
  - `new() -> Result<Self>`: connect to D-Bus session bus
  - `notify_touch_required(device_name: Option<&str>) -> Result<u32>`: send notification via `org.freedesktop.Notifications.Notify` with critical urgency, no auto-dismiss, `security-high` icon
  - `close_notification(id: u32) -> Result<()>`: close via `CloseNotification`
- Graceful degradation: if D-Bus unavailable, log warning and continue
- Integrate into ECDH calls: before ECDH when touch policy is not Never, show notification; after ECDH, close notification

**Testing:**
- Unit test: `test_notifier_graceful_degradation` — when D-Bus is unavailable (e.g., in container without session bus), `Notifier::new()` returns error, which is logged and ignored
- Manual test: in a GNOME session, verify notification appears and dismisses after touch

### [ ] Task 7.6: Touch timeout implementation

Implement application-level timeout for ECDH operations when touch is required.

**Work:**
- Modify `PivManager::ecdh()` to support an optional timeout:
  - If `config.touch_timeout_secs > 0` and the slot's touch policy requires touch:
    - Spawn the ECDH operation on a separate thread
    - Join with a deadline of `touch_timeout_secs`
    - If deadline expires: return `PivError::TouchTimeout { timeout_secs }`
  - Otherwise: call ECDH directly (no timeout overhead for TouchPolicy::Never)
- Validate timeout bounds: minimum 5 seconds, maximum 120 seconds

**Testing:**
- Unit test: `test_touch_timeout_bounds` — verify timeout is clamped to [5, 120]
- Integration test: with `TouchPolicy::Never`, ECDH completes without timeout machinery (no regression)
- Manual test: generate key with `--touch-policy always`, verify timeout triggers if touch is withheld

### [ ] Task 7.7: Memory protection (mlock, PR_SET_DUMPABLE)

Implement process-level and per-allocation memory protection.

**Work:**
- Create `src/memory.rs`
- Implement `init_memory_protection()` called once at startup:
  - `prctl(PR_SET_DUMPABLE, 0)` — prevent ptrace/core dumps
  - Log result (warning on failure, not fatal)
- Implement `mlock_buffer(ptr, len)` and `munlock_buffer(ptr, len)` wrappers around libc `mlock`/`munlock`
- Apply `mlock` to `MasterKey` and `SecretValue` allocations (explore using a custom allocator wrapper or explicit lock/unlock in crypto functions)
- Log warning if `mlock` fails (RLIMIT_MEMLOCK too low) — defense-in-depth, not fatal
- Call `init_memory_protection()` in `main()` before any crypto operations

**Testing:**
- Unit test: `test_pr_set_dumpable` — after calling init, verify `prctl(PR_GET_DUMPABLE)` returns 0
- Unit test: `test_mlock_small_buffer` — mlock a small buffer, verify no error (may fail in restricted environments — test should handle both cases)
- Integration test: verify `cargo test` still passes with memory protection enabled
