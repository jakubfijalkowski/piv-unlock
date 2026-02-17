# Testing Specification

## Overview

This specification describes the testing strategy for `piv-keyring-unlock`. The project uses a two-tier testing approach:

1. **Unit tests** — Pure software tests with no hardware dependency. Defined alongside each module in their respective specifications (`crypto-module.md`, `secret-management.md`, etc.). Run with `cargo test`.
2. **Integration tests** — Tests against a real YubiKey device with factory-default credentials. Gated behind the `integration` Cargo feature flag. Run with `cargo test --features integration`.

Integration tests use a **real YubiKey** connected to the host (accessed via pcscd socket forwarding in the dev container). There is no mock device layer. The YubiKey must be in factory-default state with default PIN, PUK, and management key.

## Test Device Requirements

### Hardware

A physical YubiKey (series 4 or 5) with PIV support must be connected and accessible via PC/SC. The host must have `pcscd` running (`systemctl start pcscd.socket`). Inside the dev container, the pcscd socket is bind-mounted from the host (see `dev-environment.md`).

Only **one** YubiKey should be connected during integration test runs. Multi-device tests (e.g., `device add` workflow that requires two devices) are excluded from automated integration tests and documented as manual test procedures.

### Factory-Default Credentials

Integration tests assume the device has the following factory-default credentials, as documented by [Yubico](https://developers.yubico.com/PIV/Introduction/YubiKey_and_PIV.html):

| Credential | Default Value | Format |
|------------|---------------|--------|
| PIN | `123456` | 6-8 ASCII digits |
| PUK | `12345678` | 6-8 ASCII digits |
| Management Key | `010203040506070801020304050607080102030405060708` | 24-byte hex (3DES on firmware ≤5.6, AES-192 on firmware 5.7+) |

PIN retry counter: 3 attempts (hardware default).
PUK retry counter: 3 attempts (hardware default).
Management key retry: 3 attempts before lockout.

### Test Constants

Located in `src/piv/test_defaults.rs`, gated behind `#[cfg(all(test, feature = "integration"))]` at the module level in `src/piv/mod.rs`:

```rust
/// Default YubiKey PIV PIN (factory default: "123456")
pub const PIN: &[u8] = b"123456";

/// Default YubiKey PIV PUK (factory default: "12345678")
#[allow(dead_code)]
pub const PUK: &[u8] = b"12345678";

/// Default management key bytes (used for both 3DES and AES-192)
#[allow(dead_code)]
pub const MGMT_KEY_BYTES: [u8; 24] = [
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
];
```

Note: `PUK` and `MGMT_KEY_BYTES` are `#[allow(dead_code)]` because they are not currently used by any integration test. The test harness uses `MgmKey::get_default(&yubikey)` instead of constructing from `MGMT_KEY_BYTES` directly.

### Dedicated Test Slot: R20

Integration tests use **slot R20** (the last retired PIV slot) instead of the application's production slot R1. This prevents test runs from interfering with any real enrollment data in R1 and provides a clear separation between test and production key material.

The test harness overrides `PivConfig::slot` to `RetiredSlotId::R20` for all integration test operations. Production code uses R1 by default (see `piv-management.md`).

### Fail-Fast on Non-Default State

Before running any destructive operations (key generation, PIN changes), the integration test harness verifies that the device is in factory-default state by attempting authentication with the default management key (via `MgmKey::get_default()`). If this fails, the test suite **panics immediately** with a clear error message:

```
Integration test requires a YubiKey with factory-default management key.
Authentication failed: <error>. Reset with: ykman piv reset
```

This prevents tests from accidentally consuming PIN/management key retry attempts on a production YubiKey.

## Cargo Feature Flag

Integration tests are gated behind the `integration` feature:

```toml
[features]
integration = []
```

Integration test modules and their support files use a compound gate:

```rust
#[cfg(all(test, feature = "integration"))]
mod integration_tests {
    // ...
}
```

The `all(test, feature = "integration")` compound gate ensures the code is only compiled when both running tests AND the `integration` feature is enabled. The test harness modules in `src/piv/mod.rs` use the same gate:

```rust
#[cfg(all(test, feature = "integration"))]
pub mod test_defaults;
#[cfg(all(test, feature = "integration"))]
pub mod test_harness;
```

This ensures:
- `cargo test` — Runs only unit tests (no hardware required, safe in CI)
- `cargo test --features integration` — Runs unit tests AND integration tests (requires connected YubiKey)

## Integration Test Harness

### Test Setup Module

A shared test harness module (`src/piv/test_harness.rs`) provides common setup for integration tests:

```rust
use super::types::PivConfig;
use yubikey::piv::RetiredSlotId;
use yubikey::{MgmKey, PinPolicy, TouchPolicy, YubiKey};

/// Slot used for integration tests (R20 to avoid interfering with production R1)
pub const TEST_SLOT: RetiredSlotId = RetiredSlotId::R20;

/// Returns a PivConfig configured for integration testing (slot=R20)
pub fn test_piv_config() -> PivConfig {
    PivConfig {
        slot: TEST_SLOT,
        touch_timeout_secs: 15,
    }
}

/// Opens the first connected YubiKey and verifies it has factory-default credentials.
///
/// Panics with a descriptive message if:
/// - No YubiKey is connected
/// - The management key is not the factory default
pub fn open_test_yubikey() -> YubiKey {
    let mut yubikey = YubiKey::open().unwrap_or_else(|e| {
        panic!(
            "Integration test requires a connected YubiKey with factory-default credentials. \
             No YubiKey found: {e}"
        )
    });

    // Verify the management key is the factory default
    let default_mgm = MgmKey::get_default(&yubikey)
        .unwrap_or_else(|e| panic!("Failed to get default management key: {e}"));

    yubikey.authenticate(&default_mgm).unwrap_or_else(|e| {
        panic!(
            "Integration test requires a YubiKey with factory-default management key. \
             Authentication failed: {e}. \
             Reset with: ykman piv reset"
        )
    });

    yubikey
}

/// Generate a test key in the test slot (R20) using the default management key.
///
/// Returns the YubiKey (still open) and the generated public key.
/// Uses PinPolicy::Once and TouchPolicy::Never.
pub fn generate_test_key() -> (YubiKey, p256::PublicKey) {
    use super::manager::PivManager;

    let mut yk = open_test_yubikey();
    let config = test_piv_config();
    let manager = PivManager::with_config(config);

    let default_mgm = MgmKey::get_default(&yk).expect("Failed to get default mgm key");
    let pubkey = manager
        .generate_key(&mut yk, &default_mgm, PinPolicy::Once, TouchPolicy::Never)
        .expect("Failed to generate test key");

    (yk, pubkey)
}
```

Key differences from a naive harness:
- **`test_piv_config()`** returns a `PivConfig` with only `slot` and `touch_timeout_secs` fields (no `pin_policy` or `touch_policy` — those are passed to `generate_key()` directly).
- **`open_test_yubikey()`** uses `MgmKey::get_default(&yubikey)` which auto-detects the correct algorithm (3DES vs AES) based on firmware version, rather than hardcoding `MgmKey::new(MGMT_KEY_BYTES)`.
- **`generate_test_key()`** takes no parameters — it always uses `PinPolicy::Once` and `TouchPolicy::Never`. Returns a `(YubiKey, p256::PublicKey)` tuple so callers get both the open YubiKey handle and the generated public key. Tests that need different policies generate keys directly via `PivManager::generate_key()`.

The test harness module also contains its own test:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_test_yubikey() {
        let _yk = open_test_yubikey();
    }
}
```

### Test Isolation

Each integration test that generates keys or modifies PIV state operates on slot R20. Since integration tests run sequentially by default in Rust's test runner (each test gets exclusive access to the YubiKey via PC/SC), no additional locking is needed. However, tests should not assume any particular prior state of slot R20 — each test that needs a key in R20 should generate one at the start.

Tests that modify PIN or management key state must restore the default values in cleanup. If a test fails mid-way and leaves the device in non-default state, subsequent tests will fail at the `open_test_yubikey()` check, clearly signaling the issue.

## Integration Test Categories

### 1. PIV Operations (`piv::manager` module)

These tests verify direct YubiKey interaction via the `piv` module. Located in `src/piv/manager.rs` under `mod integration_tests`.

#### 1.1 Device Discovery

```rust
#[test]
fn test_list_connected_yubikeys() {
    let manager = PivManager::new();
    let devices = manager.list_connected().expect("Failed to list devices");
    assert!(!devices.is_empty(), "Expected at least 1 connected YubiKey");
    assert_ne!(devices[0].serial, Serial(0), "Serial should be non-zero");
}
```

Uses `PivManager::new()` (default config with production slot R1) since `list_connected()` is slot-independent.

#### 1.2 Open by Serial

```rust
#[test]
fn test_open_by_serial() {
    let manager = PivManager::new();
    let devices = manager.list_connected().expect("Failed to list devices");
    assert!(!devices.is_empty());

    let serial = devices[0].serial;
    let _yk = manager.open(serial).expect("Failed to open by serial");
}
```

#### 1.3 Open Nonexistent Serial

```rust
#[test]
fn test_open_nonexistent_serial() {
    let manager = PivManager::new();
    let result = manager.open(Serial(0));
    assert!(
        matches!(result, Err(PivError::DeviceNotFound(_))),
        "Expected DeviceNotFound for serial 0, got: {result:?}"
    );
}
```

#### 1.4 Check Empty Slot

```rust
#[test]
fn test_check_empty_slot() {
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);
    let mut yk = test_harness::open_test_yubikey();
    // On a factory-default YubiKey, R20 should be empty
    // (unless a previous test left a key there)
    let result = manager.check_slot(&mut yk);
    // Either None (empty) or Some (key from previous test) — both are valid
    assert!(result.is_ok(), "check_slot failed: {result:?}");
}
```

#### 1.5 Key Generation

```rust
#[test]
fn test_generate_ecc_p256_key() {
    use elliptic_curve::sec1::ToEncodedPoint;

    let (_yk, pubkey) = test_harness::generate_test_key();
    // Verify uncompressed SEC1 point: 65 bytes starting with 0x04
    let encoded = pubkey.to_encoded_point(false);
    let bytes = encoded.as_bytes();
    assert_eq!(bytes.len(), 65, "Uncompressed P-256 point should be 65 bytes");
    assert_eq!(bytes[0], 0x04, "Uncompressed point should start with 0x04");
}
```

Uses `generate_test_key()` which returns `(YubiKey, p256::PublicKey)`.

#### 1.6 Key Generation with Wrong Management Key

```rust
#[test]
fn test_generate_key_wrong_mgm() {
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);
    let mut yk = test_harness::open_test_yubikey();

    // Create a wrong management key (non-default, with distinct 8-byte sub-keys)
    let wrong_bytes: [u8; 24] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    ];
    let wrong_mgm = MgmKey::from_bytes(wrong_bytes, Some(yubikey::MgmAlgorithmId::ThreeDes))
        .expect("Failed to create wrong mgm key");

    let result = manager.generate_key(
        &mut yk, &wrong_mgm, yubikey::PinPolicy::Once, yubikey::TouchPolicy::Never,
    );
    assert!(
        matches!(result, Err(PivError::WrongMgmKey)),
        "Expected WrongMgmKey, got: {result:?}"
    );
}
```

#### 1.7 Slot Inspection

```rust
#[test]
fn test_check_slot_returns_key_info() {
    let (mut yk, _pubkey) = test_harness::generate_test_key();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);

    let result = manager.check_slot(&mut yk).expect("check_slot failed");
    let (pk, _info) = result.expect("Expected Some for populated slot");
    // Public key should match what was generated
    assert_eq!(pk, _pubkey);
}
```

Verifies `check_slot()` returns the same public key that was generated. Does not check algorithm or policy fields on `SlotInfo` — `SlotInfo` only contains `pin_policy`.

#### 1.8 ECDH Key Agreement

```rust
#[test]
fn test_ecdh_with_yubikey() {
    use p256::ecdh::EphemeralSecret;
    use rand::rngs::OsRng;

    // Generate device key in R20
    let (mut yk, device_pubkey) = test_harness::generate_test_key();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);

    // Create ephemeral key pair
    let ephemeral_sk = EphemeralSecret::try_from_rng(&mut OsRng)
        .expect("Failed to generate ephemeral secret");
    let ephemeral_pk = PublicKey::from(&ephemeral_sk);

    // Perform hardware ECDH (with PIN since default is PinPolicy::Once)
    let hw_shared = manager
        .ecdh(&mut yk, Some(crate::piv::test_defaults::PIN), &ephemeral_pk)
        .expect("Hardware ECDH failed");

    // Perform software ECDH for comparison
    let sw_shared = ephemeral_sk.diffie_hellman(&device_pubkey);

    // Both shared secrets should match
    assert_eq!(
        hw_shared.raw_secret_bytes(),
        sw_shared.raw_secret_bytes(),
        "Hardware and software ECDH results should match"
    );
}
```

Uses `p256::ecdh::EphemeralSecret` (not `p256::SecretKey`) for the ephemeral side.

#### 1.9 ECDH Without PIN (PinPolicy::Never)

```rust
#[test]
fn test_ecdh_without_pin() {
    use p256::ecdh::EphemeralSecret;
    use rand::rngs::OsRng;
    use yubikey::PinPolicy;

    // Generate key with PinPolicy::Never (manually, not via generate_test_key)
    let mut yk = test_harness::open_test_yubikey();
    let config = PivConfig {
        slot: test_harness::TEST_SLOT,
        touch_timeout_secs: 15,
    };
    let manager = PivManager::with_config(config);

    let default_mgm = MgmKey::get_default(&yk).expect("Failed to get default mgm key");
    let device_pubkey = manager
        .generate_key(&mut yk, &default_mgm, PinPolicy::Never, yubikey::TouchPolicy::Never)
        .expect("Key gen failed");

    // ECDH without PIN
    let ephemeral_sk = EphemeralSecret::try_from_rng(&mut OsRng)
        .expect("Failed to generate ephemeral secret");
    let ephemeral_pk = PublicKey::from(&ephemeral_sk);
    let hw_shared = manager
        .ecdh(&mut yk, None, &ephemeral_pk)
        .expect("ECDH without PIN failed");

    let sw_shared = ephemeral_sk.diffie_hellman(&device_pubkey);
    assert_eq!(hw_shared.raw_secret_bytes(), sw_shared.raw_secret_bytes());
}
```

This test generates the key manually (not via `generate_test_key()`) because it needs `PinPolicy::Never` instead of the default `PinPolicy::Once`.

#### 1.10 PIN Verification Failure

```rust
#[test]
fn test_wrong_pin_returns_error() {
    use p256::ecdh::EphemeralSecret;
    use rand::rngs::OsRng;

    let (mut yk, _) = test_harness::generate_test_key();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);

    let ephemeral_sk = EphemeralSecret::try_from_rng(&mut OsRng)
        .expect("Failed to generate ephemeral secret");
    let ephemeral_pk = PublicKey::from(&ephemeral_sk);

    // Attempt ECDH with wrong PIN
    let result = manager.ecdh(&mut yk, Some(b"000000"), &ephemeral_pk);
    assert!(
        matches!(result, Err(PivError::WrongPin { .. })),
        "Expected WrongPin, got: {result:?}"
    );

    // Verify correct PIN still works (resets retry counter)
    let result = manager.ecdh(&mut yk, Some(crate::piv::test_defaults::PIN), &ephemeral_pk);
    assert!(result.is_ok(), "Correct PIN should succeed after wrong PIN");
}
```

#### 1.11 PIN Change and Restore

```rust
#[test]
fn test_change_pin_and_restore() {
    use p256::ecdh::EphemeralSecret;
    use rand::rngs::OsRng;

    // Generate key with PinPolicy::Once so ECDH requires PIN
    let (mut yk, device_pubkey) = test_harness::generate_test_key();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);
    let default_pin = crate::piv::test_defaults::PIN;
    let new_pin = b"654321";

    // Change PIN directly via yubikey crate
    yk.change_pin(default_pin, new_pin).expect("Failed to change PIN");

    // Verify ECDH works with new PIN
    let ephemeral_sk = EphemeralSecret::try_from_rng(&mut OsRng)
        .expect("Failed to generate ephemeral secret");
    let ephemeral_pk = PublicKey::from(&ephemeral_sk);
    let hw_shared = manager
        .ecdh(&mut yk, Some(new_pin), &ephemeral_pk)
        .expect("ECDH with new PIN failed");
    let sw_shared = ephemeral_sk.diffie_hellman(&device_pubkey);
    assert_eq!(hw_shared.raw_secret_bytes(), sw_shared.raw_secret_bytes());

    // Restore default PIN
    yk.change_pin(new_pin, default_pin).expect("Failed to restore default PIN");
}
```

PIN changes are performed directly via `yk.change_pin()` (the `yubikey` crate method), not through `PivManager` (which has no `change_pin` method).

#### 1.12 Management Key Change and Restore

```rust
#[test]
fn test_change_mgm_key_and_restore() {
    let mut yk = test_harness::open_test_yubikey();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);

    let default_mgm = MgmKey::get_default(&yk).expect("Failed to get default mgm key");

    // Create a new management key (3DES needs three distinct 8-byte sub-keys)
    let new_bytes = [
        8, 7, 6, 5, 4, 3, 2, 1, 9, 8, 7, 6, 5, 4, 3, 2, 10, 9, 8, 7, 6, 5, 4, 3,
    ];
    let new_mgm = MgmKey::from_bytes(new_bytes, Some(yubikey::MgmAlgorithmId::ThreeDes))
        .expect("Failed to create new mgm key");

    // Change management key directly via yubikey crate
    yk.authenticate(&default_mgm).expect("Failed to authenticate with default mgm key");
    new_mgm.set_manual(&mut yk, false).expect("Failed to set new mgm key");

    // Verify new key authenticates (generate_key requires auth)
    let pubkey = manager
        .generate_key(&mut yk, &new_mgm, yubikey::PinPolicy::Once, yubikey::TouchPolicy::Never)
        .expect("Key gen with new mgm key failed");
    assert_eq!(
        pubkey.to_encoded_point(false).as_bytes().len(), 65,
        "Generated key should be 65 bytes uncompressed"
    );

    // Restore default management key
    yk.authenticate(&new_mgm).expect("Failed to authenticate with new mgm key");
    default_mgm.set_manual(&mut yk, false).expect("Failed to restore default mgm key");

    // Verify default key works again
    yk.authenticate(&default_mgm).expect("Default mgm key should work after restore");
}
```

Management key changes are performed directly via `yk.authenticate()` + `mgm_key.set_manual()` (the `yubikey` crate methods), not through `PivManager` (which has no `change_mgm_key` method).

### 2. Crypto + PIV Round-Trip (End-to-End Encryption)

These tests verify the complete ECIES encryption flow using hardware ECDH on the YubiKey for decryption. Located in `src/crypto/ecies.rs` under `mod integration_tests`.

#### 2.1 Master Key Encrypt/Decrypt via Hardware ECDH

```rust
#[test]
fn test_ecies_roundtrip_with_hardware_ecdh() {
    let (mut yk, device_pubkey) = test_harness::generate_test_key();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);

    // Generate and encrypt a master key to the device
    let master_key = generate_master_key();
    let encrypted =
        encrypt_for_pubkey(&master_key[..], &device_pubkey).expect("encrypt failed");

    // Parse ephemeral public key for hardware ECDH
    let ephemeral_pk = parse_ephemeral_pubkey(&encrypted).expect("parse pk failed");

    // Hardware ECDH (requires PIN for default PinPolicy::Once)
    let shared_secret = manager
        .ecdh(&mut yk, Some(crate::piv::test_defaults::PIN), &ephemeral_pk)
        .expect("hardware ECDH failed");

    // Decrypt with the hardware-derived shared secret
    let decrypted =
        decrypt_with_shared_secret(&encrypted, &shared_secret).expect("decrypt failed");

    assert_eq!(&master_key[..], &decrypted[..]);
}
```

Uses `generate_test_key()` which returns the `(YubiKey, PublicKey)` tuple.

#### 2.2 Full Secret Lifecycle via Hardware

```rust
#[test]
fn test_full_secret_lifecycle_with_hardware() {
    let (mut yk, device_pubkey) = test_harness::generate_test_key();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);

    // 1. Generate master key and encrypt for device
    let master_key = generate_master_key();
    let encrypted_mk =
        encrypt_for_pubkey(&master_key[..], &device_pubkey).expect("encrypt mk failed");

    // 2. Encrypt a secret with the master key (no action)
    let secret_value = b"my-gnome-keyring-password";
    let encrypted_secret = encrypt_secret(&master_key, "gnome-keyring", 1, None, secret_value)
        .expect("encrypt secret failed");

    // 3. Drop the master key (simulate it not being in memory)
    drop(master_key);

    // 4. Recover master key via hardware ECDH
    let ephemeral_pk = parse_ephemeral_pubkey(&encrypted_mk).expect("parse pk");
    let shared_secret = manager
        .ecdh(&mut yk, Some(crate::piv::test_defaults::PIN), &ephemeral_pk)
        .expect("ECDH failed");
    let recovered_mk =
        decrypt_with_shared_secret(&encrypted_mk, &shared_secret).expect("decrypt mk failed");

    // 5. Decrypt the secret with recovered master key
    let decrypted_secret =
        decrypt_secret(&recovered_mk, "gnome-keyring", 1, None, &encrypted_secret)
            .expect("decrypt secret failed");

    assert_eq!(&decrypted_secret[..], secret_value);
}
```

Note: This test uses `action: None` (no action command bound to the secret), unlike the spec's previous version which used a `Vec<String>` action. The `encrypt_secret`/`decrypt_secret` functions take `action_json: Option<&str>` — the `None` case tests the simplest lifecycle path.

### 3. Vault Init (CLI module)

These tests verify vault initialization with a real YubiKey. Located in `src/cli/init.rs` under `mod integration_tests`. They use a non-interactive helper function (`run_non_interactive`) that skips all prompts.

#### 3.1 Non-Interactive Init Helper

```rust
/// Non-interactive init for testing: skips all prompts
#[cfg(all(test, feature = "integration"))]
pub fn run_non_interactive(vault_path: &Path, piv: &PivManager, device_name: &str) -> Result<()> {
    use crate::vault::Device;

    if vault_path.exists() {
        bail!("Vault already exists at {}", vault_path.display());
    }

    let devices = piv.list_connected().context("Failed to list connected YubiKeys")?;
    if devices.is_empty() {
        bail!("No YubiKey connected");
    }

    let selected = &devices[0];
    let serial = selected.serial;

    let public_key = if let Some(ref pk) = selected.public_key {
        *pk
    } else {
        let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;
        let mgm_key = yubikey::MgmKey::get_default(&yubikey)
            .context("Failed to get default management key")?;
        piv.generate_key(
            &mut yubikey, &mgm_key,
            yubikey::PinPolicy::Once, yubikey::TouchPolicy::Never,
        ).context("Failed to generate key")?
    };

    let master_key = crypto::generate_master_key();
    let encrypted = crypto::encrypt_for_pubkey(master_key.as_ref(), &public_key)
        .context("Failed to encrypt master key")?;
    let fingerprint = crypto::fingerprint(&public_key);

    let mut vault = Vault::new();
    vault.set_device(Device {
        serial: u32::from(serial),
        name: device_name.to_string(),
        enrolled_at: chrono::Utc::now(),
        public_key_fingerprint: fingerprint,
        encrypted_master_key: encrypted,
    });

    vault.save_to(vault_path).context("Failed to save vault")?;
    Ok(())
}
```

#### 3.2 Vault Init Creates Vault

```rust
#[test]
fn test_init_creates_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    let piv = PivManager::with_config(test_harness::test_piv_config());

    // Ensure key exists in test slot
    test_harness::generate_test_key();

    run_non_interactive(&vault_path, &piv, "Test Key").expect("init should succeed");

    // Verify vault file exists
    assert!(vault_path.exists());

    // Load and verify structure
    let vault = Vault::load_from(&vault_path).expect("load vault");
    assert_eq!(vault.version, Vault::VERSION);
    assert_eq!(vault.devices.len(), 1);
    assert!(!vault.devices[0].name.is_empty());
    assert!(!vault.devices[0].public_key_fingerprint.is_empty());
    assert!(!vault.master_key_id.is_empty());
}
```

#### 3.3 Vault Init Fails if Vault Exists

```rust
#[test]
fn test_init_fails_if_vault_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.json");
    let piv = PivManager::with_config(test_harness::test_piv_config());

    test_harness::generate_test_key();

    // Create vault first
    run_non_interactive(&vault_path, &piv, "Test Key").expect("first init");

    // Second init should fail
    let result = run_non_interactive(&vault_path, &piv, "Test Key 2");
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("already exists"));
}
```

### 4. Error Path Tests

Located in `src/crypto/ecies.rs` under `mod integration_tests`.

#### 4.1 ECDH with Wrong Ephemeral Key Produces Incorrect Shared Secret

```rust
#[test]
fn test_ecdh_wrong_ephemeral_key_decryption_fails() {
    let (mut yk, device_pubkey) = test_harness::generate_test_key();
    let config = test_harness::test_piv_config();
    let manager = PivManager::with_config(config);

    // Encrypt a master key
    let master_key = generate_master_key();
    let encrypted =
        encrypt_for_pubkey(&master_key[..], &device_pubkey).expect("encrypt failed");

    // Generate a DIFFERENT ephemeral key and use it for ECDH
    let wrong_sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen");
    let wrong_pk = wrong_sk.public_key();

    let shared_secret = manager
        .ecdh(&mut yk, Some(crate::piv::test_defaults::PIN), &wrong_pk)
        .expect("ECDH with wrong key should still succeed at protocol level");

    // Decryption should fail because shared secret doesn't match
    let result = decrypt_with_shared_secret(&encrypted, &shared_secret);
    assert!(
        matches!(result, Err(CryptoError::DecryptionFailed)),
        "Expected DecryptionFailed, got: {result:?}"
    );
}
```

#### 4.2 ECDH on Empty Slot Fails

```rust
#[test]
fn test_ecdh_on_empty_slot_fails() {
    let mut yk = test_harness::open_test_yubikey();
    // Point at R19 which should be empty
    let config = PivConfig {
        slot: yubikey::piv::RetiredSlotId::R19,
        touch_timeout_secs: 15,
    };
    let manager = PivManager::with_config(config);

    // Check that the slot is empty
    let slot_check = manager.check_slot(&mut yk);
    // If R19 happens to have a key, skip this test
    if let Ok(Some(_)) = slot_check {
        return; // Slot not empty, can't test
    }

    // Generate a random pubkey to try ECDH with
    let sk = p256::SecretKey::try_from_rng(&mut OsRng).expect("keygen");
    let pk = sk.public_key();

    // ECDH on empty slot should fail
    let result = manager.ecdh(&mut yk, Some(crate::piv::test_defaults::PIN), &pk);
    assert!(result.is_err(), "ECDH on empty slot should fail");
}
```

This test uses slot R19 (not R20) to test against an empty slot, and gracefully skips if R19 happens to contain a key from some other use.

## Integration Test Inventory

| # | Test Name | Module | File | What It Verifies |
|---|-----------|--------|------|-----------------|
| 1 | `test_open_test_yubikey` | `piv::test_harness` | `src/piv/test_harness.rs` | Test harness can open a YubiKey |
| 2 | `test_list_connected_yubikeys` | `piv::manager` | `src/piv/manager.rs` | Device enumeration via PC/SC |
| 3 | `test_open_by_serial` | `piv::manager` | `src/piv/manager.rs` | Open specific YubiKey by serial |
| 4 | `test_open_nonexistent_serial` | `piv::manager` | `src/piv/manager.rs` | DeviceNotFound for serial 0 |
| 5 | `test_check_empty_slot` | `piv::manager` | `src/piv/manager.rs` | Slot inspection on potentially empty slot |
| 6 | `test_generate_ecc_p256_key` | `piv::manager` | `src/piv/manager.rs` | P-256 key generation, SEC1 format |
| 7 | `test_generate_key_wrong_mgm` | `piv::manager` | `src/piv/manager.rs` | WrongMgmKey error on bad auth |
| 8 | `test_check_slot_returns_key_info` | `piv::manager` | `src/piv/manager.rs` | Slot inspection returns correct pubkey |
| 9 | `test_ecdh_with_yubikey` | `piv::manager` | `src/piv/manager.rs` | Hardware ECDH matches software ECDH |
| 10 | `test_ecdh_without_pin` | `piv::manager` | `src/piv/manager.rs` | ECDH with PinPolicy::Never |
| 11 | `test_wrong_pin_returns_error` | `piv::manager` | `src/piv/manager.rs` | WrongPin error and retry counter |
| 12 | `test_change_pin_and_restore` | `piv::manager` | `src/piv/manager.rs` | PIN change via yubikey crate + restore |
| 13 | `test_change_mgm_key_and_restore` | `piv::manager` | `src/piv/manager.rs` | Mgm key change via yubikey crate + restore |
| 14 | `test_ecies_roundtrip_with_hardware_ecdh` | `crypto::ecies` | `src/crypto/ecies.rs` | ECIES master key round-trip with hardware |
| 15 | `test_full_secret_lifecycle_with_hardware` | `crypto::ecies` | `src/crypto/ecies.rs` | Full encrypt→ECDH→decrypt lifecycle |
| 16 | `test_ecdh_wrong_ephemeral_key_decryption_fails` | `crypto::ecies` | `src/crypto/ecies.rs` | Wrong ephemeral key → DecryptionFailed |
| 17 | `test_ecdh_on_empty_slot_fails` | `crypto::ecies` | `src/crypto/ecies.rs` | ECDH on empty R19 slot fails |
| 18 | `test_init_creates_vault` | `cli::init` | `src/cli/init.rs` | Vault creation with real YubiKey |
| 19 | `test_init_fails_if_vault_exists` | `cli::init` | `src/cli/init.rs` | Duplicate init is rejected |

Total: **19 integration test functions** (1 in test_harness, 12 in piv::manager, 4 in crypto::ecies, 2 in cli::init).

## Unit Test Cross-References

The following specifications define their own unit tests. These tests run without hardware as part of `cargo test`:

| Specification | Test Section | What It Covers |
|---------------|-------------|----------------|
| `crypto-module.md` | "Test Vectors" | ECIES round-trip, secret encryption round-trip, AAD binding, AAD action substitution, fingerprint consistency |
| `secret-management.md` | (inline code) | Vault serialization, secret entry serialization, action type serialization |
| `piv-management.md` | (inline code) | Hex decoding, management key parsing (all algorithms), length mismatch errors, touch timeout clamping |

Unit tests use software-generated P-256 key pairs to simulate the YubiKey's role. This is valid because the ECDH math is identical — the YubiKey performs the same scalar multiplication, just in hardware.

## Dev Environment Changes

### Justfile Recipes

The justfile has dedicated recipes for unit and integration tests:

```just
# Run unit tests inside the container (no YubiKey required)
test:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test

# Run integration tests inside the container (requires YubiKey with default credentials)
test-integration:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test --features integration
```

The `just test` recipe runs only unit tests. The `just test-integration` recipe runs the full suite including hardware tests.

### Container Image

No changes to the Containerfile are required for integration tests. The `pcsclite` client library is already installed, and the pcscd socket is already bind-mounted in the compose configuration (see `dev-environment.md`).

### Host Prerequisites for Integration Tests

In addition to the standard dev environment prerequisites (see `dev-environment.md`):

1. A physical YubiKey must be connected via USB
2. The YubiKey's PIV applet must be in factory-default state (default PIN/PUK/management key)
3. If the YubiKey has been modified, reset it: `ykman piv reset`
4. `pcscd` must be running on the host: `systemctl start pcscd.socket`

## Manual Test Procedures

The following scenarios require multiple YubiKeys or interactive prompts and cannot be automated in the integration test suite. They are documented here for manual verification.

### Multi-Device Enrollment

**Prerequisite**: Two YubiKeys in factory-default state.

1. Initialize vault with first YubiKey: `piv-keyring-unlock init`
2. Add a secret: `piv-keyring-unlock secret add test-secret`
3. Enroll second YubiKey: `piv-keyring-unlock device add`
4. Remove first YubiKey physically
5. Retrieve secret with second YubiKey: `piv-keyring-unlock secret get test-secret --show`
6. Verify the secret value matches what was entered in step 2

### Master Key Rotation

**Prerequisite**: Vault with at least one enrolled YubiKey and one stored secret.

1. Note the current `master_key_id` in `vault.json`
2. Run: `piv-keyring-unlock rotate-master-key`
3. Verify `master_key_id` has changed in `vault.json`
4. Verify secrets are still retrievable: `piv-keyring-unlock secret get <id> --show`

### PIN Entry Flow

**Prerequisite**: YubiKey with `PinPolicy::Once`.

1. Run: `piv-keyring-unlock unlock`
2. Verify pinentry dialog appears
3. Enter correct PIN → verify unlock succeeds
4. Run again → verify PIN is NOT re-requested (once-per-session behavior)

### Touch Policy Flow

**Prerequisite**: YubiKey with key generated using `--touch-policy always`.

1. Run: `piv-keyring-unlock unlock`
2. Verify desktop notification appears ("YubiKey Touch Required")
3. Touch YubiKey → verify unlock succeeds
4. Do NOT touch → verify timeout error after configured timeout

### Device Removal Warning

1. Enroll two YubiKeys
2. Remove one: `piv-keyring-unlock device remove <serial>`
3. Verify warning about rotation is displayed
4. Verify remaining YubiKey still works

## Test Execution Summary

| Command | What Runs | Hardware Required | Typical Duration |
|---------|-----------|-------------------|-----------------|
| `just test` | Unit tests only | No | ~5 seconds |
| `just test-integration` | Unit + integration tests | Yes (1 YubiKey, default state) | ~30 seconds |
| Manual procedures | Multi-device, PIN/touch flows | Yes (1-2 YubiKeys) | ~10 minutes |
