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

```rust
/// Factory-default YubiKey PIV credentials for integration tests.
///
/// IMPORTANT: Never use these values in production. These are well-known
/// defaults intended only for testing with a factory-reset YubiKey.
pub mod test_defaults {
    /// Default PIN: "123456"
    pub const PIN: &[u8] = b"123456";

    /// Default PUK: "12345678"
    pub const PUK: &[u8] = b"12345678";

    /// Default management key (24 bytes, hex-encoded for reference):
    /// 010203040506070801020304050607080102030405060708
    pub const MGMT_KEY_BYTES: [u8; 24] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];
}
```

### Dedicated Test Slot: R20

Integration tests use **slot R20** (the last retired PIV slot) instead of the application's production slot R1. This prevents test runs from interfering with any real enrollment data in R1 and provides a clear separation between test and production key material.

The test harness overrides `PivConfig::slot` to `RetiredSlotId::R20` for all integration test operations. Production code uses R1 by default (see `piv-management.md`).

### Fail-Fast on Non-Default State

Before running any destructive operations (key generation, PIN changes), the integration test harness verifies that the device is in factory-default state by attempting authentication with the default management key. If this fails, the test suite **fails immediately** with a clear error message:

```
FATAL: YubiKey management key authentication failed with default key.
       The connected YubiKey does not appear to be in factory-default state.
       Integration tests require a YubiKey with default PIN/PUK/management key.
       Reset the device with: ykman piv reset
       Then re-run the tests.
```

This prevents tests from accidentally consuming PIN/management key retry attempts on a production YubiKey.

## Cargo Feature Flag

Integration tests are gated behind the `integration` feature:

```toml
[features]
integration = []
```

Test functions that require a YubiKey are annotated:

```rust
#[test]
#[cfg(feature = "integration")]
fn test_generate_key_in_slot() {
    // ...
}
```

This ensures:
- `cargo test` — Runs only unit tests (no hardware required, safe in CI)
- `cargo test --features integration` — Runs unit tests AND integration tests (requires connected YubiKey)

## Integration Test Harness

### Test Setup Module

A shared test harness module provides common setup and teardown for integration tests:

```rust
#[cfg(feature = "integration")]
pub mod test_harness {
    use crate::piv::{PivManager, PivConfig, RetiredSlotId, PinPolicy, TouchPolicy};
    use yubikey::{YubiKey, MgmKey};
    use super::test_defaults;

    /// The dedicated test slot (R20)
    pub const TEST_SLOT: RetiredSlotId = RetiredSlotId::R20;

    /// Create a PivConfig configured for testing (slot R20, no touch)
    pub fn test_piv_config() -> PivConfig {
        PivConfig {
            slot: TEST_SLOT,
            pin_policy: PinPolicy::Once,
            touch_policy: TouchPolicy::Never,
            touch_timeout_secs: 15,
        }
    }

    /// Open the first connected YubiKey and verify it has default credentials.
    ///
    /// Panics with a descriptive message if:
    /// - No YubiKey is connected
    /// - The default management key authentication fails
    pub fn open_test_yubikey() -> YubiKey {
        let mut yubikey = YubiKey::open()
            .expect("No YubiKey connected. Integration tests require a physical YubiKey.");

        // Verify default management key works
        let default_mgm = MgmKey::new(test_defaults::MGMT_KEY_BYTES)
            .expect("Failed to construct default management key");
        yubikey.authenticate(default_mgm)
            .expect(
                "YubiKey management key authentication failed with default key.\n\
                 The connected YubiKey does not appear to be in factory-default state.\n\
                 Reset with: ykman piv reset"
            );

        yubikey
    }

    /// Generate a test key in slot R20 and return the public key.
    ///
    /// Authenticates with default management key, generates ECC P-256 key
    /// with the specified policies.
    pub fn generate_test_key(
        yubikey: &mut YubiKey,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> p256::PublicKey {
        let piv = PivManager::with_config(test_piv_config());
        let default_mgm = MgmKey::new(test_defaults::MGMT_KEY_BYTES)
            .expect("Failed to construct default management key");
        piv.generate_key(yubikey, &default_mgm)
            .expect("Key generation in test slot R20 failed")
    }
}
```

### Test Isolation

Each integration test that generates keys or modifies PIV state operates on slot R20. Since integration tests run sequentially by default in Rust's test runner (each test gets exclusive access to the YubiKey via PC/SC), no additional locking is needed. However, tests should not assume any particular prior state of slot R20 — each test that needs a key in R20 should generate one at the start.

Tests that modify PIN or PUK state must restore the default values in cleanup. If a test fails mid-way and leaves the device in non-default state, subsequent tests will fail at the `open_test_yubikey()` check, clearly signaling the issue.

## Integration Test Categories

### 1. PIV Operations (`piv` module)

These tests verify direct YubiKey interaction via the `piv` module.

#### 1.1 Device Discovery

```rust
#[test]
#[cfg(feature = "integration")]
fn test_list_connected_yubikeys() {
    let piv = PivManager::with_config(test_harness::test_piv_config());
    let devices = piv.list_connected().expect("Failed to list devices");

    assert!(!devices.is_empty(), "Expected at least one connected YubiKey");

    let info = &devices[0];
    assert!(info.serial.to_string().len() > 0, "Serial should be non-empty");
}
```

#### 1.2 Key Generation

```rust
#[test]
#[cfg(feature = "integration")]
fn test_generate_ecc_p256_key() {
    let mut yubikey = test_harness::open_test_yubikey();
    let pubkey = test_harness::generate_test_key(
        &mut yubikey,
        PinPolicy::Once,
        TouchPolicy::Never,
    );

    // Verify key is on the P-256 curve (65-byte uncompressed SEC1 point)
    let sec1_bytes = pubkey.to_encoded_point(false);
    assert_eq!(sec1_bytes.len(), 65);
    assert_eq!(sec1_bytes.as_bytes()[0], 0x04); // uncompressed prefix
}
```

#### 1.3 Slot Inspection

```rust
#[test]
#[cfg(feature = "integration")]
fn test_check_slot_returns_key_info() {
    let mut yubikey = test_harness::open_test_yubikey();
    // Generate a key first
    test_harness::generate_test_key(&mut yubikey, PinPolicy::Once, TouchPolicy::Never);

    let piv = PivManager::with_config(test_harness::test_piv_config());
    let slot_info = piv.check_slot(&mut yubikey)
        .expect("Failed to check slot");

    assert!(slot_info.is_some(), "Expected key in test slot R20");
    let (pubkey, info) = slot_info.unwrap();
    assert_eq!(info.algorithm, AlgorithmId::EccP256);
}
```

#### 1.4 ECDH Key Agreement

```rust
#[test]
#[cfg(feature = "integration")]
fn test_ecdh_with_yubikey() {
    let mut yubikey = test_harness::open_test_yubikey();
    let device_pubkey = test_harness::generate_test_key(
        &mut yubikey,
        PinPolicy::Once,
        TouchPolicy::Never,
    );

    // Generate an ephemeral key pair (simulating the ECIES encryption side)
    let ephemeral_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let ephemeral_pk = ephemeral_sk.public_key();

    let piv = PivManager::with_config(test_harness::test_piv_config());

    // PIN is required (PinPolicy::Once), provide default PIN
    let shared_secret = piv.ecdh(
        &mut yubikey,
        Some(test_defaults::PIN),
        &ephemeral_pk,
    ).expect("ECDH failed");

    // The shared secret should be 32 bytes (P-256 x-coordinate)
    assert_eq!(shared_secret.raw_secret_bytes().len(), 32);

    // Verify: compute ECDH from the software side and compare
    let expected_shared = ephemeral_sk.diffie_hellman(&device_pubkey);
    assert_eq!(
        shared_secret.raw_secret_bytes().as_slice(),
        expected_shared.raw_secret_bytes().as_slice(),
        "Hardware ECDH result must match software ECDH result"
    );
}
```

#### 1.5 ECDH Without PIN (PinPolicy::Never)

```rust
#[test]
#[cfg(feature = "integration")]
fn test_ecdh_without_pin() {
    let mut yubikey = test_harness::open_test_yubikey();
    let _pubkey = test_harness::generate_test_key(
        &mut yubikey,
        PinPolicy::Never,
        TouchPolicy::Never,
    );

    let ephemeral_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let ephemeral_pk = ephemeral_sk.public_key();

    let piv = PivManager::with_config(test_harness::test_piv_config());

    // No PIN needed
    let result = piv.ecdh(&mut yubikey, None, &ephemeral_pk);
    assert!(result.is_ok(), "ECDH without PIN should succeed when PinPolicy::Never");
}
```

#### 1.6 PIN Verification Failure

```rust
#[test]
#[cfg(feature = "integration")]
fn test_wrong_pin_returns_error() {
    let mut yubikey = test_harness::open_test_yubikey();
    let _pubkey = test_harness::generate_test_key(
        &mut yubikey,
        PinPolicy::Always,
        TouchPolicy::Never,
    );

    let ephemeral_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let ephemeral_pk = ephemeral_sk.public_key();

    let piv = PivManager::with_config(test_harness::test_piv_config());

    // Wrong PIN
    let result = piv.ecdh(&mut yubikey, Some(b"000000"), &ephemeral_pk);
    assert!(result.is_err());
    match result.unwrap_err() {
        PivError::WrongPin { attempts_remaining } => {
            assert!(attempts_remaining <= 2, "Should have fewer remaining attempts");
        }
        other => panic!("Expected WrongPin error, got: {:?}", other),
    }

    // Restore: authenticate with correct PIN to reset retry counter
    // (PIN retry counter resets on successful verification)
    let _ok = piv.ecdh(&mut yubikey, Some(test_defaults::PIN), &ephemeral_pk)
        .expect("Correct PIN should succeed and reset retry counter");
}
```

#### 1.7 Management Key Change and Restore

```rust
#[test]
#[cfg(feature = "integration")]
fn test_change_mgm_key_and_restore() {
    let mut yubikey = test_harness::open_test_yubikey();
    let piv = PivManager::with_config(test_harness::test_piv_config());

    let default_mgm = MgmKey::new(test_defaults::MGMT_KEY_BYTES).unwrap();
    let new_key_bytes: [u8; 24] = [
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11,
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11,
    ];
    let new_mgm = MgmKey::new(new_key_bytes).unwrap();

    // Change to non-default key
    piv.change_mgm_key(&mut yubikey, &default_mgm, &new_mgm)
        .expect("Change management key failed");

    // Verify new key works by re-authenticating
    yubikey.authenticate(new_mgm.clone())
        .expect("New management key should authenticate");

    // Restore default key
    piv.change_mgm_key(&mut yubikey, &new_mgm, &default_mgm)
        .expect("Restore default management key failed");

    // Verify default key works again
    yubikey.authenticate(default_mgm)
        .expect("Default management key should authenticate after restore");
}
```

#### 1.8 PIN Change and Restore

```rust
#[test]
#[cfg(feature = "integration")]
fn test_change_pin_and_restore() {
    let mut yubikey = test_harness::open_test_yubikey();
    let piv = PivManager::with_config(test_harness::test_piv_config());

    let new_pin = b"654321";

    // Change PIN
    piv.change_pin(&mut yubikey, test_defaults::PIN, new_pin)
        .expect("Change PIN failed");

    // Generate key and test with new PIN
    let _pubkey = test_harness::generate_test_key(
        &mut yubikey,
        PinPolicy::Once,
        TouchPolicy::Never,
    );
    let ephemeral_sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let piv2 = PivManager::with_config(test_harness::test_piv_config());
    let result = piv2.ecdh(&mut yubikey, Some(new_pin), &ephemeral_sk.public_key());
    assert!(result.is_ok(), "ECDH with new PIN should succeed");

    // Restore default PIN
    piv.change_pin(&mut yubikey, new_pin, test_defaults::PIN)
        .expect("Restore default PIN failed");
}
```

### 2. Crypto + PIV Round-Trip (End-to-End Encryption)

These tests verify the complete ECIES encryption flow using hardware ECDH on the YubiKey for decryption.

#### 2.1 Master Key Encrypt/Decrypt via Hardware ECDH

```rust
#[test]
#[cfg(feature = "integration")]
fn test_ecies_roundtrip_with_hardware_ecdh() {
    let mut yubikey = test_harness::open_test_yubikey();
    let device_pubkey = test_harness::generate_test_key(
        &mut yubikey,
        PinPolicy::Once,
        TouchPolicy::Never,
    );

    // Encrypt a master key to the device's public key (pure software)
    let master_key = crypto::generate_master_key();
    let encrypted = crypto::encrypt_for_pubkey(&master_key, &device_pubkey)
        .expect("ECIES encryption failed");

    // Parse the ephemeral public key from encrypted data
    let ephemeral_pk = crypto::parse_ephemeral_pubkey(&encrypted)
        .expect("Failed to parse ephemeral pubkey");

    // Perform ECDH on the YubiKey (hardware) to get the shared secret
    let piv = PivManager::with_config(test_harness::test_piv_config());
    let shared_secret = piv.ecdh(
        &mut yubikey,
        Some(test_defaults::PIN),
        &ephemeral_pk,
    ).expect("Hardware ECDH failed");

    // Decrypt the master key using the hardware-derived shared secret
    let decrypted = crypto::decrypt_with_shared_secret(&encrypted, &shared_secret)
        .expect("ECIES decryption failed");

    assert_eq!(&master_key[..], &decrypted[..], "Decrypted master key must match original");
}
```

#### 2.2 Full Secret Lifecycle via Hardware

```rust
#[test]
#[cfg(feature = "integration")]
fn test_full_secret_lifecycle_with_hardware() {
    let mut yubikey = test_harness::open_test_yubikey();
    let device_pubkey = test_harness::generate_test_key(
        &mut yubikey,
        PinPolicy::Once,
        TouchPolicy::Never,
    );

    // 1. Generate master key and encrypt for device
    let master_key = crypto::generate_master_key();
    let encrypted_mk = crypto::encrypt_for_pubkey(&master_key, &device_pubkey)
        .expect("Failed to encrypt master key");

    // 2. Encrypt a secret with the master key
    let secret_id = "test-secret";
    let secret_value = b"super-secret-password-42";
    let version = 1u32;
    let action = Some(SecretAction::UnlockKeyring { collection: "login".into() });
    let encrypted_secret = crypto::encrypt_secret(
        &master_key, secret_id, version, action.as_ref(), secret_value,
    ).expect("Failed to encrypt secret");

    // --- Simulate a new session: master key is gone, must decrypt from YubiKey ---
    drop(master_key);

    // 3. Decrypt master key using hardware ECDH
    let ephemeral_pk = crypto::parse_ephemeral_pubkey(&encrypted_mk).unwrap();
    let piv = PivManager::with_config(test_harness::test_piv_config());
    let shared_secret = piv.ecdh(
        &mut yubikey,
        Some(test_defaults::PIN),
        &ephemeral_pk,
    ).expect("Hardware ECDH failed");
    let recovered_mk = crypto::decrypt_with_shared_secret(&encrypted_mk, &shared_secret)
        .expect("Failed to decrypt master key");

    // 4. Decrypt the secret with the recovered master key
    let decrypted = crypto::decrypt_secret(
        &recovered_mk, secret_id, version, action.as_ref(), &encrypted_secret,
    ).expect("Failed to decrypt secret");

    assert_eq!(&decrypted[..], secret_value, "Recovered secret must match original");
}
```

### 3. Vault Operations

These tests verify vault initialization and management workflows with a real YubiKey.

#### 3.1 Vault Init with Real YubiKey

```rust
#[test]
#[cfg(feature = "integration")]
fn test_vault_init_with_real_yubikey() {
    let mut yubikey = test_harness::open_test_yubikey();
    let dir = tempfile::tempdir().expect("Failed to create temp dir");
    let vault_path = dir.path().join("vault.json");

    let piv = PivManager::with_config(test_harness::test_piv_config());
    let default_mgm = MgmKey::new(test_defaults::MGMT_KEY_BYTES).unwrap();

    // Generate key in test slot
    let pubkey = piv.generate_key(&mut yubikey, &default_mgm)
        .expect("Key generation failed");

    // Create vault
    let master_key = crypto::generate_master_key();
    let encrypted_mk = crypto::encrypt_for_pubkey(&master_key, &pubkey)
        .expect("Failed to encrypt master key");

    let serial: u32 = yubikey.serial().into();
    let mut vault = Vault::new();
    vault.set_device(Device {
        serial,
        name: "Test YubiKey".into(),
        enrolled_at: Utc::now(),
        public_key_fingerprint: crypto::fingerprint(&pubkey),
        encrypted_master_key: encrypted_mk,
    });

    vault.save_to(&vault_path).expect("Failed to save vault");

    // Reload and verify
    let loaded = Vault::load_from(&vault_path).expect("Failed to load vault");
    assert_eq!(loaded.devices.len(), 1);
    assert_eq!(loaded.devices[0].serial, serial);
    assert_eq!(loaded.devices[0].name, "Test YubiKey");
}
```

#### 3.2 Secret Add and Retrieve via Real YubiKey

```rust
#[test]
#[cfg(feature = "integration")]
fn test_secret_add_and_retrieve_with_real_yubikey() {
    let mut yubikey = test_harness::open_test_yubikey();
    let piv = PivManager::with_config(test_harness::test_piv_config());
    let default_mgm = MgmKey::new(test_defaults::MGMT_KEY_BYTES).unwrap();

    // Setup: generate key, create vault with encrypted master key
    let pubkey = piv.generate_key(&mut yubikey, &default_mgm).unwrap();
    let master_key = crypto::generate_master_key();
    let encrypted_mk = crypto::encrypt_for_pubkey(&master_key, &pubkey).unwrap();

    let serial: u32 = yubikey.serial().into();
    let mut vault = Vault::new();
    vault.set_device(Device {
        serial,
        name: "Test YubiKey".into(),
        enrolled_at: Utc::now(),
        public_key_fingerprint: crypto::fingerprint(&pubkey),
        encrypted_master_key: encrypted_mk.clone(),
    });

    // Add a secret
    let secret_id = "test-secret";
    let secret_value = b"my-test-password";
    let version = 1u32;
    let encrypted_secret = crypto::encrypt_secret(
        &master_key, secret_id, version, None, secret_value,
    ).unwrap();

    vault.secrets.insert(secret_id.into(), SecretEntry {
        description: "Test secret".into(),
        created_at: Utc::now(),
        modified_at: Utc::now(),
        version,
        nonce: encrypted_secret.nonce.clone(),
        ciphertext: encrypted_secret.ciphertext.clone(),
        action: None,
        action_order: None,
    });

    // --- Simulate retrieve: decrypt master key via hardware, then decrypt secret ---
    let ephemeral_pk = crypto::parse_ephemeral_pubkey(&encrypted_mk).unwrap();
    let shared_secret = piv.ecdh(&mut yubikey, Some(test_defaults::PIN), &ephemeral_pk).unwrap();
    let recovered_mk = crypto::decrypt_with_shared_secret(&encrypted_mk, &shared_secret).unwrap();

    let entry = vault.secrets.get(secret_id).unwrap();
    let recovered_secret = crypto::decrypt_secret(
        &recovered_mk,
        secret_id,
        entry.version,
        entry.action.as_ref(),
        &crypto::EncryptedSecret {
            nonce: entry.nonce.clone(),
            ciphertext: entry.ciphertext.clone(),
        },
    ).unwrap();

    assert_eq!(&recovered_secret[..], secret_value);
}
```

### 4. Action Execution

Action execution tests verify the `unlock` workflow. These tests combine real YubiKey decryption with action execution. Since `gnome-keyring-daemon` may not be available in the test environment, keyring unlock tests verify the command spawning mechanism rather than actual keyring state.

#### 4.1 Run-Cmd Action with Secret on Stdin

```rust
#[test]
#[cfg(feature = "integration")]
fn test_run_cmd_action_receives_secret_on_stdin() {
    let mut yubikey = test_harness::open_test_yubikey();
    let piv = PivManager::with_config(test_harness::test_piv_config());
    let default_mgm = MgmKey::new(test_defaults::MGMT_KEY_BYTES).unwrap();

    // Setup vault with a secret that has a run-cmd action
    let pubkey = piv.generate_key(&mut yubikey, &default_mgm).unwrap();
    let master_key = crypto::generate_master_key();
    let encrypted_mk = crypto::encrypt_for_pubkey(&master_key, &pubkey).unwrap();

    let secret_value = b"test-passphrase";
    let action = SecretAction::RunCmd {
        // Use `cat` to echo stdin to stdout — verifies the secret was passed correctly
        command: vec!["cat".into()],
    };
    let version = 1u32;
    let encrypted_secret = crypto::encrypt_secret(
        &master_key, "test-cmd", version, Some(&action), secret_value,
    ).unwrap();

    // Decrypt master key via hardware
    let ephemeral_pk = crypto::parse_ephemeral_pubkey(&encrypted_mk).unwrap();
    let shared_secret = piv.ecdh(&mut yubikey, Some(test_defaults::PIN), &ephemeral_pk).unwrap();
    let recovered_mk = crypto::decrypt_with_shared_secret(&encrypted_mk, &shared_secret).unwrap();

    // Decrypt the secret
    let recovered_secret = crypto::decrypt_secret(
        &recovered_mk, "test-cmd", version, Some(&action), &encrypted_secret,
    ).unwrap();

    // Execute the action
    let result = run_command_with_secret(
        &["cat".to_string()],
        &recovered_secret,
    ).expect("Command execution failed");

    assert!(result.success, "cat command should succeed");
}
```

### 5. Error Path Tests

#### 5.1 ECDH with Wrong Ephemeral Key Produces Incorrect Shared Secret

```rust
#[test]
#[cfg(feature = "integration")]
fn test_ecdh_wrong_ephemeral_key_decryption_fails() {
    let mut yubikey = test_harness::open_test_yubikey();
    let device_pubkey = test_harness::generate_test_key(
        &mut yubikey, PinPolicy::Once, TouchPolicy::Never,
    );

    // Encrypt master key for the device
    let master_key = crypto::generate_master_key();
    let encrypted = crypto::encrypt_for_pubkey(&master_key, &device_pubkey).unwrap();

    // Use a DIFFERENT ephemeral key for ECDH (not the one from encryption)
    let wrong_ephemeral = p256::SecretKey::random(&mut rand::rngs::OsRng).public_key();

    let piv = PivManager::with_config(test_harness::test_piv_config());
    let wrong_shared = piv.ecdh(
        &mut yubikey,
        Some(test_defaults::PIN),
        &wrong_ephemeral,
    ).expect("ECDH should succeed even with wrong ephemeral");

    // Decryption should fail (wrong shared secret → wrong AES key → auth tag mismatch)
    let result = crypto::decrypt_with_shared_secret(&encrypted, &wrong_shared);
    assert!(
        matches!(result, Err(crypto::CryptoError::DecryptionFailed)),
        "Decryption with wrong shared secret must fail"
    );
}
```

#### 5.2 Empty Slot Returns SlotEmpty Error

```rust
#[test]
#[cfg(feature = "integration")]
fn test_ecdh_on_empty_slot_fails() {
    let mut yubikey = test_harness::open_test_yubikey();

    // Use a config pointing to a different slot (R19) that we haven't generated a key in
    let empty_config = PivConfig {
        slot: RetiredSlotId::R19,
        ..test_harness::test_piv_config()
    };
    let piv = PivManager::with_config(empty_config);

    let ephemeral_pk = p256::SecretKey::random(&mut rand::rngs::OsRng).public_key();
    let result = piv.ecdh(&mut yubikey, Some(test_defaults::PIN), &ephemeral_pk);

    assert!(result.is_err(), "ECDH on empty slot should fail");
}
```

## Unit Test Cross-References

The following specifications define their own unit tests. These tests run without hardware as part of `cargo test`:

| Specification | Test Section | What It Covers |
|---------------|-------------|----------------|
| `crypto-module.md` | "Test Vectors" | ECIES round-trip, secret encryption round-trip, AAD binding, AAD action substitution, fingerprint consistency |
| `secret-management.md` | (inline code) | Vault serialization, secret entry serialization, action type serialization |

Unit tests use software-generated P-256 key pairs to simulate the YubiKey's role. This is valid because the ECDH math is identical — the YubiKey performs the same scalar multiplication, just in hardware.

## Dev Environment Changes

### Justfile Recipes

The justfile gains a dedicated recipe for integration tests:

```just
# Run unit tests inside the container (no YubiKey required)
test:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test

# Run integration tests inside the container (requires connected YubiKey with default credentials)
test-integration:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test --features integration
```

The existing `just test` recipe continues to run only unit tests. The new `just test-integration` recipe runs the full suite including hardware tests.

### Container Image

No changes to the Containerfile are required. The `pcsclite` client library is already installed, and the pcscd socket is already bind-mounted in the compose configuration (see `dev-environment.md`).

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

**Prerequisite**: YubiKey with `PinPolicy::Once` (default).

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
