use super::error::PivError;
use super::types::{PivConfig, SlotInfo, YubiKeyInfo};
use elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use p256::ecdh::SharedSecret;
use std::sync::mpsc;
use std::time::Duration;
use yubikey::piv::{self, AlgorithmId, SlotAlgorithmId, SlotId};
use yubikey::reader::Context;
use yubikey::{MgmAlgorithmId, MgmKey, Serial, Version, YubiKey};

/// Minimum allowed touch timeout in seconds.
const MIN_TOUCH_TIMEOUT: u64 = 5;
/// Maximum allowed touch timeout in seconds.
const MAX_TOUCH_TIMEOUT: u64 = 120;

/// Clamp a touch timeout value to [5, 120] seconds.
/// Returns 0 unchanged (meaning no timeout).
pub fn clamp_touch_timeout(secs: u64) -> u64 {
    if secs == 0 {
        return 0;
    }
    secs.clamp(MIN_TOUCH_TIMEOUT, MAX_TOUCH_TIMEOUT)
}

/// Manager for PIV operations
pub struct PivManager {
    config: PivConfig,
}

impl PivManager {
    /// Create a new PIV manager with default config
    pub fn new() -> Self {
        Self {
            config: PivConfig::default(),
        }
    }

    /// Create with custom config
    pub fn with_config(config: PivConfig) -> Self {
        Self { config }
    }

    /// List all connected YubiKeys with their status
    pub fn list_connected(&self) -> Result<Vec<YubiKeyInfo>, PivError> {
        let mut readers = Context::open()
            .map_err(|e| PivError::PcscError(format!("Failed to open PC/SC context: {e}")))?;

        let mut devices = Vec::new();

        for reader in readers
            .iter()
            .map_err(|e| PivError::PcscError(format!("Failed to enumerate readers: {e}")))?
        {
            // Try to open each reader as a YubiKey; skip non-YubiKey readers
            let mut yubikey = match reader.open() {
                Ok(yk) => yk,
                Err(_) => continue,
            };

            let serial = yubikey.serial();
            let (has_key_in_slot, public_key, slot_info) = match self.check_slot(&mut yubikey) {
                Ok(Some((pk, si))) => (true, Some(pk), Some(si)),
                Ok(None) => (false, None, None),
                // Non-fatal: if we can't read metadata, just report no key
                Err(_) => (false, None, None),
            };

            devices.push(YubiKeyInfo {
                serial,
                has_key_in_slot,
                public_key,
                slot_info,
            });
        }

        Ok(devices)
    }

    /// Open a specific YubiKey by serial
    pub fn open(&self, serial: Serial) -> Result<YubiKey, PivError> {
        YubiKey::open_by_serial(serial).map_err(|e| match e {
            yubikey::Error::NotFound => PivError::DeviceNotFound(serial),
            other => PivError::YubiKey(other),
        })
    }

    /// Check if the configured slot has a key, returning the public key and metadata
    pub fn check_slot(
        &self,
        yubikey: &mut YubiKey,
    ) -> Result<Option<(PublicKey, SlotInfo)>, PivError> {
        let slot = SlotId::Retired(self.config.slot);
        let metadata = match piv::metadata(yubikey, slot) {
            Ok(m) => m,
            Err(yubikey::Error::NotFound) => return Ok(None),
            Err(yubikey::Error::NotSupported) => return Ok(None),
            Err(e) => return Err(PivError::YubiKey(e)),
        };

        // Extract algorithm — must be asymmetric for our purposes
        let algorithm = match metadata.algorithm {
            SlotAlgorithmId::Asymmetric(alg) => alg,
            _ => return Ok(None),
        };

        // We only support ECC P-256
        if algorithm != AlgorithmId::EccP256 {
            return Err(PivError::UnsupportedAlgorithm(algorithm));
        }

        // Extract public key from SPKI
        let spki = match &metadata.public {
            Some(spki) => spki,
            None => return Ok(None),
        };

        let key_bytes = spki.subject_public_key.raw_bytes();
        let public_key = PublicKey::from_sec1_bytes(key_bytes).map_err(|_| {
            PivError::DeviceError("Failed to parse P-256 public key from slot".into())
        })?;

        // Extract policies (default if not available)
        let (pin_policy, touch_policy) = metadata
            .policy
            .unwrap_or((yubikey::PinPolicy::Default, yubikey::TouchPolicy::Default));

        let slot_info = SlotInfo {
            algorithm,
            pin_policy,
            touch_policy,
        };

        Ok(Some((public_key, slot_info)))
    }

    /// Generate a new ECC P-256 key in the configured slot
    ///
    /// Requires management key authentication (not PIN).
    pub fn generate_key(
        &self,
        yubikey: &mut YubiKey,
        mgm_key: &MgmKey,
        pin_policy: yubikey::PinPolicy,
        touch_policy: yubikey::TouchPolicy,
    ) -> Result<PublicKey, PivError> {
        // Authenticate with management key
        yubikey.authenticate(mgm_key).map_err(|e| match e {
            yubikey::Error::AuthenticationError => PivError::WrongMgmKey,
            other => PivError::YubiKey(other),
        })?;

        // Generate key in the configured retired slot
        let slot = SlotId::Retired(self.config.slot);
        let spki = piv::generate(
            yubikey,
            slot,
            AlgorithmId::EccP256,
            pin_policy,
            touch_policy,
        )
        .map_err(|e| PivError::KeyGenerationFailed(format!("{e}")))?;

        // Parse public key from SPKI
        let key_bytes = spki.subject_public_key.raw_bytes();
        let public_key = PublicKey::from_sec1_bytes(key_bytes).map_err(|_| {
            PivError::KeyGenerationFailed("Failed to parse generated public key".into())
        })?;

        Ok(public_key)
    }

    /// Perform ECDH key agreement using the YubiKey's private key
    ///
    /// If the slot's PIN policy requires it, provide a PIN. This method does
    /// not manage user interaction (notifications or prompts).
    ///
    /// If touch timeout is configured and > 0, the ECDH operation runs on a
    /// scoped thread with a channel-based timeout. If the hardware call does
    /// not complete within the timeout, returns `PivError::TouchTimeout`.
    pub fn ecdh(
        &self,
        yubikey: &mut YubiKey,
        pin: Option<&[u8]>,
        ephemeral_pubkey: &PublicKey,
    ) -> Result<SharedSecret, PivError> {
        // Verify PIN if provided (before potential touch)
        if let Some(pin) = pin {
            yubikey.verify_pin(pin).map_err(|e| match e {
                yubikey::Error::WrongPin { tries } => PivError::WrongPin {
                    attempts_remaining: tries,
                },
                yubikey::Error::PinLocked => PivError::PinLocked,
                other => PivError::YubiKey(other),
            })?;
        }

        let timeout_secs = clamp_touch_timeout(self.config.touch_timeout_secs);

        if timeout_secs > 0 {
            self.ecdh_with_timeout(yubikey, ephemeral_pubkey, timeout_secs)
        } else {
            self.ecdh_inner(yubikey, ephemeral_pubkey)
        }
    }

    /// ECDH with a timeout via scoped thread + channel.
    ///
    /// The ECDH hardware call runs in a scoped thread. We wait on a channel
    /// with `recv_timeout`. If the timeout fires, we return `TouchTimeout`.
    /// The scoped thread is guaranteed to join before this function returns.
    fn ecdh_with_timeout(
        &self,
        yubikey: &mut YubiKey,
        ephemeral_pubkey: &PublicKey,
        timeout_secs: u64,
    ) -> Result<SharedSecret, PivError> {
        let (tx, rx) = mpsc::channel();
        let slot = self.config.slot;

        std::thread::scope(|s| {
            s.spawn(|| {
                let result = Self::ecdh_raw(yubikey, ephemeral_pubkey, slot);
                let _ = tx.send(result);
            });

            match rx.recv_timeout(Duration::from_secs(timeout_secs)) {
                Ok(result) => result,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    log::warn!("Touch timeout after {} seconds", timeout_secs);
                    // The scoped thread is still running; it will be joined
                    // at the end of this scope (bounded by hardware timeout).
                    Err(PivError::TouchTimeout { timeout_secs })
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => Err(PivError::EcdhFailed),
            }
        })
    }

    /// Direct ECDH without timeout wrapping.
    fn ecdh_inner(
        &self,
        yubikey: &mut YubiKey,
        ephemeral_pubkey: &PublicKey,
    ) -> Result<SharedSecret, PivError> {
        Self::ecdh_raw(yubikey, ephemeral_pubkey, self.config.slot)
    }

    /// Raw ECDH operation (no PIN, no timeout). Used by both timeout and
    /// non-timeout paths.
    fn ecdh_raw(
        yubikey: &mut YubiKey,
        ephemeral_pubkey: &PublicKey,
        slot: yubikey::piv::RetiredSlotId,
    ) -> Result<SharedSecret, PivError> {
        // Serialize ephemeral public key to uncompressed SEC1 bytes (65 bytes)
        let encoded_point = ephemeral_pubkey.to_encoded_point(false);
        let sec1_bytes = encoded_point.as_bytes();

        // Perform ECDH on hardware via decrypt_data
        let piv_slot = SlotId::Retired(slot);
        let result = piv::decrypt_data(yubikey, sec1_bytes, AlgorithmId::EccP256, piv_slot)
            .map_err(|e| match e {
                yubikey::Error::AuthenticationError => PivError::EcdhFailed,
                other => PivError::YubiKey(other),
            })?;

        // The YubiKey returns the shared point's X coordinate (32 bytes for P-256)
        let result_bytes: &[u8] = result.as_ref();
        if result_bytes.len() != 32 {
            return Err(PivError::EcdhFailed);
        }

        let field_bytes =
            p256::FieldBytes::try_from(result_bytes).map_err(|_| PivError::EcdhFailed)?;
        Ok(SharedSecret::from(field_bytes))
    }

    /// Change the YubiKey PIV PIN
    pub fn change_pin(
        &self,
        yubikey: &mut YubiKey,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<(), PivError> {
        yubikey.change_pin(old_pin, new_pin).map_err(|e| match e {
            yubikey::Error::WrongPin { tries } => PivError::WrongPin {
                attempts_remaining: tries,
            },
            yubikey::Error::PinLocked => PivError::PinLocked,
            other => PivError::YubiKey(other),
        })
    }

    /// Change the management key
    ///
    /// Authenticates with the current management key, then sets the new one.
    pub fn change_mgm_key(
        &self,
        yubikey: &mut YubiKey,
        current_mgm_key: &MgmKey,
        new_mgm_key: &MgmKey,
    ) -> Result<(), PivError> {
        yubikey.authenticate(current_mgm_key).map_err(|e| match e {
            yubikey::Error::AuthenticationError => PivError::WrongMgmKey,
            other => PivError::YubiKey(other),
        })?;

        new_mgm_key
            .set_manual(yubikey, false)
            .map_err(PivError::YubiKey)
    }

    /// Get the default management key for a YubiKey
    ///
    /// Returns the factory default key with the appropriate algorithm
    /// based on firmware version (3DES for <5.7, AES-192 for >=5.7).
    pub fn get_default_mgm_key(yubikey: &YubiKey) -> Result<MgmKey, PivError> {
        MgmKey::get_default(yubikey).map_err(PivError::YubiKey)
    }

    /// Parse a management key from a hex string
    ///
    /// Algorithm is inferred from hex length:
    /// - 32 hex chars (16 bytes) → AES-128
    /// - 48 hex chars (24 bytes) → 3DES or AES-192 (based on firmware version)
    /// - 64 hex chars (32 bytes) → AES-256
    pub fn parse_mgm_key(hex_string: &str, version: &Version) -> Result<MgmKey, PivError> {
        let bytes = decode_hex(hex_string).ok_or_else(|| {
            PivError::DeviceError("Invalid hex string for management key".to_string())
        })?;

        let alg = match bytes.len() {
            16 => MgmAlgorithmId::Aes128,
            24 => {
                // Disambiguate by firmware version: 5.7+ uses AES-192, older uses 3DES
                if version.major > 5 || (version.major == 5 && version.minor >= 7) {
                    MgmAlgorithmId::Aes192
                } else {
                    MgmAlgorithmId::ThreeDes
                }
            }
            32 => MgmAlgorithmId::Aes256,
            _ => {
                return Err(PivError::DeviceError(format!(
                    "Invalid management key length: {} hex chars (expected 32, 48, or 64)",
                    hex_string.len()
                )));
            }
        };

        MgmKey::from_bytes(&bytes, Some(alg))
            .map_err(|e| PivError::DeviceError(format!("Invalid management key: {e}")))
    }
}

/// Decode a hex string to bytes. Returns None if the string is invalid hex.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(all(test, feature = "integration"))]
mod integration_tests {
    use super::*;
    use crate::piv::test_harness;

    #[test]
    fn test_list_connected_yubikeys() {
        let manager = PivManager::new();
        let devices = manager.list_connected().expect("Failed to list devices");
        assert!(!devices.is_empty(), "Expected at least 1 connected YubiKey");
        assert_ne!(devices[0].serial, Serial(0), "Serial should be non-zero");
    }

    #[test]
    fn test_open_by_serial() {
        let manager = PivManager::new();
        let devices = manager.list_connected().expect("Failed to list devices");
        assert!(!devices.is_empty());

        let serial = devices[0].serial;
        let _yk = manager.open(serial).expect("Failed to open by serial");
    }

    #[test]
    fn test_open_nonexistent_serial() {
        let manager = PivManager::new();
        let result = manager.open(Serial(0));
        assert!(
            matches!(result, Err(PivError::DeviceNotFound(_))),
            "Expected DeviceNotFound for serial 0, got: {result:?}"
        );
    }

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

    #[test]
    fn test_generate_ecc_p256_key() {
        use elliptic_curve::sec1::ToEncodedPoint;

        let (_yk, pubkey) = test_harness::generate_test_key();
        // Verify uncompressed SEC1 point: 65 bytes starting with 0x04
        let encoded = pubkey.to_encoded_point(false);
        let bytes = encoded.as_bytes();
        assert_eq!(
            bytes.len(),
            65,
            "Uncompressed P-256 point should be 65 bytes"
        );
        assert_eq!(bytes[0], 0x04, "Uncompressed point should start with 0x04");
    }

    #[test]
    fn test_generate_key_wrong_mgm() {
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);
        let mut yk = test_harness::open_test_yubikey();

        // Create a wrong management key (non-default, with distinct 8-byte sub-keys to avoid weak-key rejection)
        let wrong_bytes: [u8; 24] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        ];
        let wrong_mgm = MgmKey::from_bytes(wrong_bytes, Some(yubikey::MgmAlgorithmId::ThreeDes))
            .expect("Failed to create wrong mgm key");

        let result = manager.generate_key(
            &mut yk,
            &wrong_mgm,
            yubikey::PinPolicy::Once,
            yubikey::TouchPolicy::Never,
        );
        assert!(
            matches!(result, Err(PivError::WrongMgmKey)),
            "Expected WrongMgmKey, got: {result:?}"
        );
    }

    #[test]
    fn test_check_slot_returns_key_info() {
        let (mut yk, _pubkey) = test_harness::generate_test_key();
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);

        let result = manager.check_slot(&mut yk).expect("check_slot failed");
        let (pk, info) = result.expect("Expected Some for populated slot");
        assert_eq!(info.algorithm, AlgorithmId::EccP256);
        // Public key should match what was generated
        assert_eq!(pk, _pubkey);
    }

    #[test]
    fn test_ecdh_with_yubikey() {
        use p256::ecdh::EphemeralSecret;
        use rand::rngs::OsRng;

        // Generate device key in R20
        let (mut yk, device_pubkey) = test_harness::generate_test_key();
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);

        // Create ephemeral key pair
        let ephemeral_sk =
            EphemeralSecret::try_from_rng(&mut OsRng).expect("Failed to generate ephemeral secret");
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

    #[test]
    fn test_ecdh_without_pin() {
        use p256::ecdh::EphemeralSecret;
        use rand::rngs::OsRng;
        use yubikey::PinPolicy;

        // Generate key with PinPolicy::Never
        let mut yk = test_harness::open_test_yubikey();
        let config = PivConfig {
            slot: test_harness::TEST_SLOT,
            touch_timeout_secs: 15,
        };
        let manager = PivManager::with_config(config);

        let default_mgm = MgmKey::get_default(&yk).expect("Failed to get default mgm key");
        let device_pubkey = manager
            .generate_key(
                &mut yk,
                &default_mgm,
                PinPolicy::Never,
                yubikey::TouchPolicy::Never,
            )
            .expect("Key gen failed");

        // ECDH without PIN
        let ephemeral_sk =
            EphemeralSecret::try_from_rng(&mut OsRng).expect("Failed to generate ephemeral secret");
        let ephemeral_pk = PublicKey::from(&ephemeral_sk);
        let hw_shared = manager
            .ecdh(&mut yk, None, &ephemeral_pk)
            .expect("ECDH without PIN failed");

        let sw_shared = ephemeral_sk.diffie_hellman(&device_pubkey);
        assert_eq!(hw_shared.raw_secret_bytes(), sw_shared.raw_secret_bytes());
    }

    #[test]
    fn test_wrong_pin_returns_error() {
        use p256::ecdh::EphemeralSecret;
        use rand::rngs::OsRng;

        let (mut yk, _) = test_harness::generate_test_key();
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);

        let ephemeral_sk =
            EphemeralSecret::try_from_rng(&mut OsRng).expect("Failed to generate ephemeral secret");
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

        // Change PIN
        manager
            .change_pin(&mut yk, default_pin, new_pin)
            .expect("Failed to change PIN");

        // Verify ECDH works with new PIN
        let ephemeral_sk =
            EphemeralSecret::try_from_rng(&mut OsRng).expect("Failed to generate ephemeral secret");
        let ephemeral_pk = PublicKey::from(&ephemeral_sk);
        let hw_shared = manager
            .ecdh(&mut yk, Some(new_pin), &ephemeral_pk)
            .expect("ECDH with new PIN failed");
        let sw_shared = ephemeral_sk.diffie_hellman(&device_pubkey);
        assert_eq!(hw_shared.raw_secret_bytes(), sw_shared.raw_secret_bytes());

        // Restore default PIN
        manager
            .change_pin(&mut yk, new_pin, default_pin)
            .expect("Failed to restore default PIN");
    }

    #[test]
    fn test_change_mgm_key_and_restore() {
        let mut yk = test_harness::open_test_yubikey();
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);

        let default_mgm =
            PivManager::get_default_mgm_key(&yk).expect("Failed to get default mgm key");

        // Create a new management key (3DES needs three distinct 8-byte sub-keys)
        let new_bytes = [
            8, 7, 6, 5, 4, 3, 2, 1, 9, 8, 7, 6, 5, 4, 3, 2, 10, 9, 8, 7, 6, 5, 4, 3,
        ];
        let new_mgm = MgmKey::from_bytes(new_bytes, Some(yubikey::MgmAlgorithmId::ThreeDes))
            .expect("Failed to create new mgm key");

        // Change management key
        manager
            .change_mgm_key(&mut yk, &default_mgm, &new_mgm)
            .expect("Failed to change mgm key");

        // Verify new key authenticates (generate_key requires auth)
        let pubkey = manager
            .generate_key(
                &mut yk,
                &new_mgm,
                yubikey::PinPolicy::Once,
                yubikey::TouchPolicy::Never,
            )
            .expect("Key gen with new mgm key failed");
        assert_eq!(
            pubkey.to_encoded_point(false).as_bytes().len(),
            65,
            "Generated key should be 65 bytes uncompressed"
        );

        // Restore default management key
        manager
            .change_mgm_key(&mut yk, &new_mgm, &default_mgm)
            .expect("Failed to restore default mgm key");

        // Verify default key works again
        yk.authenticate(&default_mgm)
            .expect("Default mgm key should work after restore");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_hex_valid() {
        assert_eq!(decode_hex(""), Some(vec![]));
        assert_eq!(decode_hex("00"), Some(vec![0]));
        assert_eq!(decode_hex("ff"), Some(vec![255]));
        assert_eq!(
            decode_hex("0102030405060708"),
            Some(vec![1, 2, 3, 4, 5, 6, 7, 8])
        );
        assert_eq!(decode_hex("AABB"), Some(vec![0xAA, 0xBB]));
    }

    #[test]
    fn test_decode_hex_invalid() {
        assert_eq!(decode_hex("0"), None); // odd length
        assert_eq!(decode_hex("gg"), None); // not hex
        assert_eq!(decode_hex("0g"), None); // partially invalid
    }

    #[test]
    fn test_parse_mgm_key_32_hex_aes128() {
        let version = Version {
            major: 5,
            minor: 4,
            patch: 0,
        };
        let hex = "0102030405060708090a0b0c0d0e0f10"; // 32 hex = 16 bytes = AES-128
        let key = PivManager::parse_mgm_key(hex, &version).expect("Failed to parse AES-128 key");
        assert_eq!(key.algorithm_id(), MgmAlgorithmId::Aes128);
    }

    #[test]
    fn test_parse_mgm_key_48_hex_3des() {
        // Firmware <5.7: 48 hex chars → 3DES
        let version = Version {
            major: 5,
            minor: 4,
            patch: 0,
        };
        // 3DES requires three distinct 8-byte sub-keys (weak key check)
        let hex = "a1b2c3d4e5f60718b2c3d4e5f6071829c3d4e5f607182930"; // 48 hex = 24 bytes
        let key = PivManager::parse_mgm_key(hex, &version).expect("Failed to parse 3DES key");
        assert_eq!(key.algorithm_id(), MgmAlgorithmId::ThreeDes);
    }

    #[test]
    fn test_parse_mgm_key_48_hex_aes192() {
        // Firmware >=5.7: 48 hex chars → AES-192
        let version = Version {
            major: 5,
            minor: 7,
            patch: 0,
        };
        let hex = "a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718"; // 48 hex = 24 bytes
        let key = PivManager::parse_mgm_key(hex, &version).expect("Failed to parse AES-192 key");
        assert_eq!(key.algorithm_id(), MgmAlgorithmId::Aes192);
    }

    #[test]
    fn test_parse_mgm_key_64_hex_aes256() {
        let version = Version {
            major: 5,
            minor: 4,
            patch: 0,
        };
        let hex = "0102030405060708090a0b0c0d0e0f100102030405060708090a0b0c0d0e0f10"; // 64 hex = 32 bytes
        let key = PivManager::parse_mgm_key(hex, &version).expect("Failed to parse AES-256 key");
        assert_eq!(key.algorithm_id(), MgmAlgorithmId::Aes256);
    }

    #[test]
    fn test_parse_mgm_key_invalid_hex() {
        let version = Version {
            major: 5,
            minor: 4,
            patch: 0,
        };
        let result = PivManager::parse_mgm_key("not-hex", &version);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_mgm_key_wrong_length() {
        let version = Version {
            major: 5,
            minor: 4,
            patch: 0,
        };
        // 20 hex chars = 10 bytes — not a valid length
        let result = PivManager::parse_mgm_key("0102030405060708090a", &version);
        assert!(result.is_err());
    }

    #[test]
    fn test_clamp_touch_timeout_bounds() {
        // Zero passes through unchanged (means disabled)
        assert_eq!(clamp_touch_timeout(0), 0);
        // Below minimum is clamped to 5
        assert_eq!(clamp_touch_timeout(1), MIN_TOUCH_TIMEOUT);
        assert_eq!(clamp_touch_timeout(4), MIN_TOUCH_TIMEOUT);
        // Within range is unchanged
        assert_eq!(clamp_touch_timeout(5), 5);
        assert_eq!(clamp_touch_timeout(15), 15);
        assert_eq!(clamp_touch_timeout(120), 120);
        // Above maximum is clamped to 120
        assert_eq!(clamp_touch_timeout(121), MAX_TOUCH_TIMEOUT);
        assert_eq!(clamp_touch_timeout(999), MAX_TOUCH_TIMEOUT);
    }
}
