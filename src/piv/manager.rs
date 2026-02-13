use super::error::PivError;
use super::types::{PivConfig, SlotInfo, YubiKeyInfo};
use p256::PublicKey;
use yubikey::piv::{self, AlgorithmId, SlotAlgorithmId, SlotId};
use yubikey::reader::Context;
use yubikey::{MgmKey, Serial, YubiKey};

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

    /// Access the current config
    pub fn config(&self) -> &PivConfig {
        &self.config
    }

    /// List all connected YubiKeys with their status
    pub fn list_connected(&self) -> Result<Vec<YubiKeyInfo>, PivError> {
        let mut readers = Context::open().map_err(|e| {
            PivError::PcscError(format!("Failed to open PC/SC context: {e}"))
        })?;

        let mut devices = Vec::new();

        for reader in readers.iter().map_err(|e| {
            PivError::PcscError(format!("Failed to enumerate readers: {e}"))
        })? {
            // Try to open each reader as a YubiKey; skip non-YubiKey readers
            let mut yubikey = match reader.open() {
                Ok(yk) => yk,
                Err(_) => continue,
            };

            let serial = yubikey.serial();
            let (has_key_in_slot, public_key, slot_info) =
                match self.check_slot(&mut yubikey) {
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
        let public_key = PublicKey::from_sec1_bytes(key_bytes)
            .map_err(|_| PivError::DeviceError("Failed to parse P-256 public key from slot".into()))?;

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
            self.config.pin_policy,
            self.config.touch_policy,
        )
        .map_err(|e| PivError::KeyGenerationFailed(format!("{e}")))?;

        // Parse public key from SPKI
        let key_bytes = spki.subject_public_key.raw_bytes();
        let public_key = PublicKey::from_sec1_bytes(key_bytes)
            .map_err(|_| PivError::KeyGenerationFailed("Failed to parse generated public key".into()))?;

        Ok(public_key)
    }
}

#[cfg(all(test, feature = "integration"))]
mod tests {
    use super::*;
    use crate::piv::test_harness;

    #[test]
    fn test_list_connected_yubikeys() {
        let manager = PivManager::new();
        let devices = manager.list_connected().expect("Failed to list devices");
        assert!(
            !devices.is_empty(),
            "Expected at least 1 connected YubiKey"
        );
        assert_ne!(
            devices[0].serial,
            Serial(0),
            "Serial should be non-zero"
        );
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
        assert_eq!(bytes.len(), 65, "Uncompressed P-256 point should be 65 bytes");
        assert_eq!(bytes[0], 0x04, "Uncompressed point should start with 0x04");
    }

    #[test]
    fn test_generate_key_wrong_mgm() {
        let config = test_harness::test_piv_config();
        let manager = PivManager::with_config(config);
        let mut yk = test_harness::open_test_yubikey();

        // Create a wrong management key (all zeros)
        let wrong_bytes = [0u8; 24];
        let wrong_mgm = MgmKey::from_bytes(wrong_bytes, Some(yubikey::MgmAlgorithmId::ThreeDes))
            .expect("Failed to create wrong mgm key");

        let result = manager.generate_key(&mut yk, &wrong_mgm);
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
}
