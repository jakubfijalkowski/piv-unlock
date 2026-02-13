use super::error::PivError;
use super::types::{PivConfig, SlotInfo, YubiKeyInfo};
use p256::PublicKey;
use yubikey::piv::{self, AlgorithmId, SlotAlgorithmId, SlotId};
use yubikey::reader::Context;
use yubikey::{Serial, YubiKey};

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
}
