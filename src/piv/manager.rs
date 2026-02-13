use super::error::PivError;
use super::types::{PivConfig, YubiKeyInfo};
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
            let yubikey = match reader.open() {
                Ok(yk) => yk,
                Err(_) => continue,
            };

            let info = YubiKeyInfo {
                serial: yubikey.serial(),
                has_key_in_slot: false,
                public_key: None,
                slot_info: None,
            };

            devices.push(info);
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
        // Serial should be non-zero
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
}
