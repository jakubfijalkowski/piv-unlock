use p256::PublicKey;
use yubikey::piv::RetiredSlotId;
use yubikey::{PinPolicy, Serial};

/// Configuration for PIV operations
#[derive(Debug, Clone, Copy)]
pub struct PivConfig {
    /// Slot to use for key storage (default: R1)
    pub slot: RetiredSlotId,
    /// Timeout in seconds for touch operations (default: 15)
    pub touch_timeout_secs: u64,
}

impl Default for PivConfig {
    fn default() -> Self {
        Self {
            slot: RetiredSlotId::R1,
            touch_timeout_secs: 15,
        }
    }
}

/// Information about a connected YubiKey
#[derive(Debug)]
pub struct YubiKeyInfo {
    /// Device serial number
    pub serial: Serial,
    /// Public key if present (parsed from slot)
    pub public_key: Option<PublicKey>,
    /// Slot metadata if key is present
    pub slot_info: Option<SlotInfo>,
}

/// Metadata about a key in a slot
#[derive(Debug)]
pub struct SlotInfo {
    /// PIN policy configured for this key
    pub pin_policy: PinPolicy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_piv_config_default() {
        let config = PivConfig::default();
        assert_eq!(config.slot, RetiredSlotId::R1);
        assert_eq!(config.touch_timeout_secs, 15);
    }
}
