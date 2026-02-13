use p256::PublicKey;
use yubikey::piv::{AlgorithmId, RetiredSlotId};
use yubikey::{PinPolicy, Serial, TouchPolicy};

/// Configuration for PIV operations
pub struct PivConfig {
    /// Slot to use for key storage (default: R1)
    pub slot: RetiredSlotId,
    /// PIN policy for generated keys (default: Once)
    pub pin_policy: PinPolicy,
    /// Touch policy for generated keys (default: Never)
    pub touch_policy: TouchPolicy,
    /// Timeout in seconds for touch operations (default: 15)
    pub touch_timeout_secs: u64,
}

impl Default for PivConfig {
    fn default() -> Self {
        Self {
            slot: RetiredSlotId::R1,
            pin_policy: PinPolicy::Once,
            touch_policy: TouchPolicy::Never,
            touch_timeout_secs: 15,
        }
    }
}

/// Information about a connected YubiKey
#[derive(Debug)]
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
#[derive(Debug)]
pub struct SlotInfo {
    /// Algorithm of the key
    pub algorithm: AlgorithmId,
    /// PIN policy configured for this key
    pub pin_policy: PinPolicy,
    /// Touch policy configured for this key
    pub touch_policy: TouchPolicy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_piv_config_default() {
        let config = PivConfig::default();
        assert_eq!(config.slot, RetiredSlotId::R1);
        assert_eq!(config.pin_policy, PinPolicy::Once);
        assert_eq!(config.touch_policy, TouchPolicy::Never);
        assert_eq!(config.touch_timeout_secs, 15);
    }
}
