use super::test_defaults;
use super::types::PivConfig;
use yubikey::piv::RetiredSlotId;
use yubikey::{MgmKey, PinPolicy, TouchPolicy, YubiKey};

/// Slot used for integration tests (R20 to avoid interfering with production R1)
pub const TEST_SLOT: RetiredSlotId = RetiredSlotId::R20;

/// Returns a PivConfig configured for integration testing (slot=R20)
pub fn test_piv_config() -> PivConfig {
    PivConfig {
        slot: TEST_SLOT,
        pin_policy: PinPolicy::Once,
        touch_policy: TouchPolicy::Never,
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
    let default_mgm = MgmKey::get_default(&yubikey).unwrap_or_else(|e| {
        panic!("Failed to get default management key: {e}")
    });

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
pub fn generate_test_key() -> (YubiKey, p256::PublicKey) {
    use super::manager::PivManager;

    let mut yk = open_test_yubikey();
    let config = test_piv_config();
    let manager = PivManager::with_config(config);

    let default_mgm = MgmKey::get_default(&yk).expect("Failed to get default mgm key");
    let pubkey = manager
        .generate_key(&mut yk, &default_mgm)
        .expect("Failed to generate test key");

    (yk, pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_test_yubikey() {
        let _yk = open_test_yubikey();
    }
}
