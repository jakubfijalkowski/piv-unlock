use yubikey::piv::{AlgorithmId, RetiredSlotId};
use yubikey::Serial;

#[allow(dead_code)]
#[derive(Debug, thiserror::Error)]
pub enum PivError {
    #[error("No YubiKey connected")]
    NoDeviceFound,

    #[error("Multiple YubiKeys connected: {serials:?}")]
    MultipleDevices { serials: Vec<Serial> },

    #[error("YubiKey {0} not found")]
    DeviceNotFound(Serial),

    #[error("Wrong PIN ({attempts_remaining} attempts remaining)")]
    WrongPin { attempts_remaining: u8 },

    #[error("PIN is locked (too many failed attempts)")]
    PinLocked,

    #[error("Wrong management key")]
    WrongMgmKey,

    #[error("Management key is locked")]
    MgmKeyLocked,

    #[error("Slot {0:?} is empty")]
    SlotEmpty(RetiredSlotId),

    #[error("Slot {0:?} already has a key (use --force to overwrite)")]
    SlotOccupied(RetiredSlotId),

    #[error("Key mismatch: expected {expected}, found {found}")]
    KeyMismatch { expected: String, found: String },

    #[error("Unsupported algorithm in slot: {0:?}")]
    UnsupportedAlgorithm(AlgorithmId),

    #[error("ECDH operation failed")]
    EcdhFailed,

    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),

    #[error("Touch required - please touch the YubiKey")]
    TouchRequired,

    #[error("Operation timed out waiting for touch ({}s)", timeout_secs)]
    TouchTimeout { timeout_secs: u64 },

    #[error("YubiKey communication error: {0}")]
    DeviceError(String),

    #[error("PC/SC error: {0}")]
    PcscError(String),

    #[error("YubiKey error: {0}")]
    YubiKey(#[from] yubikey::Error),
}
