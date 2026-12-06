use yubikey::Serial;
use yubikey::piv::AlgorithmId;

#[derive(Debug, thiserror::Error)]
pub enum PivError {
    #[error("YubiKey {0} not found")]
    DeviceNotFound(Serial),

    #[error("Wrong PIN ({attempts_remaining} attempts remaining)")]
    WrongPin { attempts_remaining: u8 },

    #[error("PIN is locked (too many failed attempts)")]
    PinLocked,

    #[error("Wrong management key")]
    WrongMgmKey,

    #[error("Unsupported algorithm in slot: {0:?}")]
    UnsupportedAlgorithm(AlgorithmId),

    #[error("ECDH operation failed")]
    EcdhFailed,

    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),

    #[error("Operation timed out waiting for touch ({timeout_secs}s)")]
    TouchTimeout { timeout_secs: u64 },

    #[error("YubiKey communication error: {0}")]
    DeviceError(String),

    #[error("PC/SC error: {0}")]
    PcscError(String),

    #[error("YubiKey error: {0}")]
    YubiKey(#[from] yubikey::Error),
}
