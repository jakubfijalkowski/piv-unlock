#[allow(dead_code)]
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("Vault not found at {0}")]
    NotFound(std::path::PathBuf),

    #[error("Vault already exists at {0}")]
    AlreadyExists(std::path::PathBuf),

    #[error("Invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("Unsupported vault version: {version} (expected {expected})")]
    UnsupportedVersion { version: u32, expected: u32 },

    #[error("Device with serial {0} not found in vault")]
    DeviceNotFound(u32),

    #[error("Secret {0:?} not found in vault")]
    SecretNotFound(String),

    #[error("No devices enrolled in vault")]
    NoDevices,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
