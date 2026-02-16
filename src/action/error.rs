use thiserror::Error;

#[allow(dead_code)]
#[derive(Debug, Error)]
pub enum ActionError {
    #[error("No action configured for secret")]
    NoAction,

    #[error("Command failed: {0}")]
    CommandFailed(String),

    #[error("Command not found: {0}")]
    CommandNotFound(String),

    #[error("Invalid action configuration: {0}")]
    InvalidConfig(String),
}
