pub mod device;
pub mod init;
pub mod piv_cmds;
pub mod rotate;
pub mod secret;
pub mod unlock;

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// YubiKey PIV-based secret management for automatic keyring unlock
#[derive(Parser, Debug)]
#[command(name = "piv-keyring-unlock", version, about)]
pub struct Cli {
    /// Enable verbose logging to stderr
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Override vault file location
    #[arg(long, global = true)]
    pub vault_path: Option<PathBuf>,

    /// Override touch timeout in seconds
    #[arg(long, global = true)]
    pub touch_timeout: Option<u64>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Create a new vault with the first YubiKey
    Init {
        /// PIN policy for the PIV slot
        #[arg(long, default_value = "once")]
        pin_policy: PinPolicyArg,

        /// Touch policy for the PIV slot
        #[arg(long, default_value = "never")]
        touch_policy: TouchPolicyArg,

        /// Management key algorithm
        #[arg(long, default_value = "tdes")]
        mgm_algorithm: MgmAlgorithmArg,
    },

    /// Manage enrolled YubiKey devices
    Device {
        #[command(subcommand)]
        subcommand: DeviceCommands,
    },

    /// Manage encrypted secrets
    Secret {
        #[command(subcommand)]
        subcommand: SecretCommands,
    },

    /// PIV/YubiKey management operations
    Piv {
        #[command(subcommand)]
        subcommand: PivCommands,
    },

    /// Decrypt and execute all configured actions
    Unlock {
        /// Show what would be done without executing
        #[arg(long)]
        dry_run: bool,
    },

    /// Convenience shortcut for keyring unlock
    UnlockKeyring,

    /// Re-encrypt all secrets with a new master key
    RotateMasterKey,
}

#[derive(Subcommand, Debug)]
pub enum DeviceCommands {
    /// Enroll an additional YubiKey
    Add {
        /// Name for the device
        #[arg(long)]
        name: Option<String>,
    },

    /// List enrolled devices
    List,

    /// Remove an enrolled device
    Remove {
        /// Serial number of the device to remove
        serial: u32,
    },
}

#[derive(Subcommand, Debug)]
pub enum SecretCommands {
    /// Add a new encrypted secret
    Add {
        /// Secret identifier
        id: String,

        /// Human-readable description
        #[arg(long)]
        description: Option<String>,
    },

    /// Decrypt and display a secret value
    Get {
        /// Secret identifier
        id: String,
    },

    /// List all secrets
    List,

    /// Remove a secret
    Remove {
        /// Secret identifier
        id: String,
    },

    /// Set or update the action for a secret
    SetAction {
        /// Secret identifier
        id: String,

        /// Action type (unlock-keyring or run-cmd)
        #[arg(long)]
        action_type: String,

        /// Action arguments (collection name or command parts)
        #[arg(long)]
        args: Vec<String>,

        /// Execution order (lower runs first)
        #[arg(long)]
        order: Option<i32>,
    },

    /// Show secret metadata (without decrypting)
    Show {
        /// Secret identifier
        id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum PivCommands {
    /// Show PIV slot status for connected YubiKeys
    Status,

    /// Test YubiKey ECDH operation
    Test,

    /// Change the YubiKey PIN
    ChangePin,

    /// Change the YubiKey management key
    ChangeMgmKey,
}

/// PIN policy options
#[derive(ValueEnum, Debug, Clone)]
pub enum PinPolicyArg {
    Never,
    Once,
    Always,
}

/// Touch policy options
#[derive(ValueEnum, Debug, Clone)]
pub enum TouchPolicyArg {
    Never,
    Always,
    Cached,
}

/// Management key algorithm options
#[derive(ValueEnum, Debug, Clone)]
pub enum MgmAlgorithmArg {
    Tdes,
    Aes128,
    Aes192,
    Aes256,
}

/// Initialize logging based on verbosity flag
pub fn init_logging(verbose: bool) {
    let env = env_logger::Env::default().default_filter_or(if verbose { "info" } else { "error" });
    env_logger::Builder::from_env(env)
        .format_timestamp(None)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_parse_init_defaults() {
        let cli = Cli::parse_from(["piv-keyring-unlock", "init"]);
        match cli.command {
            Commands::Init {
                pin_policy,
                touch_policy,
                mgm_algorithm,
            } => {
                assert!(matches!(pin_policy, PinPolicyArg::Once));
                assert!(matches!(touch_policy, TouchPolicyArg::Never));
                assert!(matches!(mgm_algorithm, MgmAlgorithmArg::Tdes));
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn test_parse_init_custom_options() {
        let cli =
            Cli::parse_from(["piv-keyring-unlock", "init", "--pin-policy", "always"]);
        match cli.command {
            Commands::Init { pin_policy, .. } => {
                assert!(matches!(pin_policy, PinPolicyArg::Always));
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn test_parse_global_options() {
        let cli = Cli::parse_from([
            "piv-keyring-unlock",
            "-v",
            "--vault-path",
            "/tmp/vault.json",
            "--touch-timeout",
            "30",
            "init",
        ]);
        assert!(cli.verbose);
        assert_eq!(
            cli.vault_path,
            Some(PathBuf::from("/tmp/vault.json"))
        );
        assert_eq!(cli.touch_timeout, Some(30));
    }

    #[test]
    fn test_parse_device_add() {
        let cli = Cli::parse_from(["piv-keyring-unlock", "device", "add", "--name", "My Key"]);
        match cli.command {
            Commands::Device {
                subcommand: DeviceCommands::Add { name },
            } => {
                assert_eq!(name, Some("My Key".to_string()));
            }
            _ => panic!("expected Device Add command"),
        }
    }

    #[test]
    fn test_parse_device_remove() {
        let cli = Cli::parse_from(["piv-keyring-unlock", "device", "remove", "12345678"]);
        match cli.command {
            Commands::Device {
                subcommand: DeviceCommands::Remove { serial },
            } => {
                assert_eq!(serial, 12345678);
            }
            _ => panic!("expected Device Remove command"),
        }
    }

    #[test]
    fn test_parse_secret_add() {
        let cli = Cli::parse_from([
            "piv-keyring-unlock",
            "secret",
            "add",
            "my-secret",
            "--description",
            "Test secret",
        ]);
        match cli.command {
            Commands::Secret {
                subcommand: SecretCommands::Add { id, description },
            } => {
                assert_eq!(id, "my-secret");
                assert_eq!(description, Some("Test secret".to_string()));
            }
            _ => panic!("expected Secret Add command"),
        }
    }

    #[test]
    fn test_parse_unlock_dry_run() {
        let cli = Cli::parse_from(["piv-keyring-unlock", "unlock", "--dry-run"]);
        match cli.command {
            Commands::Unlock { dry_run } => {
                assert!(dry_run);
            }
            _ => panic!("expected Unlock command"),
        }
    }

    #[test]
    fn test_parse_piv_status() {
        let cli = Cli::parse_from(["piv-keyring-unlock", "piv", "status"]);
        assert!(matches!(
            cli.command,
            Commands::Piv {
                subcommand: PivCommands::Status,
            }
        ));
    }
}
