pub mod device;
pub mod init;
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
        #[arg(long)]
        pin_policy: PinPolicyArg,

        /// Touch policy for the PIV slot
        #[arg(long)]
        touch_policy: TouchPolicyArg,

        /// Management key algorithm
        #[arg(long)]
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

    /// Decrypt and execute actions
    Unlock {
        /// Secret ID to unlock (omit for all)
        id: Option<String>,
        /// Show what would be done without executing
        #[arg(long)]
        dry_run: bool,
    },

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

        /// PIN policy for the PIV slot
        #[arg(long)]
        pin_policy: PinPolicyArg,

        /// Touch policy for the PIV slot
        #[arg(long)]
        touch_policy: TouchPolicyArg,

        /// Management key algorithm
        #[arg(long)]
        mgm_algorithm: MgmAlgorithmArg,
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

        /// Execution order for action (lower runs first)
        #[arg(long)]
        action_order: Option<u32>,

        /// Action command to execute during unlock (everything after --)
        #[arg(last = true)]
        action_cmd: Vec<String>,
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

    /// Show secret metadata (without decrypting)
    Show {
        /// Secret identifier
        id: String,
    },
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

/// Convert CLI pin policy arg to yubikey PinPolicy
pub fn to_pin_policy(arg: &PinPolicyArg) -> yubikey::PinPolicy {
    match arg {
        PinPolicyArg::Never => yubikey::PinPolicy::Never,
        PinPolicyArg::Once => yubikey::PinPolicy::Once,
        PinPolicyArg::Always => yubikey::PinPolicy::Always,
    }
}

/// Convert CLI touch policy arg to yubikey TouchPolicy
pub fn to_touch_policy(arg: &TouchPolicyArg) -> yubikey::TouchPolicy {
    match arg {
        TouchPolicyArg::Never => yubikey::TouchPolicy::Never,
        TouchPolicyArg::Always => yubikey::TouchPolicy::Always,
        TouchPolicyArg::Cached => yubikey::TouchPolicy::Cached,
    }
}

/// Convert CLI management key algorithm arg to yubikey MgmAlgorithmId
pub fn to_mgm_algorithm(arg: &MgmAlgorithmArg) -> yubikey::MgmAlgorithmId {
    match arg {
        MgmAlgorithmArg::Tdes => yubikey::MgmAlgorithmId::ThreeDes,
        MgmAlgorithmArg::Aes128 => yubikey::MgmAlgorithmId::Aes128,
        MgmAlgorithmArg::Aes192 => yubikey::MgmAlgorithmId::Aes192,
        MgmAlgorithmArg::Aes256 => yubikey::MgmAlgorithmId::Aes256,
    }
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
    fn test_parse_init_requires_policies() {
        // init without required policy args should fail
        let result = Cli::try_parse_from(["piv-keyring-unlock", "init"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_init_with_policies() {
        let cli = Cli::parse_from([
            "piv-keyring-unlock",
            "init",
            "--pin-policy",
            "always",
            "--touch-policy",
            "cached",
            "--mgm-algorithm",
            "aes256",
        ]);
        match cli.command {
            Commands::Init {
                pin_policy,
                touch_policy,
                mgm_algorithm,
            } => {
                assert!(matches!(pin_policy, PinPolicyArg::Always));
                assert!(matches!(touch_policy, TouchPolicyArg::Cached));
                assert!(matches!(mgm_algorithm, MgmAlgorithmArg::Aes256));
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
            "--pin-policy",
            "once",
            "--touch-policy",
            "never",
            "--mgm-algorithm",
            "tdes",
        ]);
        assert!(cli.verbose);
        assert_eq!(cli.vault_path, Some(PathBuf::from("/tmp/vault.json")));
        assert_eq!(cli.touch_timeout, Some(30));
    }

    #[test]
    fn test_parse_device_add() {
        let cli = Cli::parse_from([
            "piv-keyring-unlock",
            "device",
            "add",
            "--name",
            "My Key",
            "--pin-policy",
            "once",
            "--touch-policy",
            "never",
            "--mgm-algorithm",
            "tdes",
        ]);
        match cli.command {
            Commands::Device {
                subcommand:
                    DeviceCommands::Add {
                        name,
                        pin_policy,
                        touch_policy,
                        mgm_algorithm,
                    },
            } => {
                assert_eq!(name, Some("My Key".to_string()));
                assert!(matches!(pin_policy, PinPolicyArg::Once));
                assert!(matches!(touch_policy, TouchPolicyArg::Never));
                assert!(matches!(mgm_algorithm, MgmAlgorithmArg::Tdes));
            }
            _ => panic!("expected Device Add command"),
        }
    }

    #[test]
    fn test_parse_device_add_requires_policies() {
        let result = Cli::try_parse_from(["piv-keyring-unlock", "device", "add"]);
        assert!(result.is_err());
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
                subcommand:
                    SecretCommands::Add {
                        id,
                        description,
                        action_order,
                        action_cmd,
                    },
            } => {
                assert_eq!(id, "my-secret");
                assert_eq!(description, Some("Test secret".to_string()));
                assert_eq!(action_order, None);
                assert!(action_cmd.is_empty());
            }
            _ => panic!("expected Secret Add command"),
        }
    }

    #[test]
    fn test_parse_secret_add_with_action() {
        let cli = Cli::parse_from([
            "piv-keyring-unlock",
            "secret",
            "add",
            "my-id",
            "--action-order",
            "10",
            "--",
            "gnome-keyring-daemon",
            "--unlock",
        ]);
        match cli.command {
            Commands::Secret {
                subcommand:
                    SecretCommands::Add {
                        id,
                        action_order,
                        action_cmd,
                        ..
                    },
            } => {
                assert_eq!(id, "my-id");
                assert_eq!(action_order, Some(10));
                assert_eq!(
                    action_cmd,
                    vec!["gnome-keyring-daemon".to_string(), "--unlock".to_string()]
                );
            }
            _ => panic!("expected Secret Add command"),
        }
    }

    #[test]
    fn test_parse_unlock_dry_run() {
        let cli = Cli::parse_from(["piv-keyring-unlock", "unlock", "--dry-run"]);
        match cli.command {
            Commands::Unlock { id, dry_run } => {
                assert!(dry_run);
                assert!(id.is_none());
            }
            _ => panic!("expected Unlock command"),
        }
    }

    #[test]
    fn test_parse_unlock_single() {
        let cli = Cli::parse_from(["piv-keyring-unlock", "unlock", "my-secret"]);
        match cli.command {
            Commands::Unlock { id, dry_run } => {
                assert_eq!(id, Some("my-secret".to_string()));
                assert!(!dry_run);
            }
            _ => panic!("expected Unlock command"),
        }
    }
}
