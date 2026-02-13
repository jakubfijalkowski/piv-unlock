mod cli;
mod crypto;
mod pinentry;
mod piv;
mod vault;

use anyhow::{bail, Result};
use clap::Parser;
use cli::{Cli, Commands, DeviceCommands, PivCommands, SecretCommands};

fn main() {
    let cli = Cli::parse();
    cli::init_logging(cli.verbose);

    if let Err(e) = run(cli) {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let vault_path = cli
        .vault_path
        .unwrap_or_else(vault::Vault::default_path);

    match cli.command {
        Commands::Init {
            ref pin_policy,
            ref touch_policy,
            ref mgm_algorithm,
        } => {
            cli::init::run(
                &vault_path,
                pin_policy,
                touch_policy,
                mgm_algorithm,
                cli.touch_timeout,
            )
        }
        Commands::Device { subcommand } => match subcommand {
            DeviceCommands::Add { name } => {
                let piv_mgr = piv::PivManager::new();
                cli::device::run_add(
                    &vault_path,
                    name.as_deref(),
                    &piv_mgr,
                    None, // PIN will be prompted via pinentry in future
                )
            }
            DeviceCommands::List => cli::device::run_list(&vault_path),
            DeviceCommands::Remove { serial } => {
                cli::device::run_remove(&vault_path, serial)
            }
        },
        Commands::Secret { subcommand } => {
            let piv_mgr = piv::PivManager::new();
            match subcommand {
                SecretCommands::Add { id, description } => {
                    cli::secret::run_add(
                        &vault_path,
                        &id,
                        description.as_deref(),
                        &piv_mgr,
                        None,
                    )
                }
                SecretCommands::Get { id } => {
                    cli::secret::run_get(&vault_path, &id, &piv_mgr, None)
                }
                SecretCommands::List => cli::secret::run_list(&vault_path),
                SecretCommands::Remove { id } => {
                    cli::secret::run_remove(&vault_path, &id)
                }
                SecretCommands::SetAction { .. } => {
                    bail!("secret set-action command not yet implemented");
                }
                SecretCommands::Show { .. } => {
                    bail!("secret show command not yet implemented");
                }
            }
        }
        Commands::Piv { subcommand } => match subcommand {
            PivCommands::Status => {
                bail!("piv status command not yet implemented");
            }
            PivCommands::Test => {
                bail!("piv test command not yet implemented");
            }
            PivCommands::ChangePin => {
                bail!("piv change-pin command not yet implemented");
            }
            PivCommands::ChangeMgmKey => {
                bail!("piv change-mgm-key command not yet implemented");
            }
        },
        Commands::Unlock { .. } => {
            bail!("unlock command not yet implemented");
        }
        Commands::UnlockKeyring => {
            bail!("unlock-keyring command not yet implemented");
        }
        Commands::RotateMasterKey => {
            let piv_mgr = piv::PivManager::new();
            cli::rotate::run(&vault_path, &piv_mgr, None)
        }
    }
}
