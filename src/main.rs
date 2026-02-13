mod action;
mod cli;
mod crypto;
mod keyring;
mod memory;
mod notify;
mod pinentry;
mod piv;
mod vault;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands, DeviceCommands, PivCommands, SecretCommands};

fn main() {
    let cli = Cli::parse();
    cli::init_logging(cli.verbose);
    memory::init_memory_protection();

    if let Err(e) = run(cli) {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

/// Create a PivManager, optionally overriding the touch timeout.
fn make_piv_manager(touch_timeout: Option<u64>) -> piv::PivManager {
    match touch_timeout {
        Some(secs) => {
            let mut config = piv::PivConfig::default();
            config.touch_timeout_secs = secs;
            piv::PivManager::with_config(config)
        }
        None => piv::PivManager::new(),
    }
}

fn run(cli: Cli) -> Result<()> {
    let vault_path = cli
        .vault_path
        .unwrap_or_else(vault::Vault::default_path);
    let touch_timeout = cli.touch_timeout;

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
                let piv_mgr = make_piv_manager(touch_timeout);
                cli::device::run_add(
                    &vault_path,
                    name.as_deref(),
                    &piv_mgr,
                    None,
                )
            }
            DeviceCommands::List => cli::device::run_list(&vault_path),
            DeviceCommands::Remove { serial } => {
                cli::device::run_remove(&vault_path, serial)
            }
        },
        Commands::Secret { subcommand } => {
            let piv_mgr = make_piv_manager(touch_timeout);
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
                SecretCommands::SetAction {
                    id,
                    action_type,
                    args,
                    order,
                } => cli::secret::run_set_action(
                    &vault_path,
                    &id,
                    &action_type,
                    &args,
                    order,
                    &piv_mgr,
                    None,
                ),
                SecretCommands::Show { id } => {
                    cli::secret::run_show(&vault_path, &id)
                }
            }
        }
        Commands::Piv { subcommand } => {
            let piv_mgr = make_piv_manager(touch_timeout);
            match subcommand {
                PivCommands::Status => {
                    let vp = if vault_path.exists() {
                        Some(vault_path.as_path())
                    } else {
                        None
                    };
                    cli::piv_cmds::run_status(vp, &piv_mgr)
                }
                PivCommands::Test => {
                    cli::piv_cmds::run_test(&vault_path, &piv_mgr, None)
                }
                PivCommands::ChangePin => cli::piv_cmds::run_change_pin(&piv_mgr),
                PivCommands::ChangeMgmKey => {
                    cli::piv_cmds::run_change_mgm_key(&piv_mgr)
                }
            }
        }
        Commands::Unlock { dry_run } => {
            let piv_mgr = make_piv_manager(touch_timeout);
            cli::unlock::run(&vault_path, dry_run, &piv_mgr, None)
        }
        Commands::UnlockKeyring => {
            let piv_mgr = make_piv_manager(touch_timeout);
            cli::unlock::run_unlock_keyring(&vault_path, &piv_mgr, None)
        }
        Commands::RotateMasterKey => {
            let piv_mgr = make_piv_manager(touch_timeout);
            cli::rotate::run(&vault_path, &piv_mgr, None)
        }
    }
}
