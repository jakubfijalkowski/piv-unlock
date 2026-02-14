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
            let config = piv::PivConfig {
                touch_timeout_secs: secs,
                ..piv::PivConfig::default()
            };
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
                let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
                let pin_ref = pin.as_ref().map(|s| s.as_bytes());
                cli::device::run_add(
                    &vault_path,
                    name.as_deref(),
                    &piv_mgr,
                    pin_ref,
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
                    let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
                    let pin_ref = pin.as_ref().map(|s| s.as_bytes());
                    cli::secret::run_add(
                        &vault_path,
                        &id,
                        description.as_deref(),
                        &piv_mgr,
                        pin_ref,
                    )
                }
                SecretCommands::Get { id } => {
                    let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
                    let pin_ref = pin.as_ref().map(|s| s.as_bytes());
                    cli::secret::run_get(&vault_path, &id, &piv_mgr, pin_ref)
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
                } => {
                    let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
                    let pin_ref = pin.as_ref().map(|s| s.as_bytes());
                    cli::secret::run_set_action(
                        &vault_path,
                        &id,
                        &action_type,
                        &args,
                        order,
                        &piv_mgr,
                        pin_ref,
                    )
                }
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
                    let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
                    let pin_ref = pin.as_ref().map(|s| s.as_bytes());
                    cli::piv_cmds::run_test(&vault_path, &piv_mgr, pin_ref)
                }
                PivCommands::ChangePin => cli::piv_cmds::run_change_pin(&piv_mgr),
                PivCommands::ChangeMgmKey => {
                    cli::piv_cmds::run_change_mgm_key(&piv_mgr)
                }
            }
        }
        Commands::Unlock { dry_run } => {
            let piv_mgr = make_piv_manager(touch_timeout);
            if dry_run {
                cli::unlock::run(&vault_path, true, &piv_mgr, None)
            } else {
                let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
                let pin_ref = pin.as_ref().map(|s| s.as_bytes());
                cli::unlock::run(&vault_path, false, &piv_mgr, pin_ref)
            }
        }
        Commands::UnlockKeyring => {
            let piv_mgr = make_piv_manager(touch_timeout);
            let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
            let pin_ref = pin.as_ref().map(|s| s.as_bytes());
            cli::unlock::run_unlock_keyring(&vault_path, &piv_mgr, pin_ref)
        }
        Commands::RotateMasterKey => {
            let piv_mgr = make_piv_manager(touch_timeout);
            let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
            let pin_ref = pin.as_ref().map(|s| s.as_bytes());
            cli::rotate::run(&vault_path, &piv_mgr, pin_ref)
        }
    }
}
