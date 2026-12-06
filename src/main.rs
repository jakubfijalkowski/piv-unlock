mod action;
mod cli;
mod crypto;
mod memory;
mod piv;
mod ui;
mod vault;

use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands, DeviceCommands, SecretCommands};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let cli = Cli::parse();
    ui::init_logging(cli.verbose);
    memory::init_memory_protection();

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui::error(&format!("{e:#}"));
            ExitCode::FAILURE
        }
    }
}

/// Create a `PivManager`, optionally overriding the touch timeout.
fn make_piv_manager(touch_timeout: Option<u64>) -> piv::PivManager {
    match touch_timeout {
        Some(secs) => piv::PivManager::with_config(piv::PivConfig {
            touch_timeout_secs: secs,
            ..piv::PivConfig::default()
        }),
        None => piv::PivManager::new(),
    }
}

/// View a collected PIN as the bytes the PIV layer takes.
fn pin_bytes(pin: Option<&Zeroizing<String>>) -> Option<&[u8]> {
    pin.map(|pin| pin.as_bytes())
}

fn run(cli: Cli) -> Result<()> {
    let vault_path = cli.vault_path.unwrap_or_else(vault::Vault::default_path);
    let vault_path = vault_path.as_path();
    let piv = make_piv_manager(cli.touch_timeout);

    match cli.command {
        Commands::Init { key_policy } => cli::init::run(vault_path, key_policy, &piv),
        Commands::Device { subcommand } => match subcommand {
            DeviceCommands::Add { name, key_policy } => {
                let pin = ui::collect_pin_if_needed(vault_path, &piv)?;
                cli::device::run_add(
                    vault_path,
                    name.as_deref(),
                    key_policy,
                    &piv,
                    pin_bytes(pin.as_ref()),
                )
            }
            DeviceCommands::List => cli::device::run_list(vault_path),
            DeviceCommands::Remove { serial } => cli::device::run_remove(vault_path, serial),
        },
        Commands::Secret { subcommand } => match subcommand {
            SecretCommands::Add {
                id,
                description,
                action_order,
                action_cmd,
            } => {
                let pin = ui::collect_pin_if_needed(vault_path, &piv)?;
                cli::secret::run_add(
                    vault_path,
                    &id,
                    description.as_deref(),
                    &action_cmd,
                    action_order,
                    &piv,
                    pin_bytes(pin.as_ref()),
                )
            }
            SecretCommands::Get { id } => {
                let pin = ui::collect_pin_if_needed(vault_path, &piv)?;
                cli::secret::run_get(vault_path, &id, &piv, pin_bytes(pin.as_ref()))
            }
            SecretCommands::List => cli::secret::run_list(vault_path),
            SecretCommands::Remove { id } => cli::secret::run_remove(vault_path, &id),
            SecretCommands::Show { id } => cli::secret::run_show(vault_path, &id),
        },
        // A single secret's action always runs; `--dry-run` applies only to unlocking everything.
        Commands::Unlock { id: Some(id), .. } => {
            let pin = ui::collect_pin_if_needed(vault_path, &piv)?;
            cli::unlock::run_single(vault_path, &id, &piv, pin_bytes(pin.as_ref()))
        }
        Commands::Unlock {
            id: None,
            dry_run: true,
        } => cli::unlock::run_dry(vault_path),
        Commands::Unlock {
            id: None,
            dry_run: false,
        } => {
            let pin = ui::collect_pin_if_needed(vault_path, &piv)?;
            cli::unlock::run(vault_path, &piv, pin_bytes(pin.as_ref()))
        }
        Commands::RotateMasterKey => {
            let pin = ui::collect_pin_if_needed(vault_path, &piv)?;
            cli::rotate::run(vault_path, &piv, pin_bytes(pin.as_ref()))
        }
    }
}
