use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::piv::PivManager;
use crate::vault::Vault;

/// Run the piv status command
pub fn run_status(vault_path: Option<&Path>, piv: &PivManager) -> Result<()> {
    let vault = vault_path.and_then(|p| Vault::load_from(p).ok());

    let devices = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    if devices.is_empty() {
        println!("No YubiKeys connected.");
        return Ok(());
    }

    for dev in &devices {
        let serial_u32 = u32::from(dev.serial);
        println!("YubiKey serial: {serial_u32}");

        // Check enrollment status
        if let Some(ref v) = vault {
            if let Some(enrolled) = v.get_device(serial_u32) {
                println!("  Enrolled:     yes (\"{}\")", enrolled.name);
                println!("  Fingerprint:  {}", enrolled.public_key_fingerprint);
            } else {
                println!("  Enrolled:     no");
            }
        }

        // Show slot info
        if dev.has_key_in_slot {
            if let Some(ref si) = dev.slot_info {
                println!("  Slot key:     {:?}", si.algorithm);
                println!("  PIN policy:   {:?}", si.pin_policy);
                println!("  Touch policy: {:?}", si.touch_policy);
            }
        } else {
            println!("  Slot key:     (empty)");
        }

        println!();
    }

    Ok(())
}

/// Run the piv test command
pub fn run_test(
    vault_path: &Path,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    eprintln!("Testing decryption with enrolled YubiKey...");

    let _master_key = crate::cli::device::decrypt_master_key(&vault, piv, pin)?;

    // If we got here, decryption succeeded
    let key_id = &vault.master_key_id;
    eprintln!("Success! Master key decrypted (key_id: {key_id}).");
    eprintln!(
        "Vault has {} device(s) and {} secret(s).",
        vault.devices.len(),
        vault.secrets.len()
    );

    Ok(())
}

/// Run the piv change-pin command
pub fn run_change_pin(piv: &PivManager) -> Result<()> {
    let devices = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    if devices.is_empty() {
        bail!("No YubiKeys connected.");
    }

    let serial = devices[0].serial;
    eprintln!("Using YubiKey serial {}", u32::from(serial));

    eprint!("Current PIN: ");
    io::stderr().flush()?;
    let stdin = io::stdin();
    let old_pin = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;

    eprint!("New PIN: ");
    io::stderr().flush()?;
    let new_pin = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;

    let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;
    piv.change_pin(&mut yubikey, old_pin.trim().as_bytes(), new_pin.trim().as_bytes())
        .context("Failed to change PIN")?;

    eprintln!("PIN changed successfully.");
    Ok(())
}

/// Run the piv change-mgm-key command
pub fn run_change_mgm_key(piv: &PivManager) -> Result<()> {
    let devices = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    if devices.is_empty() {
        bail!("No YubiKeys connected.");
    }

    let serial = devices[0].serial;
    eprintln!("Using YubiKey serial {}", u32::from(serial));

    let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;

    eprint!("Current management key (hex, empty=default): ");
    io::stderr().flush()?;
    let stdin = io::stdin();
    let current = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;

    let current_key = if current.trim().is_empty() {
        PivManager::get_default_mgm_key(&yubikey)
            .context("Failed to get default management key")?
    } else {
        PivManager::parse_mgm_key(current.trim(), &yubikey.version())
            .context("Invalid current management key")?
    };

    eprint!("New management key (hex): ");
    io::stderr().flush()?;
    let new_key_hex = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;

    let new_key = PivManager::parse_mgm_key(new_key_hex.trim(), &yubikey.version())
        .context("Invalid new management key")?;

    piv.change_mgm_key(&mut yubikey, &current_key, &new_key)
        .context("Failed to change management key")?;

    eprintln!("Management key changed successfully.");
    Ok(())
}
