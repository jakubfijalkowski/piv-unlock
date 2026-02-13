use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::crypto;
use crate::crypto::types::MasterKey;
use crate::piv::{PivManager, PivConfig};
use crate::vault::{Device, Vault};

/// Decrypt the master key using any connected enrolled device.
///
/// Finds a connected YubiKey whose serial matches an enrolled device,
/// performs ECDH to recover the shared secret, then decrypts the master key.
pub fn decrypt_master_key(
    vault: &Vault,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<MasterKey> {
    // List connected devices
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    // Find a connected device that's enrolled in the vault
    for yk_info in &connected {
        let serial_u32 = u32::from(yk_info.serial);
        if let Some(enrolled_device) = vault.get_device(serial_u32) {
            // Found an enrolled device — decrypt master key
            let ephemeral_pk =
                crypto::parse_ephemeral_pubkey(&enrolled_device.encrypted_master_key)
                    .context("Failed to parse ephemeral public key from vault")?;

            let mut yubikey = piv
                .open(yk_info.serial)
                .context("Failed to open YubiKey")?;

            let shared_secret = piv
                .ecdh(&mut yubikey, pin, &ephemeral_pk)
                .context("ECDH failed — wrong PIN or device error")?;

            let master_key =
                crypto::decrypt_with_shared_secret(
                    &enrolled_device.encrypted_master_key,
                    &shared_secret,
                )
                .context("Failed to decrypt master key")?;

            return Ok(master_key);
        }
    }

    bail!(
        "No connected YubiKey matches an enrolled device. \
         Please insert an enrolled YubiKey and try again."
    );
}

/// Run the device add command
pub fn run_add(
    vault_path: &Path,
    device_name: Option<&str>,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    // 1. Load vault
    let mut vault = Vault::load_from(vault_path)
        .context("Failed to load vault")?;

    // 2. Decrypt master key using an existing enrolled device
    eprintln!("Decrypting master key using enrolled device...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    // 3. List connected devices and find one not yet enrolled
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    let mut new_device_info = None;
    for yk_info in &connected {
        let serial_u32 = u32::from(yk_info.serial);
        if !vault.has_device(serial_u32) {
            new_device_info = Some(yk_info);
            break;
        }
    }

    let new_info = match new_device_info {
        Some(info) => info,
        None => {
            // All connected devices are already enrolled; prompt to insert new one
            bail!(
                "All connected YubiKeys are already enrolled. \
                 Please insert the new YubiKey and try again."
            );
        }
    };

    let serial = new_info.serial;
    eprintln!("Found new YubiKey with serial {}", u32::from(serial));

    // 4. Get or generate key for the new device
    let public_key = if let Some(ref pk) = new_info.public_key {
        eprintln!("Using existing key in slot.");
        pk.clone()
    } else {
        eprintln!("No key found in slot. Generating a new ECC P-256 key...");
        let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;
        let mgm_key = PivManager::get_default_mgm_key(&yubikey)
            .context("Failed to get default management key")?;
        piv.generate_key(&mut yubikey, &mgm_key)
            .context("Failed to generate key")?
    };

    // 5. Get device name
    let name = if let Some(n) = device_name {
        n.to_string()
    } else {
        eprint!(
            "Enter a name for this device [YubiKey {}]: ",
            u32::from(serial)
        );
        io::stderr().flush()?;

        let stdin = io::stdin();
        let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            format!("YubiKey {}", u32::from(serial))
        } else {
            trimmed
        }
    };

    // 6. Encrypt master key for new device
    let encrypted = crypto::encrypt_for_pubkey(master_key.as_ref(), &public_key)
        .context("Failed to encrypt master key for device")?;

    let fingerprint = crypto::fingerprint(&public_key);

    // 7. Add device to vault and save
    vault.set_device(Device {
        serial: u32::from(serial),
        name: name.clone(),
        enrolled_at: chrono::Utc::now(),
        public_key_fingerprint: fingerprint,
        encrypted_master_key: encrypted,
    });

    vault
        .save_to(vault_path)
        .context("Failed to save vault")?;

    eprintln!(
        "Device '{}' (serial {}) enrolled successfully.",
        name,
        u32::from(serial)
    );

    Ok(())
}

/// Run the device list command
pub fn run_list(vault_path: &Path) -> Result<()> {
    let vault = Vault::load_from(vault_path)
        .context("Failed to load vault")?;

    if vault.devices.is_empty() {
        println!("No devices enrolled.");
        return Ok(());
    }

    println!("{:<12} {:<24} {}", "SERIAL", "NAME", "ENROLLED");
    println!("{}", "-".repeat(60));
    for device in &vault.devices {
        println!(
            "{:<12} {:<24} {}",
            device.serial,
            device.name,
            device.enrolled_at.format("%Y-%m-%d %H:%M:%S UTC"),
        );
    }

    Ok(())
}

/// Run the device remove command
pub fn run_remove(vault_path: &Path, serial: u32) -> Result<()> {
    let mut vault = Vault::load_from(vault_path)
        .context("Failed to load vault")?;

    if !vault.has_device(serial) {
        bail!("No device with serial {} is enrolled in the vault.", serial);
    }

    // Warn if this is the last device
    if vault.devices.len() == 1 {
        eprintln!(
            "WARNING: This is the last enrolled device. \
             Removing it will make the vault permanently unrecoverable!"
        );
        eprint!("Type 'yes' to confirm removal: ");
        io::stderr().flush()?;

        let stdin = io::stdin();
        let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
        if line.trim() != "yes" {
            bail!("Removal cancelled.");
        }
    } else {
        eprint!("Remove device {} from vault? [y/N]: ", serial);
        io::stderr().flush()?;

        let stdin = io::stdin();
        let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
        if !line.trim().eq_ignore_ascii_case("y") {
            bail!("Removal cancelled.");
        }
    }

    let removed = vault.remove_device(serial);
    vault
        .save_to(vault_path)
        .context("Failed to save vault")?;

    if let Some(dev) = removed {
        eprintln!("Device '{}' (serial {}) removed.", dev.name, dev.serial);
        eprintln!(
            "Note: The PIV key remains on the YubiKey. \
             Consider rotating the master key if the device was compromised."
        );
    }

    Ok(())
}

/// Non-interactive device remove for testing
pub fn run_remove_non_interactive(vault_path: &Path, serial: u32) -> Result<()> {
    let mut vault = Vault::load_from(vault_path)
        .context("Failed to load vault")?;

    if !vault.has_device(serial) {
        bail!("No device with serial {} is enrolled in the vault.", serial);
    }

    vault.remove_device(serial);
    vault
        .save_to(vault_path)
        .context("Failed to save vault")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::types::EciesEncryptedData;
    use chrono::Utc;

    fn make_test_vault_with_devices(count: usize) -> Vault {
        let mut vault = Vault::new();
        for i in 0..count {
            vault.set_device(Device {
                serial: 1000 + i as u32,
                name: format!("Device {}", i + 1),
                enrolled_at: Utc::now(),
                public_key_fingerprint: format!("sha256:test{i}"),
                encrypted_master_key: EciesEncryptedData {
                    ephemeral_pubkey: "dGVzdA==".to_string(),
                    nonce: "bm9uY2U=".to_string(),
                    ciphertext: "Y3Q=".to_string(),
                },
            });
        }
        vault
    }

    #[test]
    fn test_device_list_format() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault_with_devices(2);
        vault.save_to(&path).expect("save");

        // run_list writes to stdout, just verify it doesn't error
        run_list(&path).expect("list should succeed");
    }

    #[test]
    fn test_device_remove_updates_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault_with_devices(2);
        vault.save_to(&path).expect("save");

        run_remove_non_interactive(&path, 1000).expect("remove");

        let reloaded = Vault::load_from(&path).expect("reload");
        assert_eq!(reloaded.devices.len(), 1);
        assert!(!reloaded.has_device(1000));
        assert!(reloaded.has_device(1001));
    }

    #[test]
    fn test_device_remove_nonexistent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault_with_devices(1);
        vault.save_to(&path).expect("save");

        let result = run_remove_non_interactive(&path, 9999);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("9999"));
    }
}
