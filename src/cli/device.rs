use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Write};
use std::path::Path;
use zeroize::Zeroizing;

use crate::crypto;
use crate::crypto::types::MasterKey;
use crate::piv::{PinPolicy, PivManager};
use crate::vault::{Device, Vault};
use super::{MgmAlgorithmArg, PinPolicyArg, TouchPolicyArg, to_mgm_algorithm, to_pin_policy, to_touch_policy};

/// Check if any enrolled connected device requires a PIN, and if so, collect it.
///
/// Checks the PIN policy of connected enrolled devices. If any requires a PIN
/// (policy other than `Never`), collects it via pinentry with a stdin fallback.
///
/// Returns `None` if no PIN is needed.
pub fn collect_pin_if_needed(
    vault_path: &Path,
    piv: &PivManager,
) -> Result<Option<Zeroizing<String>>> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    // Check if any enrolled connected device requires PIN
    let needs_pin = vault.devices.iter().any(|enrolled| {
        connected.iter().any(|yk| {
            u32::from(yk.serial) == enrolled.serial
                && yk
                    .slot_info
                    .as_ref()
                    .is_none_or(|si| !matches!(si.pin_policy, PinPolicy::Never))
        })
    });

    if !needs_pin {
        return Ok(None);
    }

    // Try pinentry first
    match crate::pinentry::get_pin(&crate::pinentry::PinRequest {
        title: "YubiKey PIN".to_string(),
        description: "Enter the PIN for your YubiKey".to_string(),
        prompt: "PIN:".to_string(),
        error: None,
    }) {
        Ok(pin) => return Ok(Some(pin)),
        Err(crate::pinentry::PinentryError::Cancelled) => {
            bail!("PIN entry cancelled.");
        }
        Err(e) => {
            log::debug!("Pinentry unavailable ({e}), falling back to stdin");
        }
    }

    // Fallback: read from stdin
    eprint!("YubiKey PIN: ");
    io::stderr().flush()?;
    let stdin = io::stdin();
    let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        bail!("No PIN provided.");
    }
    Ok(Some(Zeroizing::new(trimmed)))
}

/// Collect management key from stdin as hex input.
///
/// In TTY mode: prompt on stderr with hidden input.
/// In pipe mode: read a line from stdin.
///
/// The `algorithm` parameter determines how the hex input is parsed
/// (expected key length and algorithm tag). It comes from the
/// `--mgm-algorithm` CLI flag.
pub fn collect_mgm_key(
    algorithm: yubikey::MgmAlgorithmId,
) -> Result<yubikey::MgmKey> {
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } != 0;

    eprint!("Enter management key (hex): ");
    io::stderr().flush()?;

    let line = if is_tty {
        read_line_hidden()?
    } else {
        let stdin = io::stdin();
        stdin.lock().lines().next().unwrap_or(Ok(String::new()))?
    };

    let trimmed = line.trim();
    if trimmed.is_empty() {
        bail!("Management key is required. No default is used.");
    }

    PivManager::parse_mgm_key(trimmed, algorithm)
        .context("Invalid management key")
}

/// Read a line from stdin with echo disabled (for TTY input).
fn read_line_hidden() -> Result<String> {
    use std::mem::MaybeUninit;

    unsafe {
        let mut old_termios = MaybeUninit::zeroed().assume_init();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut old_termios) != 0 {
            // Fallback to regular read if tcgetattr fails
            let stdin = io::stdin();
            let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
            eprintln!();
            return Ok(line);
        }

        let mut new_termios = old_termios;
        new_termios.c_lflag &= !libc::ECHO;
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &new_termios);

        let stdin = io::stdin();
        let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;

        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &old_termios);
        eprintln!(); // newline after hidden input

        Ok(line)
    }
}

/// Decrypt the master key using any connected enrolled device.
///
/// Tries all connected YubiKeys that match enrolled devices (in vault
/// enrollment order). For each, verifies the public key fingerprint matches,
/// then attempts ECDH and master key decryption. On failure, logs a warning
/// and continues to the next device. Returns the first successful result
/// or a combined error with per-device failure reasons.
pub fn decrypt_master_key(
    vault: &Vault,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<MasterKey> {
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    // Build list of enrolled connected devices (in vault enrollment order)
    let mut candidates: Vec<_> = Vec::new();
    for enrolled_device in &vault.devices {
        for yk_info in &connected {
            if u32::from(yk_info.serial) == enrolled_device.serial {
                candidates.push((yk_info, enrolled_device));
            }
        }
    }

    if candidates.is_empty() {
        bail!(
            "No connected YubiKey matches an enrolled device. \
             Please insert an enrolled YubiKey and try again."
        );
    }

    let mut failures: Vec<String> = Vec::new();

    for (yk_info, enrolled_device) in &candidates {
        let serial_u32 = u32::from(yk_info.serial);
        log::info!(
            "Trying device '{}' (serial {})",
            enrolled_device.name,
            serial_u32
        );

        // Check fingerprint match if device has a key in slot
        if let Some(ref pk) = yk_info.public_key {
            let connected_fp = crypto::fingerprint(pk);
            if connected_fp != enrolled_device.public_key_fingerprint {
                let msg = format!(
                    "serial {}: fingerprint mismatch (slot key changed since enrollment)",
                    serial_u32
                );
                log::warn!("{}", msg);
                failures.push(msg);
                continue;
            }
        }

        // Attempt ECDH and decryption
        let ephemeral_pk =
            match crypto::parse_ephemeral_pubkey(&enrolled_device.encrypted_master_key) {
                Ok(pk) => pk,
                Err(e) => {
                    let msg = format!(
                        "serial {}: failed to parse ephemeral key: {}",
                        serial_u32, e
                    );
                    log::warn!("{}", msg);
                    failures.push(msg);
                    continue;
                }
            };

        let mut yubikey = match piv.open(yk_info.serial) {
            Ok(yk) => yk,
            Err(e) => {
                let msg = format!("serial {}: failed to open device: {}", serial_u32, e);
                log::warn!("{}", msg);
                failures.push(msg);
                continue;
            }
        };

        let shared_secret = match piv.ecdh(&mut yubikey, pin, &ephemeral_pk) {
            Ok(ss) => ss,
            Err(e) => {
                let msg = format!("serial {}: ECDH failed: {}", serial_u32, e);
                log::warn!("{}", msg);
                failures.push(msg);
                continue;
            }
        };

        match crypto::decrypt_with_shared_secret(
            &enrolled_device.encrypted_master_key,
            &shared_secret,
        ) {
            Ok(master_key) => {
                log::info!(
                    "Successfully decrypted master key with device serial {}",
                    serial_u32
                );
                return Ok(master_key);
            }
            Err(e) => {
                let msg = format!("serial {}: master key decryption failed: {}", serial_u32, e);
                log::warn!("{}", msg);
                failures.push(msg);
            }
        }
    }

    // All enrolled connected devices failed
    let details = failures.join("; ");
    bail!(
        "Failed to decrypt master key with any enrolled device. Tried {} device(s): {}",
        candidates.len(),
        details
    );
}

/// Run the device add command
pub fn run_add(
    vault_path: &Path,
    device_name: Option<&str>,
    pin_policy: &PinPolicyArg,
    touch_policy: &TouchPolicyArg,
    mgm_algorithm: &MgmAlgorithmArg,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    // 1. Load vault
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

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
        *pk
    } else {
        eprintln!("No key found in slot. Generating a new ECC P-256 key...");
        let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;
        let mgm_key = collect_mgm_key(to_mgm_algorithm(mgm_algorithm))
            .context("Failed to collect management key")?;
        let pp = to_pin_policy(pin_policy);
        let tp = to_touch_policy(touch_policy);
        piv.generate_key(&mut yubikey, &mgm_key, pp, tp)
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

    vault.save_to(vault_path).context("Failed to save vault")?;

    eprintln!(
        "Device '{}' (serial {}) enrolled successfully.",
        name,
        u32::from(serial)
    );

    Ok(())
}

/// Run the device list command
pub fn run_list(vault_path: &Path) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if vault.devices.is_empty() {
        println!("No devices enrolled.");
        return Ok(());
    }

    println!("{:<12} {:<24} ENROLLED", "SERIAL", "NAME");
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
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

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
    vault.save_to(vault_path).context("Failed to save vault")?;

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
#[cfg(test)]
pub fn run_remove_non_interactive(vault_path: &Path, serial: u32) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if !vault.has_device(serial) {
        bail!("No device with serial {} is enrolled in the vault.", serial);
    }

    vault.remove_device(serial);
    vault.save_to(vault_path).context("Failed to save vault")?;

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
