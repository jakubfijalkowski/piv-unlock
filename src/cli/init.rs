use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::crypto;
use crate::piv::{PivConfig, PivManager};
use crate::vault::{Device, Vault};

use super::{MgmAlgorithmArg, PinPolicyArg, TouchPolicyArg};

/// Run the init command
pub fn run(
    vault_path: &Path,
    pin_policy: &PinPolicyArg,
    touch_policy: &TouchPolicyArg,
    _mgm_algorithm: &MgmAlgorithmArg,
    touch_timeout: Option<u64>,
) -> Result<()> {
    // 1. Check vault doesn't already exist
    if vault_path.exists() {
        bail!(
            "Vault already exists at {}. Use 'device add' to enroll additional YubiKeys.",
            vault_path.display()
        );
    }

    // Build PivConfig from CLI args
    let config = PivConfig {
        pin_policy: to_pin_policy(pin_policy),
        touch_policy: to_touch_policy(touch_policy),
        touch_timeout_secs: touch_timeout.unwrap_or(15),
        ..PivConfig::default()
    };

    let piv = PivManager::with_config(config);

    // 2. List connected YubiKeys
    let devices = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    if devices.is_empty() {
        bail!("No YubiKey connected. Please insert a YubiKey and try again.");
    }

    // 3. Select device (if multiple, prompt)
    let selected_idx = if devices.len() == 1 {
        eprintln!(
            "Found YubiKey with serial {}",
            u32::from(devices[0].serial)
        );
        0
    } else {
        eprintln!("Multiple YubiKeys detected:");
        for (i, dev) in devices.iter().enumerate() {
            eprintln!("  [{}] Serial: {}", i + 1, u32::from(dev.serial));
        }
        eprint!("Select a device [1-{}]: ", devices.len());
        io::stderr().flush()?;

        let stdin = io::stdin();
        let line = stdin
            .lock()
            .lines()
            .next()
            .unwrap_or(Ok(String::new()))?;
        let choice: usize = line
            .trim()
            .parse()
            .context("Invalid selection")?;

        if choice < 1 || choice > devices.len() {
            bail!("Selection out of range");
        }
        choice - 1
    };

    let selected = &devices[selected_idx];
    let serial = selected.serial;

    // 4. Check if slot has a key
    let public_key = if let Some(ref pk) = selected.public_key {
        eprintln!("Using existing key in slot.");
        pk.clone()
    } else {
        // Slot is empty — generate a key
        eprintln!("No key found in slot. Generating a new ECC P-256 key...");

        let mut yubikey = piv
            .open(serial)
            .context("Failed to open YubiKey")?;

        // Use default management key
        let mgm_key = PivManager::get_default_mgm_key(&yubikey)
            .context("Failed to get default management key")?;

        piv.generate_key(&mut yubikey, &mgm_key)
            .context("Failed to generate key")?
    };

    // 5. Prompt for device name
    eprint!("Enter a name for this device [YubiKey {}]: ", u32::from(serial));
    io::stderr().flush()?;

    let stdin = io::stdin();
    let name_line = stdin
        .lock()
        .lines()
        .next()
        .unwrap_or(Ok(String::new()))?;
    let name = name_line.trim().to_string();
    let name = if name.is_empty() {
        format!("YubiKey {}", u32::from(serial))
    } else {
        name
    };

    // 6. Generate master key
    let master_key = crypto::generate_master_key();

    // 7. Encrypt master key for this device
    let encrypted = crypto::encrypt_for_pubkey(master_key.as_ref(), &public_key)
        .context("Failed to encrypt master key for device")?;

    // 8. Compute public key fingerprint
    let fingerprint = crypto::fingerprint(&public_key);

    // 9. Create vault
    let mut vault = Vault::new();
    vault.set_device(Device {
        serial: u32::from(serial),
        name: name.clone(),
        enrolled_at: chrono::Utc::now(),
        public_key_fingerprint: fingerprint,
        encrypted_master_key: encrypted,
    });

    // 10. Save vault
    vault
        .save_to(vault_path)
        .context("Failed to save vault")?;

    eprintln!(
        "Vault created at {} with device '{}' (serial {})",
        vault_path.display(),
        name,
        u32::from(serial)
    );

    Ok(())
}

fn to_pin_policy(arg: &PinPolicyArg) -> yubikey::PinPolicy {
    match arg {
        PinPolicyArg::Never => yubikey::PinPolicy::Never,
        PinPolicyArg::Once => yubikey::PinPolicy::Once,
        PinPolicyArg::Always => yubikey::PinPolicy::Always,
    }
}

fn to_touch_policy(arg: &TouchPolicyArg) -> yubikey::TouchPolicy {
    match arg {
        TouchPolicyArg::Never => yubikey::TouchPolicy::Never,
        TouchPolicyArg::Always => yubikey::TouchPolicy::Always,
        TouchPolicyArg::Cached => yubikey::TouchPolicy::Cached,
    }
}

/// Non-interactive init for testing: skips all prompts
#[cfg(all(test, feature = "integration"))]
pub fn run_non_interactive(
    vault_path: &Path,
    piv: &PivManager,
    device_name: &str,
) -> Result<()> {
    use crate::vault::Device;

    if vault_path.exists() {
        bail!("Vault already exists at {}", vault_path.display());
    }

    let devices = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    if devices.is_empty() {
        bail!("No YubiKey connected");
    }

    let selected = &devices[0];
    let serial = selected.serial;

    let public_key = if let Some(ref pk) = selected.public_key {
        pk.clone()
    } else {
        let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;
        let mgm_key = PivManager::get_default_mgm_key(&yubikey)?;
        piv.generate_key(&mut yubikey, &mgm_key)
            .context("Failed to generate key")?
    };

    let master_key = crypto::generate_master_key();
    let encrypted = crypto::encrypt_for_pubkey(master_key.as_ref(), &public_key)
        .context("Failed to encrypt master key")?;
    let fingerprint = crypto::fingerprint(&public_key);

    let mut vault = Vault::new();
    vault.set_device(Device {
        serial: u32::from(serial),
        name: device_name.to_string(),
        enrolled_at: chrono::Utc::now(),
        public_key_fingerprint: fingerprint,
        encrypted_master_key: encrypted,
    });

    vault
        .save_to(vault_path)
        .context("Failed to save vault")?;

    Ok(())
}

#[cfg(all(test, feature = "integration"))]
mod integration_tests {
    use super::*;
    use crate::piv::test_harness;

    #[test]
    fn test_init_creates_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault.json");
        let piv = PivManager::with_config(test_harness::test_piv_config());

        // Ensure key exists in test slot
        test_harness::generate_test_key();

        run_non_interactive(&vault_path, &piv, "Test Key").expect("init should succeed");

        // Verify vault file exists
        assert!(vault_path.exists());

        // Load and verify structure
        let vault = Vault::load_from(&vault_path).expect("load vault");
        assert_eq!(vault.version, Vault::VERSION);
        assert_eq!(vault.devices.len(), 1);
        assert!(!vault.devices[0].name.is_empty());
        assert!(!vault.devices[0].public_key_fingerprint.is_empty());
        assert!(!vault.master_key_id.is_empty());
    }

    #[test]
    fn test_init_fails_if_vault_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault.json");
        let piv = PivManager::with_config(test_harness::test_piv_config());

        test_harness::generate_test_key();

        // Create vault first
        run_non_interactive(&vault_path, &piv, "Test Key").expect("first init");

        // Second init should fail
        let result = run_non_interactive(&vault_path, &piv, "Test Key 2");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("already exists"),
        );
    }
}
