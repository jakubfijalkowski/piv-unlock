use anyhow::{Context, Result, bail};
use std::path::Path;

use crate::crypto;
use crate::piv::{PivConfig, PivManager};
use crate::vault::{Device, Vault};

use super::{MgmAlgorithmArg, PinPolicyArg, TouchPolicyArg, to_mgm_algorithm, to_pin_policy, to_touch_policy};

/// Run the init command
pub fn run(
    vault_path: &Path,
    pin_policy: &PinPolicyArg,
    touch_policy: &TouchPolicyArg,
    mgm_algorithm: &MgmAlgorithmArg,
    touch_timeout: Option<u64>,
) -> Result<()> {
    // 1. Check vault doesn't already exist
    if vault_path.exists() {
        bail!(
            "Vault already exists at {}. Use 'device add' to enroll additional YubiKeys.",
            vault_path.display()
        );
    }

    let pp = to_pin_policy(pin_policy);
    let tp = to_touch_policy(touch_policy);

    let config = PivConfig {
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
    let labels: Vec<String> = devices
        .iter()
        .map(|d| format!("Serial: {}", u32::from(d.serial)))
        .collect();
    let auto_msg = format!("Found YubiKey with serial {}", u32::from(devices[0].serial));
    let selected_idx = crate::ui::select(
        &labels,
        &format!("Select a device [1-{}]:", devices.len()),
        Some(&auto_msg),
    )?;

    let selected = &devices[selected_idx];
    let serial = selected.serial;

    // 4. Check if slot has a key
    let public_key = if let Some(ref pk) = selected.public_key {
        crate::ui::status("Using existing key in slot.");
        *pk
    } else {
        // Slot is empty — generate a key
        crate::ui::status("No key found in slot. Generating a new ECC P-256 key...");

        let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;

        let mgm_key = crate::ui::collect_mgm_key(to_mgm_algorithm(mgm_algorithm))
            .context("Failed to collect management key")?;

        piv.generate_key(&mut yubikey, &mgm_key, pp, tp)
            .context("Failed to generate key")?
    };

    // 5. Prompt for device name
    let default_name = format!("YubiKey {}", u32::from(serial));
    let name = crate::ui::prompt_line(
        &format!("Enter a name for this device [{}]: ", default_name),
        Some(&default_name),
    )?;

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
    vault.save_to(vault_path).context("Failed to save vault")?;

    crate::ui::status(&format!(
        "Vault created at {} with device '{}' (serial {})",
        vault_path.display(),
        name,
        u32::from(serial)
    ));

    Ok(())
}

/// Non-interactive init for testing: skips all prompts
#[cfg(all(test, feature = "integration"))]
pub fn run_non_interactive(vault_path: &Path, piv: &PivManager, device_name: &str) -> Result<()> {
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
        *pk
    } else {
        let mut yubikey = piv.open(serial).context("Failed to open YubiKey")?;
        let mgm_key = yubikey::MgmKey::get_default(&yubikey)
            .context("Failed to get default management key")?;
        piv.generate_key(
            &mut yubikey,
            &mgm_key,
            yubikey::PinPolicy::Once,
            yubikey::TouchPolicy::Never,
        )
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

    vault.save_to(vault_path).context("Failed to save vault")?;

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
        assert!(result.unwrap_err().to_string().contains("already exists"),);
    }
}
