use anyhow::{Context, Result, ensure};
use p256::PublicKey;
use std::path::Path;

use super::KeyPolicyArgs;
use super::device::{device_name, enroll, provision_key};
use crate::crypto;
use crate::piv::PivManager;
use crate::ui;
use crate::vault::Vault;

/// Run the init command
pub fn run(vault_path: &Path, key_policy: KeyPolicyArgs, piv: &PivManager) -> Result<()> {
    ensure!(
        !vault_path.exists(),
        "Vault already exists at {}. Use 'device add' to enroll additional YubiKeys.",
        vault_path.display()
    );

    let devices = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;
    ensure!(
        !devices.is_empty(),
        "No YubiKey connected. Please insert a YubiKey and try again."
    );

    // Select device (if multiple, prompt)
    let labels: Vec<String> = devices
        .iter()
        .map(|d| format!("Serial: {}", d.serial))
        .collect();
    let auto_msg = format!("Found YubiKey with serial {}", devices[0].serial);
    let selected_idx = ui::select(
        &labels,
        &format!("Select a device [1-{}]:", devices.len()),
        Some(&auto_msg),
    )?;
    let selected = &devices[selected_idx];
    let serial = u32::from(selected.serial);

    let public_key = provision_key(piv, selected, key_policy)?;
    let name = device_name(None, serial)?;

    create_vault(vault_path, serial, name.clone(), &public_key)?;

    ui::status(&format!(
        "Vault created at {} with device '{name}' (serial {serial})",
        vault_path.display(),
    ));

    Ok(())
}

/// Create and save a vault with a fresh master key, enrolling one device.
fn create_vault(
    vault_path: &Path,
    serial: u32,
    name: String,
    public_key: &PublicKey,
) -> Result<()> {
    let master_key = crypto::generate_master_key();

    let mut vault = Vault::new();
    vault.set_device(enroll(serial, name, public_key, &master_key)?);

    vault.save_to(vault_path).context("Failed to save vault")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{MgmAlgorithmArg, PinPolicyArg, TouchPolicyArg};

    #[test]
    fn test_init_fails_if_vault_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault.json");
        Vault::new().save_to(&vault_path).expect("save");

        // Refuses before touching any hardware
        let key_policy = KeyPolicyArgs {
            pin_policy: PinPolicyArg::Once,
            touch_policy: TouchPolicyArg::Never,
            mgm_algorithm: MgmAlgorithmArg::Tdes,
        };
        let err = run(&vault_path, key_policy, &PivManager::new()).expect_err("vault exists");
        assert!(err.to_string().contains("already exists"), "{err}");
    }
}

#[cfg(all(test, feature = "integration"))]
mod integration_tests {
    use super::*;
    use crate::piv::test_harness;

    #[test]
    fn test_init_creates_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault.json");

        // Ensure key exists in test slot
        let (yk, public_key) = test_harness::generate_test_key();
        let serial = u32::from(yk.serial());

        create_vault(&vault_path, serial, "Test Key".to_owned(), &public_key)
            .expect("init should succeed");

        // Verify vault file exists
        assert!(vault_path.exists());

        // Load and verify structure
        let vault = Vault::load_from(&vault_path).expect("load vault");
        assert_eq!(vault.version, Vault::VERSION);
        assert_eq!(vault.devices.len(), 1);
        assert_eq!(vault.devices[0].serial, serial);
        assert_eq!(vault.devices[0].name, "Test Key");
        assert_eq!(
            vault.devices[0].public_key_fingerprint,
            crypto::fingerprint(&public_key)
        );
        assert!(!vault.master_key_id.is_empty());
    }
}
