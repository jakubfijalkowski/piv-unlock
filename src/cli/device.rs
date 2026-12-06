use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use p256::PublicKey;
use std::path::Path;

use super::{KeyPolicyArgs, TIMESTAMP_FORMAT};
use crate::crypto;
use crate::crypto::types::MasterKey;
use crate::piv::{PivManager, YubiKeyInfo};
use crate::ui;
use crate::vault::{Device, Vault};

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

    // Enrolled devices that are connected, in vault enrollment order
    let candidates: Vec<_> = vault
        .devices
        .iter()
        .flat_map(|enrolled| {
            connected
                .iter()
                .filter(move |yk| u32::from(yk.serial) == enrolled.serial)
                .map(move |yk| (yk, enrolled))
        })
        .collect();

    if candidates.is_empty() {
        bail!(
            "No connected YubiKey matches an enrolled device. \
             Please insert an enrolled YubiKey and try again."
        );
    }

    let mut failures = Vec::new();

    for &(yk_info, enrolled) in &candidates {
        let serial = yk_info.serial;
        log::info!("Trying device '{}' (serial {serial})", enrolled.name);

        match decrypt_with_device(piv, yk_info, enrolled, pin) {
            Ok(master_key) => {
                log::info!("Successfully decrypted master key with device serial {serial}");
                return Ok(master_key);
            }
            Err(reason) => {
                let msg = format!("serial {serial}: {reason}");
                log::warn!("{msg}");
                failures.push(msg);
            }
        }
    }

    bail!(
        "Failed to decrypt master key with any enrolled device. Tried {} device(s): {}",
        candidates.len(),
        failures.join("; ")
    );
}

/// Decrypt the master key with one connected enrolled device, or say why it failed.
fn decrypt_with_device(
    piv: &PivManager,
    yk_info: &YubiKeyInfo,
    enrolled: &Device,
    pin: Option<&[u8]>,
) -> Result<MasterKey, String> {
    // Check fingerprint match if device has a key in slot
    if let Some(pk) = &yk_info.public_key
        && crypto::fingerprint(pk) != enrolled.public_key_fingerprint
    {
        return Err("fingerprint mismatch (slot key changed since enrollment)".to_owned());
    }

    let ephemeral_pk = crypto::parse_ephemeral_pubkey(&enrolled.encrypted_master_key)
        .map_err(|e| format!("failed to parse ephemeral key: {e}"))?;
    let mut yubikey = piv
        .open(yk_info.serial)
        .map_err(|e| format!("failed to open device: {e}"))?;
    let shared_secret = piv
        .ecdh(&mut yubikey, pin, &ephemeral_pk)
        .map_err(|e| format!("ECDH failed: {e}"))?;
    crypto::decrypt_with_shared_secret(&enrolled.encrypted_master_key, &shared_secret)
        .map_err(|e| format!("master key decryption failed: {e}"))
}

/// Get the public key in a YubiKey's slot, generating one if the slot is empty.
pub(super) fn provision_key(
    piv: &PivManager,
    yk_info: &YubiKeyInfo,
    policy: KeyPolicyArgs,
) -> Result<PublicKey> {
    if let Some(public_key) = yk_info.public_key {
        ui::status("Using existing key in slot.");
        return Ok(public_key);
    }

    ui::status("No key found in slot. Generating a new ECC P-256 key...");
    let mut yubikey = piv.open(yk_info.serial).context("Failed to open YubiKey")?;
    let mgm_key = ui::collect_mgm_key(policy.mgm_algorithm.into())
        .context("Failed to collect management key")?;
    piv.generate_key(
        &mut yubikey,
        &mgm_key,
        policy.pin_policy.into(),
        policy.touch_policy.into(),
    )
    .context("Failed to generate key")
}

/// Use `name`, or prompt for one (defaulting to "YubiKey <serial>").
pub(super) fn device_name(name: Option<&str>, serial: u32) -> Result<String> {
    if let Some(name) = name {
        return Ok(name.to_owned());
    }
    let default_name = format!("YubiKey {serial}");
    ui::prompt_line(
        &format!("Enter a name for this device [{default_name}]: "),
        Some(&default_name),
    )
}

/// Build the vault record for a device, encrypting the master key to its public key.
pub(super) fn enroll(
    serial: u32,
    name: String,
    public_key: &PublicKey,
    master_key: &MasterKey,
) -> Result<Device> {
    let encrypted_master_key = crypto::encrypt_for_pubkey(&master_key[..], public_key)
        .context("Failed to encrypt master key for device")?;

    Ok(Device {
        serial,
        name,
        enrolled_at: Utc::now(),
        public_key_fingerprint: crypto::fingerprint(public_key),
        encrypted_master_key,
    })
}

/// Run the device add command
pub fn run_add(
    vault_path: &Path,
    device_name_arg: Option<&str>,
    key_policy: KeyPolicyArgs,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    // Decrypt master key using an existing enrolled device
    ui::status("Decrypting master key using enrolled device...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    // Find a connected device that is not enrolled yet
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;
    let Some(new_device) = connected
        .iter()
        .find(|yk| !vault.has_device(u32::from(yk.serial)))
    else {
        bail!(
            "All connected YubiKeys are already enrolled. \
             Please insert the new YubiKey and try again."
        );
    };

    let serial = u32::from(new_device.serial);
    ui::status(&format!("Found new YubiKey with serial {serial}"));

    let public_key = provision_key(piv, new_device, key_policy)?;
    let name = device_name(device_name_arg, serial)?;

    vault.set_device(enroll(serial, name.clone(), &public_key, &master_key)?);
    vault.save_to(vault_path).context("Failed to save vault")?;

    ui::status(&format!(
        "Device '{name}' (serial {serial}) enrolled successfully."
    ));

    Ok(())
}

/// Run the device list command
pub fn run_list(vault_path: &Path) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if vault.devices.is_empty() {
        ui::output("No devices enrolled.");
        return Ok(());
    }

    ui::output(&format!("{:<12} {:<24} ENROLLED", "SERIAL", "NAME"));
    ui::output(&"-".repeat(60));
    for device in &vault.devices {
        ui::output(&format!(
            "{:<12} {:<24} {}",
            device.serial,
            device.name,
            device.enrolled_at.format(TIMESTAMP_FORMAT),
        ));
    }

    Ok(())
}

/// Run the device remove command
pub fn run_remove(vault_path: &Path, serial: u32) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    ensure!(
        vault.has_device(serial),
        "No device with serial {serial} is enrolled in the vault."
    );

    let confirmed = if vault.devices.len() == 1 {
        ui::warn(
            "This is the last enrolled device. \
             Removing it will make the vault permanently unrecoverable!",
        );
        ui::confirm_destructive("Type 'yes' to confirm removal: ")?
    } else {
        ui::confirm(
            &format!("Remove device {serial} from vault? [y/N]: "),
            false,
        )?
    };
    ensure!(confirmed, "Removal cancelled.");

    let removed = vault.remove_device(serial);
    vault.save_to(vault_path).context("Failed to save vault")?;

    if let Some(dev) = removed {
        ui::status(&format!(
            "Device '{}' (serial {}) removed.",
            dev.name, dev.serial
        ));
        ui::status(
            "Note: The PIV key remains on the YubiKey. \
             Consider rotating the master key if the device was compromised.",
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::types::EciesEncryptedData;

    fn make_test_vault_with_devices(count: u32) -> Vault {
        let mut vault = Vault::new();
        for i in 0..count {
            vault.set_device(Device {
                serial: 1000 + i,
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
    fn test_device_remove_nonexistent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault_with_devices(1);
        vault.save_to(&path).expect("save");

        // Fails before asking for confirmation, and leaves the vault untouched
        let err = run_remove(&path, 9999).expect_err("unknown serial");
        assert_eq!(
            err.to_string(),
            "No device with serial 9999 is enrolled in the vault."
        );
        assert!(Vault::load_from(&path).expect("reload").has_device(1000));
    }

    #[test]
    fn test_device_name_uses_given_name() {
        assert_eq!(device_name(Some("My Key"), 1234).expect("name"), "My Key");
    }

    #[test]
    fn test_enroll_encrypts_master_key_to_device() {
        use p256::elliptic_curve::Generate as _;

        let device_sk =
            p256::SecretKey::try_generate_from_rng(&mut rand::rngs::SysRng).expect("keygen");
        let public_key = device_sk.public_key();
        let master_key = crypto::generate_master_key();

        let device = enroll(4242, "Key".to_owned(), &public_key, &master_key).expect("enroll");

        assert_eq!(device.serial, 4242);
        assert_eq!(device.name, "Key");
        assert_eq!(
            device.public_key_fingerprint,
            crypto::fingerprint(&public_key)
        );

        // The device's private key recovers the master key
        let ephemeral_pk =
            crypto::parse_ephemeral_pubkey(&device.encrypted_master_key).expect("parse");
        let shared =
            p256::ecdh::diffie_hellman(device_sk.to_nonzero_scalar(), ephemeral_pk.as_affine());
        let recovered = crypto::decrypt_with_shared_secret(&device.encrypted_master_key, &shared)
            .expect("decrypt");
        assert_eq!(*recovered, *master_key);
    }
}
