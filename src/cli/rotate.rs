use anyhow::{Context, Result};
use chrono::Utc;
use std::path::Path;

use super::device::decrypt_master_key;
use crate::crypto;
use crate::crypto::types::{MasterKey, SecretValue};
use crate::piv::PivManager;
use crate::ui;
use crate::vault::{Vault, generate_master_key_id};

/// Run the rotate-master-key command
pub fn run(vault_path: &Path, piv: &PivManager, pin: Option<&[u8]>) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    ui::status("Decrypting current master key...");
    let old_master_key = decrypt_master_key(&vault, piv, pin)?;

    ui::status(&format!("Decrypting {} secrets...", vault.secrets.len()));
    let plaintexts = decrypt_secrets(&vault, &old_master_key)?;

    let new_master_key = crypto::generate_master_key();
    let new_key_id = generate_master_key_id();
    ui::status(&format!("Generated new master key (id: {new_key_id})"));

    encrypt_secrets(&mut vault, &new_master_key, &plaintexts)?;

    // Re-encrypt master key for each enrolled device that is connected
    ui::status(&format!(
        "Re-encrypting master key for {} devices...",
        vault.devices.len()
    ));
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    let mut unreachable = Vec::new();
    for device in &mut vault.devices {
        let Some(yk_info) = connected
            .iter()
            .find(|c| u32::from(c.serial) == device.serial)
        else {
            ui::warn(&format!(
                "Device '{}' (serial {}) is not connected. It will lose access to the vault!",
                device.name, device.serial
            ));
            unreachable.push(device.serial);
            continue;
        };

        let Some(public_key) = &yk_info.public_key else {
            ui::warn(&format!(
                "Device '{}' (serial {}) is connected but has no key in slot. Skipping.",
                device.name, device.serial
            ));
            unreachable.push(device.serial);
            continue;
        };

        device.encrypted_master_key = crypto::encrypt_for_pubkey(&new_master_key[..], public_key)
            .with_context(|| {
            format!("Failed to encrypt master key for device '{}'", device.name)
        })?;
        ui::status(&format!(
            "  Updated device '{}' (serial {})",
            device.name, device.serial
        ));
    }

    if !unreachable.is_empty() {
        ui::status(&format!(
            "Removing {} unreachable device(s) from vault.",
            unreachable.len()
        ));
        vault.devices.retain(|d| !unreachable.contains(&d.serial));
    }

    vault.master_key_id = new_key_id;
    vault.modified_at = Utc::now();
    vault.save_to(vault_path).context("Failed to save vault")?;

    ui::status("Master key rotation complete.");
    Ok(())
}

/// Decrypt every secret in the vault, failing on the first one that does not decrypt.
fn decrypt_secrets(vault: &Vault, master_key: &MasterKey) -> Result<Vec<(String, SecretValue)>> {
    vault
        .secrets
        .iter()
        .map(|(id, entry)| {
            let plaintext = entry
                .decrypt(id, master_key)
                .with_context(|| format!("Failed to decrypt secret '{id}'"))?;
            Ok((id.clone(), plaintext))
        })
        .collect()
}

/// Re-encrypt each decrypted secret under `master_key`, preserving its version.
fn encrypt_secrets(
    vault: &mut Vault,
    master_key: &MasterKey,
    plaintexts: &[(String, SecretValue)],
) -> Result<()> {
    for (id, plaintext) in plaintexts {
        let entry = vault
            .secrets
            .get_mut(id)
            .expect("plaintexts were decrypted from this vault");
        entry
            .seal(id, master_key, plaintext)
            .with_context(|| format!("Failed to re-encrypt secret '{id}'"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::secret::store_secret;

    fn add(vault: &mut Vault, master_key: &MasterKey, id: &str, value: &[u8]) {
        store_secret(vault, master_key, id, id.to_owned(), value, &[], None).expect("store");
    }

    /// The secret-layer half of `run`: move every secret to a new master key.
    fn rotate_secrets(vault: &mut Vault, old: &MasterKey, new: &MasterKey) {
        let plaintexts = decrypt_secrets(vault, old).expect("decrypt");
        encrypt_secrets(vault, new, &plaintexts).expect("re-encrypt");
    }

    fn get(vault: &Vault, master_key: &MasterKey, id: &str) -> Result<Vec<u8>> {
        Ok(vault.secret(id)?.decrypt(id, master_key)?.to_vec())
    }

    #[test]
    fn test_rotate_master_key() {
        let old_key = crypto::generate_master_key();
        let new_key = crypto::generate_master_key();
        let mut vault = Vault::new();

        add(&mut vault, &old_key, "s1", b"value-one");
        add(&mut vault, &old_key, "s2", b"value-two");

        rotate_secrets(&mut vault, &old_key, &new_key);

        // Secrets are decryptable with the new key
        assert_eq!(get(&vault, &new_key, "s1").expect("get s1"), b"value-one");
        assert_eq!(get(&vault, &new_key, "s2").expect("get s2"), b"value-two");

        // Secrets are NOT decryptable with the old key
        assert!(get(&vault, &old_key, "s1").is_err());
    }

    #[test]
    fn test_rotate_preserves_secret_versions() {
        let old_key = crypto::generate_master_key();
        let new_key = crypto::generate_master_key();
        let mut vault = Vault::new();

        add(&mut vault, &old_key, "s1", b"val1");
        add(&mut vault, &old_key, "s1", b"val2");
        assert_eq!(vault.secrets["s1"].version, 2);

        rotate_secrets(&mut vault, &old_key, &new_key);

        assert_eq!(vault.secrets["s1"].version, 2);
        assert_eq!(get(&vault, &new_key, "s1").expect("get"), b"val2");
    }

    #[test]
    fn test_decrypt_secrets_names_failing_secret() {
        let key = crypto::generate_master_key();
        let mut vault = Vault::new();
        add(&mut vault, &key, "s1", b"value");

        let err =
            decrypt_secrets(&vault, &crypto::generate_master_key()).expect_err("wrong master key");
        assert_eq!(err.to_string(), "Failed to decrypt secret 's1'");
    }
}
