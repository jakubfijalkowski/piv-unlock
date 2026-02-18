use anyhow::{Context, Result};
use std::path::Path;

use crate::crypto;
use crate::crypto::types::EncryptedSecret;
#[cfg(test)]
use crate::crypto::types::MasterKey;
use crate::piv::PivManager;
use crate::vault::{Vault, generate_master_key_id};

use super::device::decrypt_master_key;

/// Run the rotate-master-key command
pub fn run(vault_path: &Path, piv: &PivManager, pin: Option<&[u8]>) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    // 1. Decrypt current master key
    crate::ui::status("Decrypting current master key...");
    let old_master_key = decrypt_master_key(&vault, piv, pin)?;

    // 2. Decrypt all secrets with old master key
    crate::ui::status(&format!("Decrypting {} secrets...", vault.secrets.len()));
    let mut decrypted_secrets = Vec::new();
    for (id, entry) in &vault.secrets {
        let encrypted = EncryptedSecret {
            nonce: entry.nonce.clone(),
            ciphertext: entry.ciphertext.clone(),
        };

        let action_json = entry
            .action
            .as_ref()
            .filter(|cmd| !cmd.is_empty())
            .map(|cmd| serde_json::to_string(cmd).context("Failed to serialize action for AAD"))
            .transpose()?;

        let plaintext = crypto::decrypt_secret(
            &old_master_key,
            id,
            entry.version,
            action_json.as_deref(),
            &encrypted,
        )
        .with_context(|| format!("Failed to decrypt secret '{id}'"))?;

        decrypted_secrets.push((id.clone(), plaintext));
    }

    // 3. Generate new master key
    let new_master_key = crypto::generate_master_key();
    let new_key_id = generate_master_key_id();
    crate::ui::status(&format!("Generated new master key (id: {new_key_id})"));

    // 4. Re-encrypt all secrets with new master key
    for (id, plaintext) in &decrypted_secrets {
        let entry = vault.secrets.get_mut(id).expect("secret exists");

        let action_json = entry
            .action
            .as_ref()
            .filter(|cmd| !cmd.is_empty())
            .map(|cmd| serde_json::to_string(cmd).context("Failed to serialize action for AAD"))
            .transpose()?;

        let re_encrypted = crypto::encrypt_secret(
            &new_master_key,
            id,
            entry.version,
            action_json.as_deref(),
            plaintext,
        )
        .with_context(|| format!("Failed to re-encrypt secret '{id}'"))?;

        entry.nonce = re_encrypted.nonce;
        entry.ciphertext = re_encrypted.ciphertext;
        // Version is preserved
    }

    // 5. Re-encrypt master key for each enrolled device
    crate::ui::status(&format!(
        "Re-encrypting master key for {} devices...",
        vault.devices.len()
    ));
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    let mut skipped = Vec::new();
    for device in &mut vault.devices {
        // Find the connected device with matching serial to get its public key
        let yk_info = connected
            .iter()
            .find(|c| u32::from(c.serial) == device.serial);

        match yk_info {
            Some(info) => {
                let pubkey = match &info.public_key {
                    Some(pk) => pk,
                    None => {
                        crate::ui::warn(&format!(
                            "Device '{}' (serial {}) is connected but has no key in slot. Skipping.",
                            device.name, device.serial
                        ));
                        skipped.push(device.serial);
                        continue;
                    }
                };

                let encrypted = crypto::encrypt_for_pubkey(new_master_key.as_ref(), pubkey)
                    .with_context(|| {
                        format!("Failed to encrypt master key for device '{}'", device.name)
                    })?;
                device.encrypted_master_key = encrypted;
                crate::ui::status(&format!(
                    "  Updated device '{}' (serial {})",
                    device.name, device.serial
                ));
            }
            None => {
                crate::ui::warn(&format!(
                    "Device '{}' (serial {}) is not connected. It will lose access to the vault!",
                    device.name, device.serial
                ));
                skipped.push(device.serial);
            }
        }
    }

    // Remove skipped devices
    if !skipped.is_empty() {
        crate::ui::status(&format!(
            "Removing {} unreachable device(s) from vault.",
            skipped.len()
        ));
        vault.devices.retain(|d| !skipped.contains(&d.serial));
    }

    // 6. Update vault metadata
    vault.master_key_id = new_key_id;
    vault.modified_at = chrono::Utc::now();

    // 7. Save
    vault.save_to(vault_path).context("Failed to save vault")?;

    crate::ui::status("Master key rotation complete.");
    Ok(())
}

/// Non-interactive rotation for testing (no device connectivity check needed)
#[cfg(test)]
pub fn rotate_non_interactive(
    vault: &mut Vault,
    old_master_key: &MasterKey,
    new_master_key: &MasterKey,
) -> Result<()> {
    // Decrypt all secrets with old key
    let mut decrypted = Vec::new();
    for (id, entry) in &vault.secrets {
        let encrypted = EncryptedSecret {
            nonce: entry.nonce.clone(),
            ciphertext: entry.ciphertext.clone(),
        };

        let action_json = entry
            .action
            .as_ref()
            .filter(|cmd| !cmd.is_empty())
            .map(|cmd| serde_json::to_string(cmd).context("Failed to serialize action for AAD"))
            .transpose()?;

        let plaintext = crypto::decrypt_secret(
            old_master_key,
            id,
            entry.version,
            action_json.as_deref(),
            &encrypted,
        )
        .with_context(|| format!("Failed to decrypt secret '{id}'"))?;

        decrypted.push((id.clone(), plaintext));
    }

    // Re-encrypt all with new key
    for (id, plaintext) in &decrypted {
        let entry = vault.secrets.get_mut(id).expect("secret exists");

        let action_json = entry
            .action
            .as_ref()
            .filter(|cmd| !cmd.is_empty())
            .map(|cmd| serde_json::to_string(cmd).context("Failed to serialize action for AAD"))
            .transpose()?;

        let re_encrypted = crypto::encrypt_secret(
            new_master_key,
            id,
            entry.version,
            action_json.as_deref(),
            plaintext,
        )
        .with_context(|| format!("Failed to re-encrypt secret '{id}'"))?;

        entry.nonce = re_encrypted.nonce;
        entry.ciphertext = re_encrypted.ciphertext;
    }

    vault.master_key_id = generate_master_key_id();
    vault.modified_at = chrono::Utc::now();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::secret::{add_non_interactive, get_non_interactive};
    use crate::crypto;
    use crate::crypto::types::EciesEncryptedData;
    use crate::vault::Device;

    fn make_test_vault() -> Vault {
        let mut vault = Vault::new();
        vault.set_device(Device {
            serial: 111,
            name: "Test".to_string(),
            enrolled_at: chrono::Utc::now(),
            public_key_fingerprint: "sha256:test".to_string(),
            encrypted_master_key: EciesEncryptedData {
                ephemeral_pubkey: "dGVzdA==".to_string(),
                nonce: "bm9uY2U=".to_string(),
                ciphertext: "Y3Q=".to_string(),
            },
        });
        vault
    }

    #[test]
    fn test_rotate_master_key() {
        let old_key = crypto::generate_master_key();
        let new_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        // Add 2 secrets
        add_non_interactive(&mut vault, &old_key, "s1", "Secret 1", b"value-one", None, None)
            .expect("add s1");
        add_non_interactive(&mut vault, &old_key, "s2", "Secret 2", b"value-two", None, None)
            .expect("add s2");

        let old_key_id = vault.master_key_id.clone();

        // Rotate
        rotate_non_interactive(&mut vault, &old_key, &new_key).expect("rotate");

        // Key ID changed
        assert_ne!(vault.master_key_id, old_key_id);

        // Secrets are still decryptable with the new key
        let d1 = get_non_interactive(&vault, &new_key, "s1").expect("get s1");
        assert_eq!(&d1, b"value-one");

        let d2 = get_non_interactive(&vault, &new_key, "s2").expect("get s2");
        assert_eq!(&d2, b"value-two");

        // Secrets are NOT decryptable with the old key
        let result = get_non_interactive(&vault, &old_key, "s1");
        assert!(result.is_err());
    }

    #[test]
    fn test_rotate_preserves_secret_versions() {
        let old_key = crypto::generate_master_key();
        let new_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &old_key, "s1", "V1", b"val1", None, None)
            .expect("add v1");
        add_non_interactive(&mut vault, &old_key, "s1", "V2", b"val2", None, None)
            .expect("add v2");
        assert_eq!(vault.secrets["s1"].version, 2);

        rotate_non_interactive(&mut vault, &old_key, &new_key).expect("rotate");

        assert_eq!(vault.secrets["s1"].version, 2);
    }

    #[test]
    fn test_rotate_changes_master_key_id() {
        let old_key = crypto::generate_master_key();
        let new_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        let before = vault.master_key_id.clone();
        rotate_non_interactive(&mut vault, &old_key, &new_key).expect("rotate");
        assert_ne!(vault.master_key_id, before);
        assert_eq!(vault.master_key_id.len(), 8);
    }
}
