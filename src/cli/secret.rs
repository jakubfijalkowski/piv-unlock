use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Write};
use std::path::Path;
use zeroize::Zeroizing;

use crate::crypto;
use crate::crypto::types::EncryptedSecret;
#[cfg(test)]
use crate::crypto::types::MasterKey;
use crate::piv::PivManager;
use crate::vault::{SecretEntry, Vault};

use super::device::decrypt_master_key;

/// Helper: get the action JSON string for AAD binding
fn action_json(entry: &SecretEntry) -> Result<Option<String>> {
    entry
        .action
        .as_ref()
        .map(|a| serde_json::to_string(a).context("Failed to serialize action for AAD"))
        .transpose()
}

/// Run the secret add command
pub fn run_add(
    vault_path: &Path,
    id: &str,
    description: Option<&str>,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    // Decrypt master key
    eprintln!("Decrypting master key...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    // Determine version (new or update)
    let version = if let Some(existing) = vault.secrets.get(id) {
        eprintln!(
            "Secret '{}' already exists, updating (version {})...",
            id,
            existing.version + 1
        );
        existing.version + 1
    } else {
        1
    };

    // Get description
    let desc = if let Some(d) = description {
        d.to_string()
    } else {
        eprint!("Description: ");
        io::stderr().flush()?;
        let stdin = io::stdin();
        stdin
            .lock()
            .lines()
            .next()
            .unwrap_or(Ok(String::new()))?
            .trim()
            .to_string()
    };

    // Get secret value via pinentry (with stdin fallback)
    let secret_value = match crate::pinentry::get_secret(
        &crate::pinentry::PinRequest {
            title: "Secret Value".to_string(),
            description: format!("Enter the secret value for '{id}'"),
            prompt: "Secret:".to_string(),
            error: None,
        },
        false,
    ) {
        Ok(val) => val,
        Err(crate::pinentry::PinentryError::Cancelled) => {
            bail!("Secret entry cancelled.");
        }
        Err(e) => {
            log::debug!("Pinentry unavailable ({e}), falling back to stdin");
            eprint!("Secret value: ");
            io::stderr().flush()?;
            let stdin = io::stdin();
            let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
            Zeroizing::new(line)
        }
    };

    // Preserve existing action for AAD binding during encryption
    let existing_action = vault.secrets.get(id).and_then(|e| e.action.clone());
    let existing_action_order = vault.secrets.get(id).and_then(|e| e.action_order);
    let action_json = existing_action
        .as_ref()
        .map(|a| serde_json::to_string(a).context("Failed to serialize action for AAD"))
        .transpose()?;

    // Encrypt
    let encrypted = crypto::encrypt_secret(
        &master_key,
        id,
        version,
        action_json.as_deref(),
        secret_value.as_bytes(),
    )
    .context("Failed to encrypt secret")?;

    let now = chrono::Utc::now();
    let entry = SecretEntry {
        description: desc,
        created_at: if version == 1 {
            now
        } else {
            vault.secrets.get(id).map(|e| e.created_at).unwrap_or(now)
        },
        modified_at: now,
        version,
        nonce: encrypted.nonce,
        ciphertext: encrypted.ciphertext,
        action: existing_action,
        action_order: existing_action_order,
    };

    vault.secrets.insert(id.to_string(), entry);
    vault.modified_at = chrono::Utc::now();
    vault.save_to(vault_path).context("Failed to save vault")?;

    eprintln!("Secret '{}' saved (version {}).", id, version);
    Ok(())
}

/// Non-interactive secret add for testing
#[cfg(test)]
pub fn add_non_interactive(
    vault: &mut Vault,
    master_key: &MasterKey,
    id: &str,
    description: &str,
    secret_value: &[u8],
) -> Result<()> {
    let version = if let Some(existing) = vault.secrets.get(id) {
        existing.version + 1
    } else {
        1
    };

    // Preserve existing action for AAD binding during encryption
    let existing_action = vault.secrets.get(id).and_then(|e| e.action.clone());
    let existing_action_order = vault.secrets.get(id).and_then(|e| e.action_order);
    let action_json = existing_action
        .as_ref()
        .map(|a| serde_json::to_string(a).context("Failed to serialize action for AAD"))
        .transpose()?;

    let encrypted = crypto::encrypt_secret(
        master_key,
        id,
        version,
        action_json.as_deref(),
        secret_value,
    )
    .context("Failed to encrypt secret")?;

    let now = chrono::Utc::now();
    let entry = SecretEntry {
        description: description.to_string(),
        created_at: if version == 1 {
            now
        } else {
            vault.secrets.get(id).map(|e| e.created_at).unwrap_or(now)
        },
        modified_at: now,
        version,
        nonce: encrypted.nonce,
        ciphertext: encrypted.ciphertext,
        action: existing_action,
        action_order: existing_action_order,
    };

    vault.secrets.insert(id.to_string(), entry);
    vault.modified_at = chrono::Utc::now();
    Ok(())
}

/// Run the secret get command (decrypt and output)
pub fn run_get(vault_path: &Path, id: &str, piv: &PivManager, pin: Option<&[u8]>) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    let entry = vault
        .secrets
        .get(id)
        .ok_or_else(|| anyhow::anyhow!("Secret '{}' not found in vault.", id))?;

    // Decrypt master key
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    // Reconstruct EncryptedSecret
    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let aj = action_json(entry)?;
    let decrypted =
        crypto::decrypt_secret(&master_key, id, entry.version, aj.as_deref(), &encrypted)
            .context("Failed to decrypt secret")?;

    // Output raw bytes to stdout (preserves binary secrets and supports piping)
    use std::io::Write as _;
    io::stdout().write_all(&decrypted)?;
    io::stdout().write_all(b"\n")?;

    Ok(())
}

/// Non-interactive get for testing — returns the decrypted value
#[cfg(test)]
pub fn get_non_interactive(vault: &Vault, master_key: &MasterKey, id: &str) -> Result<Vec<u8>> {
    let entry = vault
        .secrets
        .get(id)
        .ok_or_else(|| anyhow::anyhow!("Secret '{}' not found.", id))?;

    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let aj = action_json(entry)?;
    let decrypted =
        crypto::decrypt_secret(master_key, id, entry.version, aj.as_deref(), &encrypted)
            .context("Failed to decrypt secret")?;

    Ok(decrypted.to_vec())
}

/// Run the secret list command
pub fn run_list(vault_path: &Path) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if vault.secrets.is_empty() {
        println!("No secrets stored.");
        return Ok(());
    }

    println!(
        "{:<20} {:<30} {:<8} MODIFIED",
        "ID", "DESCRIPTION", "VERSION"
    );
    println!("{}", "-".repeat(80));

    let mut ids: Vec<&String> = vault.secrets.keys().collect();
    ids.sort();

    for id in ids {
        let entry = &vault.secrets[id];
        println!(
            "{:<20} {:<30} {:<8} {}",
            id,
            truncate(&entry.description, 28),
            entry.version,
            entry.modified_at.format("%Y-%m-%d %H:%M:%S UTC"),
        );
    }

    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let end = s
            .char_indices()
            .nth(max - 3)
            .map(|(i, _)| i)
            .unwrap_or(s.len());
        format!("{}...", &s[..end])
    }
}

/// Run the secret remove command
pub fn run_remove(vault_path: &Path, id: &str) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if !vault.has_secret(id) {
        bail!("Secret '{}' not found in vault.", id);
    }

    eprint!("Remove secret '{}'? [y/N]: ", id);
    io::stderr().flush()?;

    let stdin = io::stdin();
    let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
    if !line.trim().eq_ignore_ascii_case("y") {
        bail!("Removal cancelled.");
    }

    vault.secrets.remove(id);
    vault.modified_at = chrono::Utc::now();
    vault.save_to(vault_path).context("Failed to save vault")?;

    eprintln!("Secret '{}' removed.", id);
    Ok(())
}

/// Non-interactive secret remove for testing
#[cfg(test)]
pub fn remove_non_interactive(vault_path: &Path, id: &str) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if !vault.has_secret(id) {
        bail!("Secret '{}' not found in vault.", id);
    }

    vault.secrets.remove(id);
    vault.modified_at = chrono::Utc::now();
    vault.save_to(vault_path).context("Failed to save vault")?;

    Ok(())
}

/// Run the secret set-action command
pub fn run_set_action(
    vault_path: &Path,
    id: &str,
    action_type: &str,
    args: &[String],
    order: Option<i32>,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if !vault.has_secret(id) {
        bail!("Secret '{}' not found in vault.", id);
    }

    // Parse action
    let new_action = match action_type {
        "unlock-keyring" => {
            let collection = args.first().map(|s| s.as_str()).unwrap_or("login");
            Some(crate::vault::SecretAction::UnlockKeyring {
                collection: collection.to_string(),
            })
        }
        "run-cmd" => {
            if args.is_empty() {
                bail!("run-cmd action requires at least one argument (the command)");
            }
            Some(crate::vault::SecretAction::RunCmd {
                command: args.to_vec(),
            })
        }
        "none" => None,
        _ => bail!(
            "Unknown action type: {}. Use 'unlock-keyring', 'run-cmd', or 'none'.",
            action_type
        ),
    };

    // Since action is part of AAD, we need to re-encrypt
    eprintln!("Decrypting master key...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    let entry = vault.secrets.get(id).unwrap();

    // Decrypt with old action AAD
    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let old_action_json = action_json(entry)?;
    let plaintext = crypto::decrypt_secret(
        &master_key,
        id,
        entry.version,
        old_action_json.as_deref(),
        &encrypted,
    )
    .context("Failed to decrypt secret")?;

    // Re-encrypt with new action AAD
    let new_action_json = new_action
        .as_ref()
        .map(|a| serde_json::to_string(a).context("Failed to serialize action for AAD"))
        .transpose()?;

    let re_encrypted = crypto::encrypt_secret(
        &master_key,
        id,
        entry.version,
        new_action_json.as_deref(),
        &plaintext,
    )
    .context("Failed to re-encrypt secret")?;

    // Update entry
    let entry = vault.secrets.get_mut(id).unwrap();
    entry.nonce = re_encrypted.nonce;
    entry.ciphertext = re_encrypted.ciphertext;
    entry.action = new_action.clone();
    // Clear action_order when action is removed (order without action is meaningless)
    entry.action_order = if new_action.is_some() { order } else { None };
    entry.modified_at = chrono::Utc::now();

    vault.modified_at = chrono::Utc::now();
    vault.save_to(vault_path).context("Failed to save vault")?;

    match new_action {
        Some(ref a) => eprintln!("Action set for secret '{id}': {a:?}"),
        None => eprintln!("Action removed from secret '{id}'"),
    }

    Ok(())
}

/// Non-interactive set-action for testing
#[cfg(test)]
pub fn set_action_non_interactive(
    vault: &mut Vault,
    master_key: &MasterKey,
    id: &str,
    new_action: Option<crate::vault::SecretAction>,
    order: Option<i32>,
) -> Result<()> {
    if !vault.has_secret(id) {
        bail!("Secret '{}' not found.", id);
    }

    let entry = vault.secrets.get(id).unwrap();

    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let old_action_json = action_json(entry)?;
    let plaintext = crypto::decrypt_secret(
        master_key,
        id,
        entry.version,
        old_action_json.as_deref(),
        &encrypted,
    )
    .context("Failed to decrypt secret")?;

    let new_action_json = new_action
        .as_ref()
        .map(|a| serde_json::to_string(a).context("Failed to serialize action for AAD"))
        .transpose()?;

    let re_encrypted = crypto::encrypt_secret(
        master_key,
        id,
        entry.version,
        new_action_json.as_deref(),
        &plaintext,
    )
    .context("Failed to re-encrypt secret")?;

    let entry = vault.secrets.get_mut(id).unwrap();
    entry.nonce = re_encrypted.nonce;
    entry.ciphertext = re_encrypted.ciphertext;
    entry.action = new_action;
    entry.action_order = order;
    entry.modified_at = chrono::Utc::now();
    vault.modified_at = chrono::Utc::now();

    Ok(())
}

/// Run the secret show command (metadata only, no decryption)
pub fn run_show(vault_path: &Path, id: &str) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    let entry = vault
        .secrets
        .get(id)
        .ok_or_else(|| anyhow::anyhow!("Secret '{}' not found in vault.", id))?;

    println!("Secret: {id}");
    println!("  Description: {}", entry.description);
    println!("  Version:     {}", entry.version);
    println!(
        "  Created:     {}",
        entry.created_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    println!(
        "  Modified:    {}",
        entry.modified_at.format("%Y-%m-%d %H:%M:%S UTC")
    );

    match &entry.action {
        Some(crate::vault::SecretAction::UnlockKeyring { collection }) => {
            println!("  Action:      unlock-keyring (collection: {collection})");
        }
        Some(crate::vault::SecretAction::RunCmd { command }) => {
            println!("  Action:      run-cmd: {}", command.join(" "));
        }
        None => {
            println!("  Action:      (none)");
        }
    }

    if let Some(order) = entry.action_order {
        println!("  Order:       {order}");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn test_secret_add_and_get_roundtrip() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(
            &mut vault,
            &master_key,
            "test-secret",
            "Test secret",
            b"hello world",
        )
        .expect("add");

        assert!(vault.has_secret("test-secret"));
        let entry = &vault.secrets["test-secret"];
        assert_eq!(entry.version, 1);
        assert_eq!(entry.description, "Test secret");

        let decrypted = get_non_interactive(&vault, &master_key, "test-secret").expect("get");
        assert_eq!(&decrypted, b"hello world");
    }

    #[test]
    fn test_secret_update_increments_version() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &master_key, "s1", "V1", b"value1").expect("add v1");
        assert_eq!(vault.secrets["s1"].version, 1);

        add_non_interactive(&mut vault, &master_key, "s1", "V2", b"value2").expect("add v2");
        assert_eq!(vault.secrets["s1"].version, 2);

        let decrypted = get_non_interactive(&vault, &master_key, "s1").expect("get");
        assert_eq!(&decrypted, b"value2");
    }

    #[test]
    fn test_secret_get_nonexistent() {
        let master_key = crypto::generate_master_key();
        let vault = make_test_vault();

        let result = get_non_interactive(&vault, &master_key, "nonexistent");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
    }

    #[test]
    fn test_secret_list_format() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &master_key, "secret-a", "First", b"a").expect("add a");
        add_non_interactive(&mut vault, &master_key, "secret-b", "Second", b"b").expect("add b");
        add_non_interactive(&mut vault, &master_key, "secret-c", "Third", b"c").expect("add c");

        assert_eq!(vault.secrets.len(), 3);
        let mut ids = vault.secret_ids();
        ids.sort();
        assert_eq!(ids, vec!["secret-a", "secret-b", "secret-c"]);
    }

    #[test]
    fn test_secret_remove_updates_vault() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &master_key, "to-remove", "Temp", b"temp").expect("add");
        assert!(vault.has_secret("to-remove"));

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        vault.save_to(&path).expect("save");

        remove_non_interactive(&path, "to-remove").expect("remove");

        let reloaded = Vault::load_from(&path).expect("reload");
        assert!(!reloaded.has_secret("to-remove"));
    }

    #[test]
    fn test_secret_remove_nonexistent() {
        let vault = make_test_vault();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        vault.save_to(&path).expect("save");

        let result = remove_non_interactive(&path, "no-such-secret");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
    }

    #[test]
    fn test_set_action_and_decrypt() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &master_key, "s1", "Test", b"secret-value").expect("add");

        // Set action
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(crate::vault::SecretAction::UnlockKeyring {
                collection: "login".to_string(),
            }),
            Some(1),
        )
        .expect("set action");

        assert!(vault.secrets["s1"].action.is_some());
        assert_eq!(vault.secrets["s1"].action_order, Some(1));

        // Secret is still decryptable with the new action AAD
        let decrypted = get_non_interactive(&vault, &master_key, "s1").expect("get");
        assert_eq!(&decrypted, b"secret-value");
    }

    #[test]
    fn test_set_action_change() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &master_key, "s1", "Test", b"val").expect("add");

        // Set to unlock-keyring
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(crate::vault::SecretAction::UnlockKeyring {
                collection: "login".to_string(),
            }),
            Some(1),
        )
        .expect("set keyring");

        // Change to run-cmd
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(crate::vault::SecretAction::RunCmd {
                command: vec!["echo".to_string()],
            }),
            Some(2),
        )
        .expect("set run-cmd");

        let decrypted = get_non_interactive(&vault, &master_key, "s1").expect("get");
        assert_eq!(&decrypted, b"val");
    }

    #[test]
    fn test_set_action_none_removes() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &master_key, "s1", "Test", b"val").expect("add");

        // Set action
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(crate::vault::SecretAction::UnlockKeyring {
                collection: "login".to_string(),
            }),
            Some(1),
        )
        .expect("set");

        // Remove action
        set_action_non_interactive(&mut vault, &master_key, "s1", None, None)
            .expect("remove action");

        assert!(vault.secrets["s1"].action.is_none());
        assert!(vault.secrets["s1"].action_order.is_none());

        let decrypted = get_non_interactive(&vault, &master_key, "s1").expect("get");
        assert_eq!(&decrypted, b"val");
    }

    #[test]
    fn test_show_displays_metadata() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(
            &mut vault,
            &master_key,
            "show-test",
            "My Description",
            b"val",
        )
        .expect("add");

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        vault.save_to(&path).expect("save");

        // Just verify it doesn't error
        run_show(&path, "show-test").expect("show should succeed");
    }
}
