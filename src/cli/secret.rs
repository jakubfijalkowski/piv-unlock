use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::crypto;
use crate::crypto::types::{EncryptedSecret, MasterKey};
use crate::piv::PivManager;
use crate::vault::{SecretEntry, Vault};

use super::device::decrypt_master_key;

/// Helper: get the action JSON string for AAD binding
fn action_json(entry: &SecretEntry) -> Option<String> {
    entry
        .action
        .as_ref()
        .map(|a| serde_json::to_string(a).expect("action serialization"))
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
        eprintln!("Secret '{}' already exists, updating (version {})...", id, existing.version + 1);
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
        stdin.lock().lines().next().unwrap_or(Ok(String::new()))?
            .trim()
            .to_string()
    };

    // Get secret value
    eprint!("Secret value: ");
    io::stderr().flush()?;
    let stdin = io::stdin();
    let secret_value = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;

    // Encrypt
    let encrypted = crypto::encrypt_secret(
        &master_key,
        id,
        version,
        None, // No action yet
        secret_value.as_bytes(),
    )
    .context("Failed to encrypt secret")?;

    let now = chrono::Utc::now();
    let entry = SecretEntry {
        description: desc,
        created_at: if version == 1 { now } else {
            vault.secrets.get(id).map(|e| e.created_at).unwrap_or(now)
        },
        modified_at: now,
        version,
        nonce: encrypted.nonce,
        ciphertext: encrypted.ciphertext,
        action: vault.secrets.get(id).and_then(|e| e.action.clone()),
        action_order: vault.secrets.get(id).and_then(|e| e.action_order),
    };

    vault.secrets.insert(id.to_string(), entry);
    vault.modified_at = chrono::Utc::now();
    vault.save_to(vault_path).context("Failed to save vault")?;

    eprintln!("Secret '{}' saved (version {}).", id, version);
    Ok(())
}

/// Non-interactive secret add for testing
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

    let encrypted = crypto::encrypt_secret(master_key, id, version, None, secret_value)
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
        action: vault.secrets.get(id).and_then(|e| e.action.clone()),
        action_order: vault.secrets.get(id).and_then(|e| e.action_order),
    };

    vault.secrets.insert(id.to_string(), entry);
    vault.modified_at = chrono::Utc::now();
    Ok(())
}

/// Run the secret get command (decrypt and output)
pub fn run_get(
    vault_path: &Path,
    id: &str,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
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

    let aj = action_json(entry);
    let decrypted = crypto::decrypt_secret(
        &master_key,
        id,
        entry.version,
        aj.as_deref(),
        &encrypted,
    )
    .context("Failed to decrypt secret")?;

    // Output to stdout (for piping)
    let value = String::from_utf8_lossy(&decrypted);
    println!("{value}");

    Ok(())
}

/// Non-interactive get for testing — returns the decrypted value
pub fn get_non_interactive(
    vault: &Vault,
    master_key: &MasterKey,
    id: &str,
) -> Result<Vec<u8>> {
    let entry = vault
        .secrets
        .get(id)
        .ok_or_else(|| anyhow::anyhow!("Secret '{}' not found.", id))?;

    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let aj = action_json(entry);
    let decrypted = crypto::decrypt_secret(
        master_key,
        id,
        entry.version,
        aj.as_deref(),
        &encrypted,
    )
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

    println!("{:<20} {:<30} {:<8} {}", "ID", "DESCRIPTION", "VERSION", "MODIFIED");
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
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max - 3])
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
}
