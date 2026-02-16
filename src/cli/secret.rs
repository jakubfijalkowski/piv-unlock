use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Read as _, Write};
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
fn action_json(action: Option<&Vec<String>>) -> Result<Option<String>> {
    match action {
        Some(cmd) if !cmd.is_empty() => Ok(Some(
            serde_json::to_string(cmd).context("Failed to serialize action for AAD")?,
        )),
        _ => Ok(None),
    }
}

/// Collect secret value from stdin.
///
/// TTY mode: hidden prompt with double-entry confirmation.
/// Pipe mode: read all bytes until EOF.
fn collect_secret_value() -> Result<Zeroizing<Vec<u8>>> {
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } != 0;

    if is_tty {
        // TTY mode: prompt with hidden input + confirmation
        let first = read_secret_line("Enter secret value: ")?;
        let second = read_secret_line("Confirm secret value: ")?;

        if first != second {
            bail!("Secret values do not match.");
        }

        Ok(Zeroizing::new(first.into_bytes()))
    } else {
        // Pipe mode: read all bytes until EOF
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;

        // Trim single trailing newline if present
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }

        if buf.is_empty() {
            bail!("No secret value provided.");
        }

        Ok(Zeroizing::new(buf))
    }
}

/// Read a line from stdin with echo disabled, prompting on stderr.
fn read_secret_line(prompt: &str) -> Result<String> {
    use std::mem::MaybeUninit;

    eprint!("{prompt}");
    io::stderr().flush()?;

    unsafe {
        let mut old_termios = MaybeUninit::zeroed().assume_init();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut old_termios) != 0 {
            // Fallback to regular read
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

/// Run the secret add command
pub fn run_add(
    vault_path: &Path,
    id: &str,
    description: Option<&str>,
    action_cmd: &[String],
    action_order: Option<u32>,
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

    // Get secret value from stdin
    let secret_value = collect_secret_value()
        .context("Failed to read secret value")?;

    // Determine action: new action_cmd takes priority, otherwise preserve existing
    let action = if !action_cmd.is_empty() {
        Some(action_cmd.to_vec())
    } else {
        vault.secrets.get(id).and_then(|e| e.action.clone())
    };

    let order = if action_cmd.is_empty() {
        vault.secrets.get(id).and_then(|e| e.action_order)
    } else {
        action_order
    };

    let aj = action_json(action.as_ref())?;

    // Encrypt
    let encrypted = crypto::encrypt_secret(
        &master_key,
        id,
        version,
        aj.as_deref(),
        &secret_value,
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
        action,
        action_order: order,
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
    action: Option<Vec<String>>,
    action_order: Option<u32>,
) -> Result<()> {
    let version = if let Some(existing) = vault.secrets.get(id) {
        existing.version + 1
    } else {
        1
    };

    // If no new action provided, preserve existing
    let action = if action.is_some() {
        action
    } else {
        vault.secrets.get(id).and_then(|e| e.action.clone())
    };

    let order = if action_order.is_some() {
        action_order
    } else {
        vault.secrets.get(id).and_then(|e| e.action_order)
    };

    let aj = action_json(action.as_ref())?;

    let encrypted = crypto::encrypt_secret(master_key, id, version, aj.as_deref(), secret_value)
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
        action,
        action_order: order,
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

    let aj = action_json(entry.action.as_ref())?;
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

    let aj = action_json(entry.action.as_ref())?;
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

/// Non-interactive set-action for testing
#[cfg(test)]
pub fn set_action_non_interactive(
    vault: &mut Vault,
    master_key: &MasterKey,
    id: &str,
    new_action: Option<Vec<String>>,
    order: Option<u32>,
) -> Result<()> {
    if !vault.has_secret(id) {
        bail!("Secret '{}' not found.", id);
    }

    let entry = vault.secrets.get(id).unwrap();

    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let old_aj = action_json(entry.action.as_ref())?;
    let plaintext = crypto::decrypt_secret(
        master_key,
        id,
        entry.version,
        old_aj.as_deref(),
        &encrypted,
    )
    .context("Failed to decrypt secret")?;

    // Re-encrypt with new action AAD
    let new_aj = action_json(new_action.as_ref())?;

    let re_encrypted = crypto::encrypt_secret(
        master_key,
        id,
        entry.version,
        new_aj.as_deref(),
        &plaintext,
    )
    .context("Failed to re-encrypt secret")?;

    let entry = vault.secrets.get_mut(id).unwrap();
    entry.nonce = re_encrypted.nonce;
    entry.ciphertext = re_encrypted.ciphertext;
    entry.action = new_action;
    entry.action_order = if entry.action.is_some() {
        order
    } else {
        None
    };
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
        Some(cmd) if !cmd.is_empty() => println!("  Action:      {}", cmd.join(" ")),
        _ => println!("  Action:      (none)"),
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
            None,
            None,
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

        add_non_interactive(&mut vault, &master_key, "s1", "V1", b"value1", None, None)
            .expect("add v1");
        assert_eq!(vault.secrets["s1"].version, 1);

        add_non_interactive(&mut vault, &master_key, "s1", "V2", b"value2", None, None)
            .expect("add v2");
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

        add_non_interactive(
            &mut vault,
            &master_key,
            "secret-a",
            "First",
            b"a",
            None,
            None,
        )
        .expect("add a");
        add_non_interactive(
            &mut vault,
            &master_key,
            "secret-b",
            "Second",
            b"b",
            None,
            None,
        )
        .expect("add b");
        add_non_interactive(
            &mut vault,
            &master_key,
            "secret-c",
            "Third",
            b"c",
            None,
            None,
        )
        .expect("add c");

        assert_eq!(vault.secrets.len(), 3);
        let mut ids = vault.secret_ids();
        ids.sort();
        assert_eq!(ids, vec!["secret-a", "secret-b", "secret-c"]);
    }

    #[test]
    fn test_secret_remove_updates_vault() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(
            &mut vault,
            &master_key,
            "to-remove",
            "Temp",
            b"temp",
            None,
            None,
        )
        .expect("add");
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

        add_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            "Test",
            b"secret-value",
            None,
            None,
        )
        .expect("add");

        // Set action
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(vec![
                "gnome-keyring-daemon".to_string(),
                "--unlock".to_string(),
            ]),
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

        add_non_interactive(&mut vault, &master_key, "s1", "Test", b"val", None, None)
            .expect("add");

        // Set to gnome-keyring-daemon
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(vec![
                "gnome-keyring-daemon".to_string(),
                "--unlock".to_string(),
            ]),
            Some(1),
        )
        .expect("set keyring");

        // Change to echo
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(vec!["echo".to_string()]),
            Some(2),
        )
        .expect("set echo");

        let decrypted = get_non_interactive(&vault, &master_key, "s1").expect("get");
        assert_eq!(&decrypted, b"val");
    }

    #[test]
    fn test_set_action_none_removes() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(&mut vault, &master_key, "s1", "Test", b"val", None, None)
            .expect("add");

        // Set action
        set_action_non_interactive(
            &mut vault,
            &master_key,
            "s1",
            Some(vec![
                "gnome-keyring-daemon".to_string(),
                "--unlock".to_string(),
            ]),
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
            None,
            None,
        )
        .expect("add");

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        vault.save_to(&path).expect("save");

        // Just verify it doesn't error
        run_show(&path, "show-test").expect("show should succeed");
    }

    #[test]
    fn test_add_with_action() {
        let master_key = crypto::generate_master_key();
        let mut vault = make_test_vault();

        add_non_interactive(
            &mut vault,
            &master_key,
            "with-action",
            "Has action",
            b"val",
            Some(vec![
                "gnome-keyring-daemon".to_string(),
                "--unlock".to_string(),
            ]),
            Some(10),
        )
        .expect("add");

        let entry = &vault.secrets["with-action"];
        assert_eq!(
            entry.action,
            Some(vec![
                "gnome-keyring-daemon".to_string(),
                "--unlock".to_string()
            ])
        );
        assert_eq!(entry.action_order, Some(10));

        // Verify decryption works
        let decrypted = get_non_interactive(&vault, &master_key, "with-action").expect("get");
        assert_eq!(&decrypted, b"val");
    }
}
