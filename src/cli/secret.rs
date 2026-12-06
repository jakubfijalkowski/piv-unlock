use anyhow::{Context, Result, ensure};
use chrono::Utc;
use std::path::Path;

use super::TIMESTAMP_FORMAT;
use super::device::decrypt_master_key;
use crate::crypto::types::MasterKey;
use crate::piv::PivManager;
use crate::ui;
use crate::vault::{SecretEntry, Vault};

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

    ui::status("Decrypting master key...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    if let Some(existing) = vault.secrets.get(id) {
        ui::status(&format!(
            "Secret '{id}' already exists, updating (version {})...",
            existing.version + 1
        ));
    }

    let description = match description {
        Some(d) => d.to_owned(),
        None => ui::prompt_line("Description: ", None)?,
    };

    let secret_value = ui::collect_secret_value().context("Failed to read secret value")?;

    let version = store_secret(
        &mut vault,
        &master_key,
        id,
        description,
        &secret_value,
        action_cmd,
        action_order,
    )?;
    vault.save_to(vault_path).context("Failed to save vault")?;

    ui::status(&format!("Secret '{id}' saved (version {version})."));
    Ok(())
}

/// Encrypt `value` and store it as secret `id`, returning the stored version.
///
/// Updating an existing secret bumps its version and keeps its creation time.
/// An empty `action_cmd` keeps the existing action and order (if any).
pub(super) fn store_secret(
    vault: &mut Vault,
    master_key: &MasterKey,
    id: &str,
    description: String,
    value: &[u8],
    action_cmd: &[String],
    action_order: Option<u32>,
) -> Result<u32> {
    let existing = vault.secrets.get(id);
    let version = existing.map_or(1, |e| e.version + 1);

    let (action, action_order) = if action_cmd.is_empty() {
        (
            existing.and_then(|e| e.action.clone()),
            existing.and_then(|e| e.action_order),
        )
    } else {
        (Some(action_cmd.to_vec()), action_order)
    };

    let now = Utc::now();
    let created_at = match existing {
        Some(e) if version != 1 => e.created_at,
        _ => now,
    };

    let mut entry = SecretEntry {
        description,
        created_at,
        modified_at: now,
        version,
        nonce: String::new(),
        ciphertext: String::new(),
        action,
        action_order,
    };
    entry
        .seal(id, master_key, value)
        .context("Failed to encrypt secret")?;

    vault.set_secret(id, entry);
    Ok(version)
}

/// Run the secret get command (decrypt and output)
pub fn run_get(vault_path: &Path, id: &str, piv: &PivManager, pin: Option<&[u8]>) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;
    let entry = vault.secret(id)?;

    let master_key = decrypt_master_key(&vault, piv, pin)?;
    let decrypted = entry
        .decrypt(id, &master_key)
        .context("Failed to decrypt secret")?;

    // Output raw bytes to stdout (preserves binary secrets and supports piping)
    ui::output_bytes(&decrypted)?;

    Ok(())
}

/// Run the secret list command
pub fn run_list(vault_path: &Path) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if vault.secrets.is_empty() {
        ui::output("No secrets stored.");
        return Ok(());
    }

    ui::output(&format!(
        "{:<20} {:<30} {:<8} MODIFIED",
        "ID", "DESCRIPTION", "VERSION"
    ));
    ui::output(&"-".repeat(80));

    let mut secrets: Vec<_> = vault.secrets.iter().collect();
    secrets.sort_unstable_by_key(|&(id, _)| id);

    for (id, entry) in secrets {
        ui::output(&format!(
            "{:<20} {:<30} {:<8} {}",
            id,
            truncate(&entry.description, 28),
            entry.version,
            entry.modified_at.format(TIMESTAMP_FORMAT),
        ));
    }

    Ok(())
}

/// Shorten `s` to at most `max` characters, ending in "..." when cut.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let end = s.char_indices().nth(max - 3).map_or(s.len(), |(i, _)| i);
    format!("{}...", &s[..end])
}

/// Run the secret remove command
pub fn run_remove(vault_path: &Path, id: &str) -> Result<()> {
    let mut vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    // Fail on an unknown ID before asking for confirmation
    vault.secret(id)?;

    let confirmed = ui::confirm(&format!("Remove secret '{id}'? [y/N]: "), false)?;
    ensure!(confirmed, "Removal cancelled.");

    vault.remove_secret(id);
    vault.save_to(vault_path).context("Failed to save vault")?;

    ui::status(&format!("Secret '{id}' removed."));
    Ok(())
}

/// Run the secret show command (metadata only, no decryption)
pub fn run_show(vault_path: &Path, id: &str) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;
    let entry = vault.secret(id)?;

    ui::output(&format!("Secret: {id}"));
    ui::output(&format!("  Description: {}", entry.description));
    ui::output(&format!("  Version:     {}", entry.version));
    ui::output(&format!(
        "  Created:     {}",
        entry.created_at.format(TIMESTAMP_FORMAT)
    ));
    ui::output(&format!(
        "  Modified:    {}",
        entry.modified_at.format(TIMESTAMP_FORMAT)
    ));

    match entry.command() {
        Some(cmd) => ui::output(&format!("  Action:      {}", cmd.join(" "))),
        None => ui::output("  Action:      (none)"),
    }

    if let Some(order) = entry.action_order {
        ui::output(&format!("  Order:       {order}"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;

    const KEYRING_ACTION: [&str; 2] = ["gnome-keyring-daemon", "--unlock"];

    fn action(cmd: &[&str]) -> Vec<String> {
        cmd.iter().map(ToString::to_string).collect()
    }

    /// Store a secret the way `secret add` does, minus the prompts.
    fn add(
        vault: &mut Vault,
        master_key: &MasterKey,
        id: &str,
        value: &[u8],
        action_cmd: &[&str],
        order: Option<u32>,
    ) -> u32 {
        store_secret(
            vault,
            master_key,
            id,
            format!("{id} description"),
            value,
            &action(action_cmd),
            order,
        )
        .expect("store secret")
    }

    fn get(vault: &Vault, master_key: &MasterKey, id: &str) -> Vec<u8> {
        let entry = vault.secret(id).expect("secret exists");
        entry.decrypt(id, master_key).expect("decrypt").to_vec()
    }

    fn save_temp(vault: &Vault) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        vault.save_to(&path).expect("save");
        (dir, path)
    }

    #[test]
    fn test_secret_add_and_get_roundtrip() {
        let master_key = crypto::generate_master_key();
        let mut vault = Vault::new();

        let version = add(
            &mut vault,
            &master_key,
            "test-secret",
            b"hello world",
            &[],
            None,
        );

        assert_eq!(version, 1);
        let entry = &vault.secrets["test-secret"];
        assert_eq!(entry.version, 1);
        assert_eq!(entry.description, "test-secret description");
        assert_eq!(get(&vault, &master_key, "test-secret"), b"hello world");
    }

    #[test]
    fn test_secret_update_increments_version() {
        let master_key = crypto::generate_master_key();
        let mut vault = Vault::new();

        add(&mut vault, &master_key, "s1", b"value1", &[], None);
        let created_at = vault.secrets["s1"].created_at;
        assert_eq!(vault.secrets["s1"].version, 1);

        let version = add(&mut vault, &master_key, "s1", b"value2", &[], None);
        assert_eq!(version, 2);
        assert_eq!(vault.secrets["s1"].version, 2);
        assert_eq!(vault.secrets["s1"].created_at, created_at);
        assert_eq!(get(&vault, &master_key, "s1"), b"value2");
    }

    #[test]
    fn test_secret_list_format() {
        let master_key = crypto::generate_master_key();
        let mut vault = Vault::new();
        add(&mut vault, &master_key, "secret-b", b"b", &[], None);
        add(&mut vault, &master_key, "secret-a", b"a", &[], None);
        let (_dir, path) = save_temp(&vault);

        run_list(&path).expect("list should succeed");
    }

    #[test]
    fn test_truncate() {
        assert_eq!(truncate("short", 28), "short");
        assert_eq!(truncate("exactly-ten", 11), "exactly-ten");
        assert_eq!(truncate("abcdefghijkl", 8), "abcde...");
        assert_eq!(truncate("żółćżółćżółć", 8), "żółćż...");
    }

    #[test]
    fn test_secret_get_nonexistent() {
        let vault = Vault::new();
        let (_dir, path) = save_temp(&vault);

        // Fails on lookup, before touching any hardware
        let err = run_get(&path, "nonexistent", &PivManager::new(), None).expect_err("unknown id");
        assert_eq!(err.to_string(), "Secret 'nonexistent' not found in vault.");
    }

    #[test]
    fn test_secret_remove_nonexistent() {
        let vault = Vault::new();
        let (_dir, path) = save_temp(&vault);

        // Fails before asking for confirmation
        let err = run_remove(&path, "no-such-secret").expect_err("unknown id");
        assert_eq!(
            err.to_string(),
            "Secret 'no-such-secret' not found in vault."
        );
    }

    #[test]
    fn test_add_with_action() {
        let master_key = crypto::generate_master_key();
        let mut vault = Vault::new();

        add(
            &mut vault,
            &master_key,
            "with-action",
            b"val",
            &KEYRING_ACTION,
            Some(10),
        );

        let entry = &vault.secrets["with-action"];
        assert_eq!(entry.action, Some(action(&KEYRING_ACTION)));
        assert_eq!(entry.action_order, Some(10));
        assert_eq!(get(&vault, &master_key, "with-action"), b"val");
    }

    #[test]
    fn test_update_without_action_keeps_action_and_order() {
        let master_key = crypto::generate_master_key();
        let mut vault = Vault::new();

        add(
            &mut vault,
            &master_key,
            "s1",
            b"old",
            &KEYRING_ACTION,
            Some(1),
        );
        add(&mut vault, &master_key, "s1", b"new", &[], Some(5));

        // The order given without an action is ignored
        let entry = &vault.secrets["s1"];
        assert_eq!(entry.action, Some(action(&KEYRING_ACTION)));
        assert_eq!(entry.action_order, Some(1));
        assert_eq!(get(&vault, &master_key, "s1"), b"new");
    }

    #[test]
    fn test_update_with_new_action_replaces_action_and_order() {
        let master_key = crypto::generate_master_key();
        let mut vault = Vault::new();

        add(
            &mut vault,
            &master_key,
            "s1",
            b"val",
            &KEYRING_ACTION,
            Some(1),
        );
        add(&mut vault, &master_key, "s1", b"val", &["echo"], None);

        // The secret stays decryptable under the new action's AAD
        let entry = &vault.secrets["s1"];
        assert_eq!(entry.action, Some(action(&["echo"])));
        assert_eq!(entry.action_order, None);
        assert_eq!(get(&vault, &master_key, "s1"), b"val");
    }

    #[test]
    fn test_show_displays_metadata() {
        let master_key = crypto::generate_master_key();
        let mut vault = Vault::new();
        add(
            &mut vault,
            &master_key,
            "show-test",
            b"val",
            &KEYRING_ACTION,
            Some(3),
        );
        let (_dir, path) = save_temp(&vault);

        // Just verify it doesn't error
        run_show(&path, "show-test").expect("show should succeed");
    }

    #[test]
    fn test_show_nonexistent() {
        let (_dir, path) = save_temp(&Vault::new());
        let err = run_show(&path, "missing").expect_err("unknown id");
        assert_eq!(err.to_string(), "Secret 'missing' not found in vault.");
    }
}
