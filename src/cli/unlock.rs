use anyhow::{Context, Result, anyhow, ensure};
use std::path::Path;

use super::device::decrypt_master_key;
use crate::action;
use crate::piv::PivManager;
use crate::ui;
use crate::vault::Vault;

/// Load the vault, or `None` (after saying so) when it holds no secrets.
fn load_vault_with_secrets(vault_path: &Path) -> Result<Option<Vault>> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;
    if vault.secrets.is_empty() {
        ui::status("No secrets configured. Nothing to do.");
        return Ok(None);
    }
    Ok(Some(vault))
}

/// Run the unlock command (all actions)
pub fn run(vault_path: &Path, piv: &PivManager, pin: Option<&[u8]>) -> Result<()> {
    let Some(vault) = load_vault_with_secrets(vault_path)? else {
        return Ok(());
    };

    ui::status("Decrypting master key...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    let summary = action::execute_all(&vault, &master_key);

    ui::blank_line();
    for result in &summary.results {
        let icon = if result.success { "+" } else { "!" };
        ui::status(&format!(
            "  [{icon}] {}: {}",
            result.secret_id, result.message
        ));
    }

    let failed = summary.results.iter().filter(|r| !r.success).count();
    let succeeded = summary.results.len() - failed;

    ui::blank_line();
    ui::status(&format!(
        "Summary: {succeeded} succeeded, {failed} failed, {} skipped",
        summary.skipped
    ));

    ensure!(failed == 0, "{failed} action(s) failed");
    Ok(())
}

/// Show the actions the unlock command would run, without a YubiKey
pub fn run_dry(vault_path: &Path) -> Result<()> {
    let Some(vault) = load_vault_with_secrets(vault_path)? else {
        return Ok(());
    };

    ui::status("Dry run — showing planned actions:");
    ui::blank_line();

    let ordered = action::ordered_actions(&vault);
    for (id, _, action) in &ordered {
        ui::status(&format!("  [dry-run] {id}: run: {}", action.join(" ")));
    }

    let no_action = vault.secrets.len() - ordered.len();
    if no_action > 0 {
        ui::blank_line();
        ui::status(&format!(
            "  {no_action} secret(s) have no action configured."
        ));
    }

    Ok(())
}

/// Run a single secret's action by ID
pub fn run_single(vault_path: &Path, id: &str, piv: &PivManager, pin: Option<&[u8]>) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    let entry = vault.secret(id)?;
    let action = entry
        .command()
        .ok_or_else(|| anyhow!("Secret '{id}' has no action configured."))?;

    ui::status("Decrypting master key...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    let secret_value = entry
        .decrypt(id, &master_key)
        .context("Failed to decrypt secret")?;

    let result = action::execute_action(id, action, &secret_value);
    ensure!(result.success, "{}", result.message);
    ui::status(&result.message);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dry_run_needs_no_yubikey() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        Vault::new().save_to(&path).expect("save");

        run_dry(&path).expect("dry run of an empty vault");
    }

    #[test]
    fn test_run_single_unknown_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        Vault::new().save_to(&path).expect("save");

        // Fails on lookup, before touching any hardware
        let err = run_single(&path, "missing", &PivManager::new(), None).expect_err("unknown id");
        assert_eq!(err.to_string(), "Secret 'missing' not found in vault.");
    }
}
