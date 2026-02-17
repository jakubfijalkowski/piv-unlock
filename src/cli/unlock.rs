use anyhow::{Context, Result, bail};
use std::path::Path;

use crate::action::ActionExecutor;
use crate::crypto;
use crate::crypto::types::EncryptedSecret;
use crate::piv::PivManager;
use crate::vault::Vault;

use super::device::decrypt_master_key;

/// Run the unlock command (all actions)
pub fn run(vault_path: &Path, dry_run: bool, piv: &PivManager, pin: Option<&[u8]>) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if vault.secrets.is_empty() {
        crate::ui::status("No secrets configured. Nothing to do.");
        return Ok(());
    }

    // Decrypt master key (skip in dry-run to avoid needing YubiKey)
    let master_key = if dry_run {
        // In dry-run mode, show planned actions without decryption
        crate::ui::status("Dry run — showing planned actions:");
        crate::ui::blank_line();

        let mut ordered: Vec<_> = vault
            .secrets
            .iter()
            .filter(|(_, entry)| entry.action.as_ref().is_some_and(|cmd| !cmd.is_empty()))
            .collect();
        ordered.sort_by(|a, b| {
            let ord_a = a.1.action_order;
            let ord_b = b.1.action_order;
            match (ord_a, ord_b) {
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
            .then_with(|| a.0.cmp(b.0))
        });

        for (id, entry) in &ordered {
            if let Some(ref action) = entry.action {
                let desc = format!("run: {}", action.join(" "));
                crate::ui::status(&format!("  [dry-run] {id}: {desc}"));
            }
        }

        let no_action = vault
            .secrets
            .iter()
            .filter(|(_, e)| !e.action.as_ref().is_some_and(|cmd| !cmd.is_empty()))
            .count();
        if no_action > 0 {
            crate::ui::blank_line();
            crate::ui::status(&format!(
                "  {} secret(s) have no action configured.",
                no_action
            ));
        }

        return Ok(());
    } else {
        crate::ui::status("Decrypting master key...");
        decrypt_master_key(&vault, piv, pin)?
    };

    let executor = ActionExecutor::new(false);
    let summary = executor.execute_all(&vault, &master_key);

    // Display results
    crate::ui::blank_line();
    for result in &summary.results {
        let icon = if result.success { "+" } else { "!" };
        crate::ui::status(&format!(
            "  [{}] {}: {}",
            icon, result.secret_id, result.message
        ));
    }

    let succeeded = summary.results.iter().filter(|r| r.success).count();
    let failed = summary.results.iter().filter(|r| !r.success).count();

    crate::ui::blank_line();
    crate::ui::status(&format!(
        "Summary: {} succeeded, {} failed, {} skipped",
        succeeded, failed, summary.skipped
    ));

    if failed > 0 {
        bail!("{} action(s) failed", failed);
    }

    Ok(())
}

/// Run a single secret's action by ID
pub fn run_single(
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

    let action = entry
        .action
        .as_ref()
        .filter(|cmd| !cmd.is_empty())
        .ok_or_else(|| anyhow::anyhow!("Secret '{}' has no action configured.", id))?;

    crate::ui::status("Decrypting master key...");
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    // Decrypt the secret
    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let action_json = entry
        .action
        .as_ref()
        .filter(|cmd| !cmd.is_empty())
        .map(|cmd| serde_json::to_string(cmd))
        .transpose()
        .context("Failed to serialize action for AAD")?;

    let secret_value = crypto::decrypt_secret(
        &master_key,
        id,
        entry.version,
        action_json.as_deref(),
        &encrypted,
    )
    .context("Failed to decrypt secret")?;

    // Execute the action
    match crate::action::cmd::run_command_with_secret(action, &secret_value) {
        Ok(result) if result.success => {
            crate::ui::status(&format!("Command succeeded: {}", action.join(" ")));
            Ok(())
        }
        Ok(result) => {
            bail!(
                "Command failed (exit {}): {}",
                result.exit_code.unwrap_or(-1),
                result.stderr.trim()
            );
        }
        Err(e) => {
            bail!("Failed to run command: {e}");
        }
    }
}
