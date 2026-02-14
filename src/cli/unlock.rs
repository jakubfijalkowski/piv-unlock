use anyhow::{Context, Result, bail};
use std::path::Path;

use crate::action::ActionExecutor;
use crate::crypto;
use crate::crypto::types::EncryptedSecret;
use crate::piv::PivManager;
use crate::vault::{SecretAction, Vault};

use super::device::decrypt_master_key;

/// Run the unlock command
pub fn run(
    vault_path: &Path,
    dry_run: bool,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    if vault.secrets.is_empty() {
        eprintln!("No secrets configured. Nothing to do.");
        return Ok(());
    }

    // Decrypt master key (skip in dry-run to avoid needing YubiKey)
    let master_key = if dry_run {
        // In dry-run mode, show planned actions without decryption
        eprintln!("Dry run — showing planned actions:");
        eprintln!();

        let mut ordered: Vec<_> = vault
            .secrets
            .iter()
            .filter(|(_, entry)| entry.action.is_some())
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
                let desc = match action {
                    crate::vault::SecretAction::UnlockKeyring { collection } => {
                        format!("unlock-keyring (collection: {collection})")
                    }
                    crate::vault::SecretAction::RunCmd { command } => {
                        format!("run-cmd: {}", command.join(" "))
                    }
                };
                eprintln!("  [dry-run] {id}: {desc}");
            }
        }

        let no_action = vault
            .secrets
            .iter()
            .filter(|(_, e)| e.action.is_none())
            .count();
        if no_action > 0 {
            eprintln!();
            eprintln!("  {} secret(s) have no action configured.", no_action);
        }

        return Ok(());
    } else {
        eprintln!("Decrypting master key...");
        decrypt_master_key(&vault, piv, pin)?
    };

    let executor = ActionExecutor::new(false);
    let summary = executor.execute_all(&vault, &master_key);

    // Display results
    eprintln!();
    for result in &summary.results {
        let icon = if result.success { "+" } else { "!" };
        eprintln!("  [{}] {}: {}", icon, result.secret_id, result.message);
    }

    let succeeded = summary.results.iter().filter(|r| r.success).count();
    let failed = summary.results.iter().filter(|r| !r.success).count();

    eprintln!();
    eprintln!(
        "Summary: {} succeeded, {} failed, {} skipped",
        succeeded,
        failed,
        summary.skipped
    );

    // Explicitly drop sensitive key material before potential process::exit
    drop(master_key);

    if failed > 0 {
        std::process::exit(1);
    }

    Ok(())
}

/// Run the unlock-keyring convenience command
pub fn run_unlock_keyring(
    vault_path: &Path,
    piv: &PivManager,
    pin: Option<&[u8]>,
) -> Result<()> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;

    // Find secrets with unlock-keyring action, sorted by action_order
    let mut keyring_secrets: Vec<_> = vault
        .secrets
        .iter()
        .filter(|(_, entry)| {
            matches!(entry.action, Some(SecretAction::UnlockKeyring { .. }))
        })
        .collect();

    if keyring_secrets.is_empty() {
        bail!(
            "No secret with unlock-keyring action configured. \
             Use 'secret set-action <id> --action-type unlock-keyring' to configure one."
        );
    }

    // Sort by action_order, then by id
    keyring_secrets.sort_by(|a, b| {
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

    // Use the first one
    let (id, entry) = keyring_secrets[0];
    let collection = match &entry.action {
        Some(SecretAction::UnlockKeyring { collection }) => collection.clone(),
        _ => unreachable!(),
    };

    eprintln!("Unlocking keyring collection '{}' using secret '{}'...", collection, id);

    // Decrypt master key
    let master_key = decrypt_master_key(&vault, piv, pin)?;

    // Decrypt the secret
    let encrypted = EncryptedSecret {
        nonce: entry.nonce.clone(),
        ciphertext: entry.ciphertext.clone(),
    };

    let action_json = entry
        .action
        .as_ref()
        .map(|a| serde_json::to_string(a).expect("action serialization"));

    let secret_value = crypto::decrypt_secret(
        &master_key,
        id,
        entry.version,
        action_json.as_deref(),
        &encrypted,
    )
    .context("Failed to decrypt secret")?;

    // Unlock keyring
    match crate::keyring::unlock_keyring(&secret_value, &collection) {
        crate::keyring::KeyringUnlockResult::Success => {
            eprintln!("Keyring '{}' unlocked successfully.", collection);
            Ok(())
        }
        crate::keyring::KeyringUnlockResult::AlreadyUnlocked => {
            eprintln!("Keyring '{}' is already unlocked.", collection);
            Ok(())
        }
        result => {
            bail!("Keyring unlock failed: {:?}", result);
        }
    }
}
