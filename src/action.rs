use std::io::Write;
use std::process::{Command, Stdio};

use crate::crypto;
use crate::crypto::types::{EncryptedSecret, MasterKey};
use crate::vault::Vault;

/// Result of running a command
#[derive(Debug)]
pub struct CmdResult {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stderr: String,
}

/// Run a command with secret piped to stdin, followed by a newline
pub fn run_command_with_secret(
    command: &[String],
    secret: &[u8],
) -> Result<CmdResult, std::io::Error> {
    if command.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Empty command",
        ));
    }

    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    // Write secret + newline to stdin
    if let Some(mut stdin) = child.stdin.take() {
        let write_result = stdin.write_all(secret).and_then(|_| stdin.write_all(b"\n"));
        drop(stdin); // Close stdin before checking result
        if let Err(e) = write_result {
            // Reap child to avoid zombie, then propagate error
            let _ = child.wait();
            return Err(e);
        }
    }

    let output = child.wait_with_output()?;

    Ok(CmdResult {
        success: output.status.success(),
        exit_code: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    })
}

/// Result of executing a single action
#[derive(Debug)]
pub struct ActionResult {
    pub secret_id: String,
    pub success: bool,
    pub message: String,
}

/// Summary of executing all actions
#[derive(Debug)]
pub struct UnlockSummary {
    pub results: Vec<ActionResult>,
    pub skipped: usize,
}

/// Action executor with optional dry-run mode
pub struct ActionExecutor {
    pub dry_run: bool,
}

impl ActionExecutor {
    pub fn new(dry_run: bool) -> Self {
        Self { dry_run }
    }

    /// Execute a single action for a secret
    pub fn execute_action(
        &self,
        secret_id: &str,
        action: &[String],
        secret_value: &[u8],
    ) -> ActionResult {
        if self.dry_run {
            let desc = format!("Would run: {}", action.join(" "));
            return ActionResult {
                secret_id: secret_id.to_string(),
                success: true,
                message: format!("[dry-run] {desc}"),
            };
        }

        match run_command_with_secret(action, secret_value) {
            Ok(result) if result.success => ActionResult {
                secret_id: secret_id.to_string(),
                success: true,
                message: format!("Command succeeded: {}", action.join(" ")),
            },
            Ok(result) => ActionResult {
                secret_id: secret_id.to_string(),
                success: false,
                message: format!(
                    "Command failed (exit {}): {}",
                    result.exit_code.unwrap_or(-1),
                    result.stderr.trim()
                ),
            },
            Err(e) => ActionResult {
                secret_id: secret_id.to_string(),
                success: false,
                message: format!("Failed to run command: {e}"),
            },
        }
    }

    /// Execute all configured actions in order
    pub fn execute_all(&self, vault: &Vault, master_key: &MasterKey) -> UnlockSummary {
        let ordered = collect_ordered_secrets(vault);
        let skipped = vault.secrets.len() - ordered.len();

        let mut results = Vec::new();

        for (id, action, _order) in &ordered {
            let entry = &vault.secrets[id.as_str()];

            // Decrypt the secret
            let encrypted = EncryptedSecret {
                nonce: entry.nonce.clone(),
                ciphertext: entry.ciphertext.clone(),
            };

            let action_json = match entry
                .action
                .as_ref()
                .filter(|cmd| !cmd.is_empty())
                .map(serde_json::to_string)
                .transpose()
            {
                Ok(json) => json,
                Err(e) => {
                    results.push(ActionResult {
                        secret_id: id.clone(),
                        success: false,
                        message: format!("Failed to serialize action for AAD: {e}"),
                    });
                    continue;
                }
            };

            match crypto::decrypt_secret(
                master_key,
                id,
                entry.version,
                action_json.as_deref(),
                &encrypted,
            ) {
                Ok(secret_value) => {
                    let result = self.execute_action(id, action, &secret_value);
                    results.push(result);
                }
                Err(e) => {
                    results.push(ActionResult {
                        secret_id: id.clone(),
                        success: false,
                        message: format!("Failed to decrypt secret: {e}"),
                    });
                }
            }
        }

        UnlockSummary { results, skipped }
    }
}

/// Collect secrets with actions, sorted by execution order
fn collect_ordered_secrets(vault: &Vault) -> Vec<(String, Vec<String>, Option<u32>)> {
    let mut entries: Vec<(String, Vec<String>, Option<u32>)> = vault
        .secrets
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .action
                .as_ref()
                .filter(|cmd| !cmd.is_empty())
                .map(|action| (id.clone(), action.clone(), entry.action_order))
        })
        .collect();

    // Sort: action_order ascending (None last), then by id
    entries.sort_by(|a, b| match (a.2, b.2) {
        (Some(ord_a), Some(ord_b)) => ord_a.cmp(&ord_b).then_with(|| a.0.cmp(&b.0)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.0.cmp(&b.0),
    });

    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
    use crate::crypto::types::EciesEncryptedData;
    use crate::vault::{Device, SecretEntry};
    use chrono::Utc;

    #[test]
    fn test_run_cmd_echo_stdin() {
        let result =
            run_command_with_secret(&["cat".to_string()], b"test secret").expect("should succeed");
        assert!(result.success);
        assert_eq!(result.exit_code, Some(0));
    }

    #[test]
    fn test_run_cmd_empty_command() {
        let result = run_command_with_secret(&[], b"test");
        assert!(result.is_err());
    }

    #[test]
    fn test_run_cmd_nonexistent_command() {
        let result = run_command_with_secret(&["/nonexistent/binary/xyz123".to_string()], b"test");
        assert!(result.is_err());
    }

    #[test]
    fn test_run_cmd_failing_command() {
        let result =
            run_command_with_secret(&["false".to_string()], b"test").expect("spawn should succeed");
        assert!(!result.success);
        assert_eq!(result.exit_code, Some(1));
    }

    #[test]
    fn test_run_cmd_secret_on_stdin() {
        // Use wc -c to count bytes on stdin (secret + newline)
        let result = run_command_with_secret(&["wc".to_string(), "-c".to_string()], b"hello")
            .expect("should succeed");
        assert!(result.success);
    }

    fn make_secret_entry(action: Option<Vec<String>>, order: Option<u32>) -> SecretEntry {
        let mk = crypto::generate_master_key();
        let encrypted = crypto::encrypt_secret(&mk, "dummy", 1, None, b"val").expect("encrypt");
        SecretEntry {
            description: "test".to_string(),
            created_at: Utc::now(),
            modified_at: Utc::now(),
            version: 1,
            nonce: encrypted.nonce,
            ciphertext: encrypted.ciphertext,
            action,
            action_order: order,
        }
    }

    fn make_vault_with_secrets(
        secrets: Vec<(&str, Option<Vec<String>>, Option<u32>)>,
    ) -> Vault {
        let mut vault = Vault::new();
        vault.set_device(Device {
            serial: 111,
            name: "Test".to_string(),
            enrolled_at: Utc::now(),
            public_key_fingerprint: "sha256:test".to_string(),
            encrypted_master_key: EciesEncryptedData {
                ephemeral_pubkey: "dGVzdA==".to_string(),
                nonce: "bm9uY2U=".to_string(),
                ciphertext: "Y3Q=".to_string(),
            },
        });
        for (id, action, order) in secrets {
            vault
                .secrets
                .insert(id.to_string(), make_secret_entry(action, order));
        }
        vault
    }

    #[test]
    fn test_action_ordering_by_order() {
        let vault = make_vault_with_secrets(vec![
            ("a", Some(vec!["true".into()]), Some(10)),
            ("b", Some(vec!["true".into()]), Some(20)),
            ("c", Some(vec!["true".into()]), Some(5)),
        ]);

        let ordered = collect_ordered_secrets(&vault);
        let ids: Vec<&str> = ordered.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["c", "a", "b"]);
    }

    #[test]
    fn test_action_ordering_no_order_last() {
        let vault = make_vault_with_secrets(vec![
            ("ordered", Some(vec!["true".into()]), Some(1)),
            ("unordered", Some(vec!["true".into()]), None),
        ]);

        let ordered = collect_ordered_secrets(&vault);
        let ids: Vec<&str> = ordered.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["ordered", "unordered"]);
    }

    #[test]
    fn test_action_ordering_tiebreak_by_id() {
        let vault = make_vault_with_secrets(vec![
            ("beta", Some(vec!["true".into()]), Some(1)),
            ("alpha", Some(vec!["true".into()]), Some(1)),
        ]);

        let ordered = collect_ordered_secrets(&vault);
        let ids: Vec<&str> = ordered.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, vec!["alpha", "beta"]);
    }

    #[test]
    fn test_secrets_without_actions_skipped() {
        let vault = make_vault_with_secrets(vec![
            ("with-action", Some(vec!["true".into()]), Some(1)),
            ("no-action", None, None),
        ]);

        let ordered = collect_ordered_secrets(&vault);
        assert_eq!(ordered.len(), 1);
        assert_eq!(ordered[0].0, "with-action");
    }

    #[test]
    fn test_execute_action_dry_run() {
        let executor = ActionExecutor::new(true);
        let action = vec!["echo".to_string(), "hello".to_string()];
        let result = executor.execute_action("test-secret", &action, b"secret");
        assert!(result.success);
        assert!(result.message.contains("[dry-run]"));
        assert!(result.message.contains("echo hello"));
    }

    #[test]
    fn test_execute_all_failure_continues() {
        let mk = crypto::generate_master_key();
        let mut vault = Vault::new();
        vault.set_device(Device {
            serial: 111,
            name: "Test".to_string(),
            enrolled_at: Utc::now(),
            public_key_fingerprint: "sha256:test".to_string(),
            encrypted_master_key: EciesEncryptedData {
                ephemeral_pubkey: "dGVzdA==".to_string(),
                nonce: "bm9uY2U=".to_string(),
                ciphertext: "Y3Q=".to_string(),
            },
        });

        // Add two secrets with actions, one will fail
        let bad_action: Vec<String> = vec!["/nonexistent/binary".to_string()];
        let good_action: Vec<String> = vec!["true".to_string()];

        let enc1 = crypto::encrypt_secret(
            &mk,
            "bad-cmd",
            1,
            Some(&serde_json::to_string(&bad_action).unwrap()),
            b"val",
        )
        .expect("encrypt");
        vault.secrets.insert(
            "bad-cmd".to_string(),
            SecretEntry {
                description: "Bad".to_string(),
                created_at: Utc::now(),
                modified_at: Utc::now(),
                version: 1,
                nonce: enc1.nonce,
                ciphertext: enc1.ciphertext,
                action: Some(bad_action),
                action_order: Some(1),
            },
        );

        let enc2 = crypto::encrypt_secret(
            &mk,
            "good-cmd",
            1,
            Some(&serde_json::to_string(&good_action).unwrap()),
            b"val",
        )
        .expect("encrypt");
        vault.secrets.insert(
            "good-cmd".to_string(),
            SecretEntry {
                description: "Good".to_string(),
                created_at: Utc::now(),
                modified_at: Utc::now(),
                version: 1,
                nonce: enc2.nonce,
                ciphertext: enc2.ciphertext,
                action: Some(good_action),
                action_order: Some(2),
            },
        );

        let executor = ActionExecutor::new(false);
        let summary = executor.execute_all(&vault, &mk);

        assert_eq!(summary.results.len(), 2);
        // First action (bad-cmd) fails
        assert!(!summary.results[0].success);
        // Second action (good-cmd) still executes and succeeds
        assert!(summary.results[1].success);
    }
}
