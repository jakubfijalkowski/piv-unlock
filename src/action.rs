use std::io::{self, Write as _};
use std::process::{Command, Stdio};

use crate::crypto::types::MasterKey;
use crate::vault::{SecretEntry, Vault};

/// Result of running a command
#[derive(Debug)]
pub struct CmdResult {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stderr: String,
}

/// Run a command with secret piped to stdin, followed by a newline
pub fn run_command_with_secret(command: &[String], secret: &[u8]) -> io::Result<CmdResult> {
    let Some((program, args)) = command.split_first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Empty command"));
    };

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        let written = stdin
            .write_all(secret)
            .and_then(|()| stdin.write_all(b"\n"));
        drop(stdin); // Close stdin before checking result
        if let Err(e) = written {
            // Reap child to avoid zombie, then propagate error
            let _ = child.wait();
            return Err(e);
        }
    }

    let output = child.wait_with_output()?;

    Ok(CmdResult {
        success: output.status.success(),
        exit_code: output.status.code(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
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
    /// Secrets without an action
    pub skipped: usize,
}

/// Run a secret's action with the secret value on its stdin
pub fn execute_action(secret_id: &str, action: &[String], secret_value: &[u8]) -> ActionResult {
    let (success, message) = match run_command_with_secret(action, secret_value) {
        Ok(result) if result.success => (true, format!("Command succeeded: {}", action.join(" "))),
        Ok(result) => (
            false,
            format!(
                "Command failed (exit {}): {}",
                result.exit_code.unwrap_or(-1),
                result.stderr.trim()
            ),
        ),
        Err(e) => (false, format!("Failed to run command: {e}")),
    };

    ActionResult {
        secret_id: secret_id.to_owned(),
        success,
        message,
    }
}

/// Decrypt and run every configured action in order.
///
/// A secret that fails to decrypt or whose action fails is reported, and
/// the remaining actions still run.
pub fn execute_all(vault: &Vault, master_key: &MasterKey) -> UnlockSummary {
    let ordered = ordered_actions(vault);
    let skipped = vault.secrets.len() - ordered.len();

    let mut results = Vec::with_capacity(ordered.len());
    for (id, entry, action) in ordered {
        let result = match entry.decrypt(id, master_key) {
            Ok(secret_value) => execute_action(id, action, &secret_value),
            Err(e) => ActionResult {
                secret_id: id.to_owned(),
                success: false,
                message: format!("Failed to decrypt secret: {e}"),
            },
        };
        results.push(result);
    }

    UnlockSummary { results, skipped }
}

/// Secrets with an action, paired with that action, in execution order:
/// by `action_order` ascending (secrets without one last), then by ID.
pub fn ordered_actions(vault: &Vault) -> Vec<(&str, &SecretEntry, &[String])> {
    let mut entries: Vec<_> = vault
        .secrets
        .iter()
        .filter_map(|(id, entry)| Some((id.as_str(), entry, entry.command()?)))
        .collect();
    entries.sort_by_key(|&(id, entry, _)| (entry.action_order.is_none(), entry.action_order, id));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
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
        // The command sees exactly the secret followed by a newline ("hello\n")
        let result = run_command_with_secret(
            &[
                "sh".to_string(),
                "-c".to_string(),
                r#"[ "$(base64)" = aGVsbG8K ]"#.to_string(),
            ],
            b"hello",
        )
        .expect("should succeed");
        assert!(result.success, "stdin mismatch: {}", result.stderr);
    }

    /// Add a secret holding `value`, encrypted under `master_key`.
    fn add_secret(
        vault: &mut Vault,
        master_key: &MasterKey,
        id: &str,
        action: Option<&[&str]>,
        order: Option<u32>,
    ) {
        let now = Utc::now();
        let mut entry = SecretEntry {
            description: "test".to_string(),
            created_at: now,
            modified_at: now,
            version: 1,
            nonce: String::new(),
            ciphertext: String::new(),
            action: action.map(|cmd| cmd.iter().map(ToString::to_string).collect()),
            action_order: order,
        };
        entry.seal(id, master_key, b"val").expect("seal");
        vault.set_secret(id, entry);
    }

    fn ordered_ids(vault: &Vault) -> Vec<&str> {
        ordered_actions(vault)
            .into_iter()
            .map(|(id, ..)| id)
            .collect()
    }

    #[test]
    fn test_action_ordering_by_order() {
        let mk = crypto::generate_master_key();
        let mut vault = Vault::new();
        add_secret(&mut vault, &mk, "a", Some(&["true"]), Some(10));
        add_secret(&mut vault, &mk, "b", Some(&["true"]), Some(20));
        add_secret(&mut vault, &mk, "c", Some(&["true"]), Some(5));

        assert_eq!(ordered_ids(&vault), ["c", "a", "b"]);
    }

    #[test]
    fn test_action_ordering_no_order_last() {
        let mk = crypto::generate_master_key();
        let mut vault = Vault::new();
        add_secret(&mut vault, &mk, "unordered", Some(&["true"]), None);
        add_secret(&mut vault, &mk, "ordered", Some(&["true"]), Some(1));

        assert_eq!(ordered_ids(&vault), ["ordered", "unordered"]);
    }

    #[test]
    fn test_action_ordering_tiebreak_by_id() {
        let mk = crypto::generate_master_key();
        let mut vault = Vault::new();
        add_secret(&mut vault, &mk, "beta", Some(&["true"]), Some(1));
        add_secret(&mut vault, &mk, "alpha", Some(&["true"]), Some(1));
        add_secret(&mut vault, &mk, "zeta", Some(&["true"]), None);
        add_secret(&mut vault, &mk, "gamma", Some(&["true"]), None);

        assert_eq!(ordered_ids(&vault), ["alpha", "beta", "gamma", "zeta"]);
    }

    #[test]
    fn test_secrets_without_actions_skipped() {
        let mk = crypto::generate_master_key();
        let mut vault = Vault::new();
        add_secret(&mut vault, &mk, "with-action", Some(&["true"]), Some(1));
        add_secret(&mut vault, &mk, "no-action", None, None);
        add_secret(&mut vault, &mk, "empty-action", Some(&[]), Some(2));

        assert_eq!(ordered_ids(&vault), ["with-action"]);
    }

    #[test]
    fn test_execute_action_reports_outcome() {
        let ok = execute_action("s", &["true".to_string()], b"secret");
        assert!(ok.success);
        assert_eq!(ok.message, "Command succeeded: true");

        let failed = execute_action("s", &["false".to_string()], b"secret");
        assert!(!failed.success);
        assert_eq!(failed.message, "Command failed (exit 1): ");
    }

    #[test]
    fn test_execute_all_failure_continues() {
        let mk = crypto::generate_master_key();
        let mut vault = Vault::new();
        add_secret(
            &mut vault,
            &mk,
            "bad-cmd",
            Some(&["/nonexistent/binary"]),
            Some(1),
        );
        add_secret(&mut vault, &mk, "good-cmd", Some(&["true"]), Some(2));
        add_secret(&mut vault, &mk, "no-action", None, None);

        let summary = execute_all(&vault, &mk);

        assert_eq!(summary.results.len(), 2);
        assert_eq!(summary.skipped, 1);
        // First action (bad-cmd) fails
        assert_eq!(summary.results[0].secret_id, "bad-cmd");
        assert!(!summary.results[0].success);
        // Second action (good-cmd) still executes and succeeds
        assert_eq!(summary.results[1].secret_id, "good-cmd");
        assert!(summary.results[1].success);
    }

    #[test]
    fn test_execute_all_reports_decryption_failure() {
        let mk = crypto::generate_master_key();
        let mut vault = Vault::new();
        add_secret(&mut vault, &mk, "s1", Some(&["true"]), None);

        let summary = execute_all(&vault, &crypto::generate_master_key());

        assert_eq!(summary.results.len(), 1);
        assert!(!summary.results[0].success);
        assert!(
            summary.results[0]
                .message
                .starts_with("Failed to decrypt secret: "),
            "unexpected message: {}",
            summary.results[0].message
        );
    }
}
