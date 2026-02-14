use std::io::Write;
use std::process::{Command, Stdio};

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
