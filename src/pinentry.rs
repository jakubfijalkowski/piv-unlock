use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// Errors from pinentry operations
#[derive(Debug, thiserror::Error)]
pub enum PinentryError {
    #[error("No pinentry binary found")]
    NotFound,
    #[error("User cancelled the PIN entry")]
    Cancelled,
    #[error("Pinentry protocol error: {0}")]
    Protocol(String),
    #[error("I/O error communicating with pinentry: {0}")]
    Io(#[from] std::io::Error),
}

/// Request parameters for a pinentry dialog
pub struct PinRequest {
    /// Main description text shown to the user
    pub description: String,
    /// Short prompt label (e.g. "PIN:")
    pub prompt: String,
    /// Window title
    pub title: String,
    /// Optional error message (e.g. "Wrong PIN, 2 attempts remaining")
    pub error: Option<String>,
}

/// Search order for pinentry binaries
const PINENTRY_CANDIDATES: &[&str] = &[
    "pinentry-gnome3",
    "pinentry-gtk-2",
    "pinentry-qt",
    "pinentry-curses",
    "pinentry",
];

/// Find the best available pinentry binary.
///
/// Checks `$PINENTRY_PROGRAM` first, then searches for common pinentry
/// variants in `$PATH`.
pub fn find_pinentry() -> Result<PathBuf, PinentryError> {
    // Check $PINENTRY_PROGRAM first
    if let Ok(prog) = std::env::var("PINENTRY_PROGRAM") {
        let path = PathBuf::from(&prog);
        if path.exists() {
            return Ok(path);
        }
        // Also try which in case it's just a name
        if let Ok(found) = which::which(&prog) {
            return Ok(found);
        }
    }

    // Search for known pinentry binaries
    for candidate in PINENTRY_CANDIDATES {
        if let Ok(path) = which::which(candidate) {
            return Ok(path);
        }
    }

    Err(PinentryError::NotFound)
}

/// Escape a string for the assuan protocol.
///
/// The assuan protocol requires percent-encoding of newlines and percent signs.
fn assuan_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(ch),
        }
    }
    out
}

/// Build the assuan command sequence for a pinentry session.
fn build_commands(request: &PinRequest, confirm: bool) -> Vec<String> {
    let mut cmds = Vec::new();
    cmds.push(format!("SETTITLE {}", assuan_escape(&request.title)));
    cmds.push(format!("SETDESC {}", assuan_escape(&request.description)));
    cmds.push(format!("SETPROMPT {}", assuan_escape(&request.prompt)));
    if let Some(ref err) = request.error {
        cmds.push(format!("SETERROR {}", assuan_escape(err)));
    }
    if confirm {
        cmds.push("SETREPEAT".to_string());
    }
    cmds.push("GETPIN".to_string());
    cmds.push("BYE".to_string());
    cmds
}

/// Collect a PIN from the user via pinentry.
pub fn get_pin(request: &PinRequest) -> Result<Zeroizing<String>, PinentryError> {
    run_pinentry(request, false)
}

/// Collect a secret from the user via pinentry, optionally with confirmation.
#[allow(dead_code)]
pub fn get_secret(request: &PinRequest, confirm: bool) -> Result<Zeroizing<String>, PinentryError> {
    run_pinentry(request, confirm)
}

/// Run a pinentry session and return the collected value.
fn run_pinentry(request: &PinRequest, confirm: bool) -> Result<Zeroizing<String>, PinentryError> {
    let pinentry_path = find_pinentry()?;
    let commands = build_commands(request, confirm);

    let mut child = Command::new(&pinentry_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;

    let stdin = child
        .stdin
        .as_mut()
        .ok_or_else(|| PinentryError::Protocol("Failed to open stdin to pinentry".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| PinentryError::Protocol("Failed to open stdout from pinentry".into()))?;
    let mut reader = BufReader::new(stdout);

    // Read initial greeting (OK line)
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if !line.starts_with("OK") {
        return Err(PinentryError::Protocol(format!(
            "Expected OK greeting, got: {line}"
        )));
    }

    let mut result = None;

    for cmd in &commands {
        // Send command
        writeln!(stdin, "{cmd}")?;
        stdin.flush()?;

        // Read response
        line.clear();
        reader.read_line(&mut line)?;

        if cmd == "GETPIN" {
            // GETPIN can return:
            // - "D <value>\n" followed by "OK\n"
            // - "ERR 83886179 Operation cancelled\n" (user cancelled)
            // - "OK\n" (empty PIN)
            if line.starts_with("D ") {
                let value = line[2..].trim_end().to_string();
                result = Some(Zeroizing::new(value));
                // Read the trailing OK
                line.clear();
                reader.read_line(&mut line)?;
            } else if line.starts_with("OK") {
                result = Some(Zeroizing::new(String::new()));
            } else if line.contains("cancelled") || line.contains("cancel") {
                return Err(PinentryError::Cancelled);
            } else {
                return Err(PinentryError::Protocol(format!(
                    "Unexpected GETPIN response: {line}"
                )));
            }
        } else if cmd == "BYE" {
            // BYE response is OK or ignored
        } else if !line.starts_with("OK") {
            return Err(PinentryError::Protocol(format!(
                "Command {cmd:?} failed: {line}"
            )));
        }
    }

    // Wait for process to exit
    let _ = child.wait();

    result.ok_or_else(|| PinentryError::Protocol("No PIN received".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pinentry_discovery() {
        // In our dev container, pinentry should be available
        match find_pinentry() {
            Ok(path) => {
                assert!(path.exists(), "Discovered pinentry should exist: {path:?}");
            }
            Err(PinentryError::NotFound) => {
                // Acceptable if running in an environment without pinentry
            }
            Err(e) => panic!("Unexpected error: {e}"),
        }
    }

    #[test]
    fn test_assuan_escape() {
        assert_eq!(assuan_escape("hello"), "hello");
        assert_eq!(assuan_escape("100%"), "100%25");
        assert_eq!(assuan_escape("line1\nline2"), "line1%0Aline2");
        assert_eq!(assuan_escape("cr\rhere"), "cr%0Dhere");
        assert_eq!(assuan_escape("a%b\nc\r"), "a%25b%0Ac%0D");
    }

    #[test]
    fn test_assuan_protocol_formatting() {
        let request = PinRequest {
            description: "Enter your PIN".to_string(),
            prompt: "PIN:".to_string(),
            title: "YubiKey Auth".to_string(),
            error: None,
        };
        let cmds = build_commands(&request, false);
        // SETTITLE, SETDESC, SETPROMPT, GETPIN, BYE = 5
        assert_eq!(cmds.len(), 5);
        assert_eq!(cmds[0], "SETTITLE YubiKey Auth");
        assert_eq!(cmds[1], "SETDESC Enter your PIN");
        assert_eq!(cmds[2], "SETPROMPT PIN:");
        assert_eq!(cmds[3], "GETPIN");
        assert_eq!(cmds[4], "BYE");
    }

    #[test]
    fn test_pin_request_with_error() {
        let request = PinRequest {
            description: "Enter your PIN".to_string(),
            prompt: "PIN:".to_string(),
            title: "YubiKey Auth".to_string(),
            error: Some("Wrong PIN, 2 attempts remaining".to_string()),
        };
        let cmds = build_commands(&request, false);
        // SETTITLE, SETDESC, SETPROMPT, SETERROR, GETPIN, BYE = 6
        assert_eq!(cmds.len(), 6);
        assert_eq!(cmds[3], "SETERROR Wrong PIN, 2 attempts remaining");
        assert_eq!(cmds[4], "GETPIN");
        assert_eq!(cmds[5], "BYE");
    }

    #[test]
    fn test_assuan_protocol_with_confirm() {
        let request = PinRequest {
            description: "Enter new secret".to_string(),
            prompt: "Secret:".to_string(),
            title: "New Secret".to_string(),
            error: None,
        };
        let cmds = build_commands(&request, true);
        // SETTITLE, SETDESC, SETPROMPT, SETREPEAT, GETPIN, BYE = 6
        assert_eq!(cmds.len(), 6);
        assert_eq!(cmds[3], "SETREPEAT");
        assert_eq!(cmds[4], "GETPIN");
    }

    #[test]
    fn test_assuan_protocol_with_special_chars() {
        let request = PinRequest {
            description: "100% secure\nNew line".to_string(),
            prompt: "PIN:".to_string(),
            title: "Test".to_string(),
            error: None,
        };
        let cmds = build_commands(&request, false);
        assert_eq!(cmds[1], "SETDESC 100%25 secure%0ANew line");
    }
}
