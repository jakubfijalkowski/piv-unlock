use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, BufReader, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

use crate::piv::{PinPolicy, PivManager};
use crate::vault::Vault;

/// Print a data line to stdout.
pub fn output(msg: &str) {
    println!("{msg}");
}

/// Print a status message to stderr.
pub fn status(msg: &str) {
    eprintln!("{msg}");
}

/// Print a warning message to stderr with "WARNING: " prefix.
pub fn warn(msg: &str) {
    eprintln!("WARNING: {msg}");
}

/// Print a blank line to stderr.
pub fn blank_line() {
    eprintln!();
}

/// Initialize the logging backend.
pub fn init_logging(verbose: bool) {
    let env = env_logger::Env::default().default_filter_or(if verbose { "info" } else { "error" });
    env_logger::Builder::from_env(env)
        .format_timestamp(None)
        .init();
}

/// RAII guard that restores terminal echo on drop.
struct EchoGuard {
    fd: i32,
    old_termios: libc::termios,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.old_termios);
        }
    }
}

/// Read a line from stdin with echo disabled.
///
/// Prints `prompt` to stderr, disables terminal echo, reads one line,
/// restores echo, and prints a newline to stderr.
/// In pipe mode or if tcgetattr fails: reads normally without echo manipulation.
pub fn read_hidden(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } != 0;
    if !is_tty {
        let stdin = io::stdin();
        let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
        return Ok(Zeroizing::new(line.trim().to_string()));
    }

    unsafe {
        let mut old_termios = std::mem::MaybeUninit::zeroed().assume_init();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut old_termios) != 0 {
            // Fallback to regular read
            let stdin = io::stdin();
            let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
            eprintln!();
            return Ok(Zeroizing::new(line.trim().to_string()));
        }

        let mut new_termios = old_termios;
        new_termios.c_lflag &= !libc::ECHO;
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &new_termios);

        // EchoGuard ensures restoration even if read panics
        let _guard = EchoGuard {
            fd: libc::STDIN_FILENO,
            old_termios,
        };

        let stdin = io::stdin();
        let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
        eprintln!(); // newline after hidden input

        // Guard drops here, restoring echo
        Ok(Zeroizing::new(line.trim().to_string()))
    }
}

/// Prompt for a line of text input.
///
/// Prints `prompt` to stderr, reads one line from stdin.
/// Returns the trimmed line. If empty and `default` is provided, returns the default.
pub fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    let stdin = io::stdin();
    let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
    let trimmed = line.trim().to_string();

    if trimmed.is_empty()
        && let Some(d) = default
    {
        return Ok(d.to_string());
    }

    Ok(trimmed)
}

/// Ask a yes/no confirmation question.
///
/// The caller includes [Y/n] or [y/N] hint in the prompt string.
/// Returns true for "y"/"yes" (case-insensitive), false otherwise.
/// Empty input returns based on `default_yes`.
pub fn confirm(prompt: &str, default_yes: bool) -> Result<bool> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    let stdin = io::stdin();
    let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
    let trimmed = line.trim();

    if trimmed.is_empty() {
        return Ok(default_yes);
    }

    Ok(trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes"))
}

/// Ask for explicit "yes" confirmation for destructive operations.
///
/// Returns true only if the user types exactly "yes" (case-sensitive).
pub fn confirm_destructive(prompt: &str) -> Result<bool> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    let stdin = io::stdin();
    let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;

    Ok(line.trim() == "yes")
}

/// Present a numbered menu and get a selection.
///
/// If there is only one item, selects it automatically and prints
/// `auto_select_message` (or the item label if None) via `status()`.
///
/// Returns 0-based index of selected item.
pub fn select(
    items: &[String],
    prompt: &str,
    auto_select_message: Option<&str>,
) -> Result<usize> {
    anyhow::ensure!(!items.is_empty(), "No items to select from");

    if items.len() == 1 {
        let msg = auto_select_message.unwrap_or(&items[0]);
        status(msg);
        return Ok(0);
    }

    for (i, item) in items.iter().enumerate() {
        eprintln!("  [{}] {}", i + 1, item);
    }

    eprint!("{prompt} ");
    io::stderr().flush()?;

    let stdin = io::stdin();
    let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
    let choice: usize = line.trim().parse().context("Invalid selection")?;

    if choice < 1 || choice > items.len() {
        bail!("Selection out of range");
    }

    Ok(choice - 1)
}

// --- Pinentry types and functions (absorbed from pinentry.rs) ---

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
fn find_pinentry() -> Result<PathBuf, PinentryError> {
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
fn build_commands(request: &PinRequest) -> Vec<String> {
    let mut cmds = Vec::new();
    cmds.push(format!("SETTITLE {}", assuan_escape(&request.title)));
    cmds.push(format!("SETDESC {}", assuan_escape(&request.description)));
    cmds.push(format!("SETPROMPT {}", assuan_escape(&request.prompt)));
    if let Some(ref err) = request.error {
        cmds.push(format!("SETERROR {}", assuan_escape(err)));
    }
    cmds.push("GETPIN".to_string());
    cmds.push("BYE".to_string());
    cmds
}

/// Collect a PIN from the user via pinentry subprocess (raw Assuan protocol).
fn pinentry_get_pin(request: &PinRequest) -> Result<Zeroizing<String>, PinentryError> {
    let pinentry_path = find_pinentry()?;
    let commands = build_commands(request);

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

/// Collect a YubiKey PIN, trying pinentry first with stdin fallback.
///
/// 1. Attempts pinentry GUI. If successful, returns PIN.
/// 2. If user cancels pinentry, returns error (no fallback).
/// 3. If pinentry unavailable or protocol error, falls back to read_hidden().
pub fn collect_pin(request: &PinRequest) -> Result<Zeroizing<String>> {
    match pinentry_get_pin(request) {
        Ok(pin) => Ok(pin),
        Err(PinentryError::Cancelled) => Err(PinentryError::Cancelled.into()),
        Err(e) => {
            log::debug!("Pinentry unavailable ({e}), falling back to stdin");
            let pin = read_hidden(&request.prompt)?;
            if pin.is_empty() {
                bail!("No PIN provided.");
            }
            Ok(pin)
        }
    }
}

/// Collect a secret value from stdin.
///
/// TTY mode: hidden prompt with double-entry confirmation.
/// Pipe mode: read all bytes until EOF, trim trailing newline.
pub fn collect_secret_value() -> Result<Zeroizing<Vec<u8>>> {
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } != 0;

    if is_tty {
        let first = read_hidden("Enter secret value: ")?;
        let second = read_hidden("Confirm secret value: ")?;

        if *first != *second {
            bail!("Secret values do not match.");
        }

        Ok(Zeroizing::new(first.as_bytes().to_vec()))
    } else {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;

        if buf.last() == Some(&b'\n') {
            buf.pop();
        }

        if buf.is_empty() {
            bail!("No secret value provided.");
        }

        Ok(Zeroizing::new(buf))
    }
}

/// Collect a management key as hex input from stdin.
///
/// Prompts with read_hidden. Parses hex using PivManager::parse_mgm_key.
pub fn collect_mgm_key(algorithm: yubikey::MgmAlgorithmId) -> Result<yubikey::MgmKey> {
    let line = read_hidden("Enter management key (hex): ")?;
    let trimmed = line.trim();

    if trimmed.is_empty() {
        bail!("Management key is required. No default is used.");
    }

    PivManager::parse_mgm_key(trimmed, algorithm).context("Invalid management key")
}

/// Check if any enrolled connected device requires a PIN, and if so, collect it.
///
/// Returns None if no PIN needed (all connected enrolled devices have PIN policy Never).
pub fn collect_pin_if_needed(
    vault_path: &Path,
    piv: &PivManager,
) -> Result<Option<Zeroizing<String>>> {
    let vault = Vault::load_from(vault_path).context("Failed to load vault")?;
    let connected = piv
        .list_connected()
        .context("Failed to list connected YubiKeys")?;

    let needs_pin = vault.devices.iter().any(|enrolled| {
        connected.iter().any(|yk| {
            u32::from(yk.serial) == enrolled.serial
                && yk
                    .slot_info
                    .as_ref()
                    .is_none_or(|si| !matches!(si.pin_policy, PinPolicy::Never))
        })
    });

    if !needs_pin {
        return Ok(None);
    }

    let pin = collect_pin(&PinRequest {
        title: "YubiKey PIN".to_string(),
        description: "Enter the PIN for your YubiKey".to_string(),
        prompt: "PIN: ".to_string(),
        error: None,
    })?;

    Ok(Some(pin))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_output_functions_do_not_panic() {
        status("test status");
        warn("test warning");
        blank_line();
    }

    #[test]
    fn test_select_single_item() {
        let items = vec!["Only option".to_string()];
        let result = select(&items, "Select:", Some("Auto-selected"));
        assert_eq!(result.unwrap(), 0);
    }

    #[test]
    fn test_select_empty_items() {
        let items: Vec<String> = vec![];
        let result = select(&items, "Select:", None);
        assert!(result.is_err());
    }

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
        let cmds = build_commands(&request);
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
        let cmds = build_commands(&request);
        // SETTITLE, SETDESC, SETPROMPT, SETERROR, GETPIN, BYE = 6
        assert_eq!(cmds.len(), 6);
        assert_eq!(cmds[3], "SETERROR Wrong PIN, 2 attempts remaining");
        assert_eq!(cmds[4], "GETPIN");
        assert_eq!(cmds[5], "BYE");
    }

    #[test]
    fn test_assuan_protocol_with_special_chars() {
        let request = PinRequest {
            description: "100% secure\nNew line".to_string(),
            prompt: "PIN:".to_string(),
            title: "Test".to_string(),
            error: None,
        };
        let cmds = build_commands(&request);
        assert_eq!(cmds[1], "SETDESC 100%25 secure%0ANew line");
    }
}
