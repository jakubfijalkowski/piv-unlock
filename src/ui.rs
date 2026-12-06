//! All user interaction: console output, prompts, and PIN/secret collection.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "this module is the single place that writes to the console"
)]

use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, BufReader, IsTerminal as _, Read as _, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

use crate::piv::{PinPolicy, PivManager};
use crate::vault::Vault;

/// Print a data line to stdout.
pub fn output(msg: &str) {
    println!("{msg}");
}

/// Write raw bytes and a newline to stdout (keeps binary data intact for piping).
pub fn output_bytes(data: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(data)?;
    stdout.write_all(b"\n")
}

/// Print a status message to stderr.
pub fn status(msg: &str) {
    eprintln!("{msg}");
}

/// Print a warning message to stderr with "WARNING: " prefix.
pub fn warn(msg: &str) {
    eprintln!("WARNING: {msg}");
}

/// Print a fatal error message to stderr with "Error: " prefix.
pub fn error(msg: &str) {
    eprintln!("Error: {msg}");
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

/// Print `prompt` to stderr without a trailing newline.
fn prompt(prompt: &str) -> io::Result<()> {
    eprint!("{prompt}");
    io::stderr().flush()
}

/// Read one line from stdin without its line ending; empty at end of input.
fn read_line() -> io::Result<Zeroizing<String>> {
    let line = io::stdin().lock().lines().next().transpose()?;
    Ok(Zeroizing::new(line.unwrap_or_default()))
}

/// Read one line from stdin, trimmed, keeping every copy zeroizing.
fn read_trimmed_line() -> io::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(read_line()?.trim().to_owned()))
}

/// RAII guard that restores terminal echo on drop.
struct EchoGuard {
    fd: i32,
    old_termios: libc::termios,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        // SAFETY: `old_termios` was filled in by a successful `tcgetattr` on `fd`.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.old_termios);
        }
    }
}

/// Read a line from stdin with echo disabled.
///
/// Prints `prompt` to stderr, disables terminal echo, reads one line,
/// restores echo, and prints a newline to stderr.
/// In pipe mode or if tcgetattr fails: reads normally without echo manipulation.
pub fn read_hidden(prompt_text: &str) -> Result<Zeroizing<String>> {
    prompt(prompt_text)?;

    if !io::stdin().is_terminal() {
        return Ok(read_trimmed_line()?);
    }

    let fd = libc::STDIN_FILENO;
    // SAFETY: `termios` is a plain C struct for which all-zero bytes are a valid value.
    let mut old_termios: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `old_termios` is a valid, writable `termios`.
    if unsafe { libc::tcgetattr(fd, &raw mut old_termios) } != 0 {
        // Fallback to regular read
        let line = read_trimmed_line()?;
        eprintln!();
        return Ok(line);
    }

    let mut new_termios = old_termios;
    new_termios.c_lflag &= !libc::ECHO;
    // SAFETY: `fd` is open and `new_termios` is a valid `termios`.
    unsafe {
        libc::tcsetattr(fd, libc::TCSANOW, &raw const new_termios);
    }

    // EchoGuard restores echo even if the read fails or panics
    let _guard = EchoGuard { fd, old_termios };

    let line = read_trimmed_line()?;
    eprintln!(); // newline after hidden input
    Ok(line)
}

/// Prompt for a line of text input.
///
/// Prints `prompt` to stderr, reads one line from stdin.
/// Returns the trimmed line. If empty and `default` is provided, returns the default.
pub fn prompt_line(prompt_text: &str, default: Option<&str>) -> Result<String> {
    prompt(prompt_text)?;

    let line = read_line()?;
    let trimmed = line.trim();

    if trimmed.is_empty()
        && let Some(d) = default
    {
        return Ok(d.to_owned());
    }

    Ok(trimmed.to_owned())
}

/// Ask a yes/no confirmation question.
///
/// The caller includes [Y/n] or [y/N] hint in the prompt string.
/// Returns true for "y"/"yes" (case-insensitive), false otherwise.
/// Empty input returns based on `default_yes`.
pub fn confirm(prompt_text: &str, default_yes: bool) -> Result<bool> {
    prompt(prompt_text)?;

    let line = read_line()?;
    let trimmed = line.trim();

    if trimmed.is_empty() {
        return Ok(default_yes);
    }

    Ok(trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes"))
}

/// Ask for explicit "yes" confirmation for destructive operations.
///
/// Returns true only if the user types exactly "yes" (case-sensitive).
pub fn confirm_destructive(prompt_text: &str) -> Result<bool> {
    prompt(prompt_text)?;
    Ok(read_line()?.trim() == "yes")
}

/// Present a numbered menu and get a selection.
///
/// If there is only one item, selects it automatically and prints
/// `auto_select_message` (or the item label if None) via `status()`.
///
/// Returns 0-based index of selected item.
pub fn select(
    items: &[String],
    prompt_text: &str,
    auto_select_message: Option<&str>,
) -> Result<usize> {
    anyhow::ensure!(!items.is_empty(), "No items to select from");

    if let [only] = items {
        status(auto_select_message.unwrap_or(only.as_str()));
        return Ok(0);
    }

    for (i, item) in items.iter().enumerate() {
        eprintln!("  [{}] {item}", i + 1);
    }

    prompt(&format!("{prompt_text} "))?;

    let choice: usize = read_line()?.trim().parse().context("Invalid selection")?;
    if !(1..=items.len()).contains(&choice) {
        bail!("Selection out of range");
    }

    Ok(choice - 1)
}

// --- Pinentry (raw Assuan protocol) ---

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
    Io(#[from] io::Error),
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

    PINENTRY_CANDIDATES
        .iter()
        .find_map(|candidate| which::which(candidate).ok())
        .ok_or(PinentryError::NotFound)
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
    let mut cmds = vec![
        format!("SETTITLE {}", assuan_escape(&request.title)),
        format!("SETDESC {}", assuan_escape(&request.description)),
        format!("SETPROMPT {}", assuan_escape(&request.prompt)),
    ];
    if let Some(err) = &request.error {
        cmds.push(format!("SETERROR {}", assuan_escape(err)));
    }
    cmds.push("GETPIN".to_owned());
    cmds.push("BYE".to_owned());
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

    // The buffer holds the PIN after GETPIN, so it is zeroized on drop
    let mut line = Zeroizing::new(String::new());

    // Read initial greeting (OK line)
    reader.read_line(&mut line)?;
    if !line.starts_with("OK") {
        return Err(PinentryError::Protocol(format!(
            "Expected OK greeting, got: {}",
            line.as_str()
        )));
    }

    let mut result = None;

    for cmd in &commands {
        writeln!(stdin, "{cmd}")?;
        stdin.flush()?;

        line.clear();
        reader.read_line(&mut line)?;

        match cmd.as_str() {
            "GETPIN" => {
                if let Some(value) = line.strip_prefix("D ") {
                    result = Some(Zeroizing::new(value.trim_end().to_owned()));
                    // Read the trailing OK
                    line.clear();
                    reader.read_line(&mut line)?;
                } else if line.starts_with("OK") {
                    result = Some(Zeroizing::new(String::new()));
                } else if line.contains("cancel") {
                    return Err(PinentryError::Cancelled);
                } else {
                    return Err(PinentryError::Protocol(format!(
                        "Unexpected GETPIN response: {}",
                        line.as_str()
                    )));
                }
            }
            // BYE response is OK or ignored
            "BYE" => {}
            _ if !line.starts_with("OK") => {
                return Err(PinentryError::Protocol(format!(
                    "Command {cmd:?} failed: {}",
                    line.as_str()
                )));
            }
            _ => {}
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
/// 3. If pinentry unavailable or protocol error, falls back to `read_hidden()`.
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
    if io::stdin().is_terminal() {
        let first = read_hidden("Enter secret value: ")?;
        let second = read_hidden("Confirm secret value: ")?;

        if *first != *second {
            bail!("Secret values do not match.");
        }

        Ok(Zeroizing::new(first.as_bytes().to_vec()))
    } else {
        let mut buf = Zeroizing::new(Vec::new());
        io::stdin().read_to_end(&mut buf)?;

        if buf.last() == Some(&b'\n') {
            buf.pop();
        }

        if buf.is_empty() {
            bail!("No secret value provided.");
        }

        Ok(buf)
    }
}

/// Collect a management key as hex input from stdin.
///
/// Prompts with `read_hidden`. Parses hex using `PivManager::parse_mgm_key`.
pub fn collect_mgm_key(algorithm: yubikey::MgmAlgorithmId) -> Result<yubikey::MgmKey> {
    let line = read_hidden("Enter management key (hex): ")?;

    if line.is_empty() {
        bail!("Management key is required. No default is used.");
    }

    PivManager::parse_mgm_key(&line, algorithm).context("Invalid management key")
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
        title: "YubiKey PIN".to_owned(),
        description: "Enter the PIN for your YubiKey".to_owned(),
        prompt: "PIN: ".to_owned(),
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
        assert_eq!(
            cmds,
            [
                "SETTITLE YubiKey Auth",
                "SETDESC Enter your PIN",
                "SETPROMPT PIN:",
                "GETPIN",
                "BYE"
            ]
        );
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
