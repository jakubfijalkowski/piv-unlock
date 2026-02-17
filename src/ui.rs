use anyhow::{Context, Result, bail};
use std::io::{self, BufRead, Write};
use zeroize::Zeroizing;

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

    if trimmed.is_empty() {
        if let Some(d) = default {
            return Ok(d.to_string());
        }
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
}
