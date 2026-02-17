# User Interaction Subsystem Specification

## Overview

The user interaction (UI) subsystem centralizes all user-facing I/O in `piv-keyring-unlock` into a single module. It replaces scattered `eprint!`/`eprintln!`/`io::stdin()` calls across the CLI layer with a cohesive set of free functions that handle:

- **Output**: Status messages, warnings, and progress indicators to stderr
- **Input**: Line prompts, hidden input (echo-disabled), confirmations, and numbered menu selection
- **PIN collection**: Pinentry GUI with stdin fallback
- **Secret value collection**: TTY double-entry with confirmation or piped read-to-EOF
- **Management key collection**: Hidden hex input
- **Logging configuration**: `env_logger` setup that coexists cleanly with user-facing messages

The module eliminates duplicated TTY detection, duplicated termios echo-disable logic, duplicated `eprint!` + `flush()` patterns, and the proliferation of `_non_interactive` test variants across the codebase.

## Module Location

```
src/ui.rs
```

Top-level module alongside `pinentry.rs`, `notify.rs`, and `memory.rs`. The existing `pinentry.rs` module is absorbed into `ui.rs` (see [PIN Collection](#pin-collection)).

## Dependencies

No new crate dependencies. The module uses:

- `libc` (already in `Cargo.toml`) — `isatty`, `tcgetattr`, `tcsetattr`, `STDIN_FILENO`, `ECHO`, `TCSANOW`
- `zeroize` (already in `Cargo.toml`) — `Zeroizing<String>`, `Zeroizing<Vec<u8>>`
- `log` (already in `Cargo.toml`) — log macros used by other modules, configured here
- `env_logger` (already in `Cargo.toml`) — logging backend
- `which` (already in `Cargo.toml`) — pinentry binary lookup
- `anyhow` (already in `Cargo.toml`) — error propagation in high-level collection functions

## Design Principles

1. **Free functions, not a trait.** The module exposes standalone public functions. No `dyn UserInterface` or generics. This matches the project's straightforward single-binary architecture.

2. **TTY detection is internal.** Functions that behave differently in TTY vs pipe mode (e.g., `collect_secret_value`, `read_hidden`) detect the mode internally. Callers do not query TTY state — they call the function and it does the right thing.

3. **Stream discipline is strict.** All user-facing messages go to stderr. Only data output (secret values, table listings) goes to stdout. This is unchanged from the existing convention but now enforced by the module boundary.

4. **Sensitive data uses `Zeroizing`.** All functions that return secrets, PINs, or management keys return `Zeroizing<T>`. Terminal echo is always restored in all code paths (including errors and panics where practical).

5. **Pinentry is part of this module.** The `pinentry.rs` module is absorbed into `ui.rs` since PIN collection involves user interaction with a fallback chain (pinentry → hidden stdin prompt). The Assuan protocol implementation moves here.

## Logging Configuration

The `init_logging` function moves from `cli/mod.rs` into `ui.rs`. It configures `env_logger` to coexist cleanly with user-facing output.

```rust
/// Initialize the logging backend.
///
/// - Default (no flags): filter at `error` level — effectively silent since
///   the codebase uses `info!`/`warn!`/`debug!` but never `error!` for
///   routine messages. User-facing messages go through `ui::status` / `ui::warn`,
///   not through the log crate.
/// - With `--verbose` (`-v`): filter at `info` level. Log lines appear on
///   stderr interleaved with UI messages. They use env_logger's default
///   format (level + target + message), which visually distinguishes them
///   from the clean UI output.
/// - With `RUST_LOG` env var: overrides the above entirely for debugging.
pub fn init_logging(verbose: bool) {
    let env = env_logger::Env::default()
        .default_filter_or(if verbose { "info" } else { "error" });
    env_logger::Builder::from_env(env)
        .format_timestamp(None)
        .init();
}
```

The key insight: user-facing messages (`ui::status`, `ui::warn`) print clean undecorated text to stderr. Log messages (`log::info!`, `log::warn!`, `log::debug!`) use env_logger's format which includes the log level and module target. In default mode, log output is silent (filtered at `error`). With `-v`, both streams appear on stderr but are visually distinguishable — UI messages are clean text, log messages have the `INFO module::path` prefix from env_logger.

No `[LOG]` prefix or custom formatting is applied to log messages. They appear as env_logger formats them by default (minus timestamps, which are disabled).

## Output Functions

### `output`

Print a data line to stdout. Used for table listings, metadata display, and other structured output that may be piped.

```rust
/// Print a data line to stdout.
pub fn output(msg: &str);
```

Implementation: `println!("{msg}")`.

### `status`

Print a clean status/progress message to stderr. Used for operational feedback that the user should see in normal operation.

```rust
/// Print a status message to stderr.
///
/// Examples: "Decrypting master key...", "Vault created at /path/to/vault.json"
pub fn status(msg: &str);
```

Implementation: `eprintln!("{msg}")`. The function exists to make the intent explicit and to provide a single grep-able call site for all user-facing status output.

### `warn`

Print a warning message to stderr. Visually distinguished from status by a `WARNING:` prefix.

```rust
/// Print a warning message to stderr.
///
/// Prefix: "WARNING: "
/// Example output: "WARNING: Device 'Backup' (serial 87654321) is not connected."
pub fn warn(msg: &str);
```

Implementation: `eprintln!("WARNING: {msg}")`.

Note: This is distinct from `log::warn!()`. `ui::warn` is for user-facing warnings that should always be visible. `log::warn!()` is for developer-facing diagnostics that only appear with `-v`.

### `blank_line`

Print an empty line to stderr. Used for visual separation between output sections.

```rust
/// Print a blank line to stderr.
pub fn blank_line();
```

Implementation: `eprintln!()`.

## Input Functions

All input functions read from stdin. In pipe mode (stdin is not a TTY), prompts are still printed to stderr so the calling script sees them in logs, but no echo-disable or confirmation logic applies.

### `prompt_line`

Prompt the user and read a single line from stdin. For non-sensitive input like device names and descriptions.

```rust
/// Prompt for a line of text input.
///
/// Prints `prompt` to stderr (with flush), reads one line from stdin.
/// Returns the trimmed line. If the line is empty and `default` is provided,
/// returns the default.
///
/// In pipe mode: reads a line from stdin without any prompt behavior change.
pub fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String>;
```

The prompt string should include any default hint, e.g., `"Enter a name for this device [YubiKey 12345678]: "`. The function does not add brackets or formatting — the caller controls the full prompt text.

### `read_hidden`

Read a line from stdin with terminal echo disabled. For sensitive input that must not be displayed on screen.

```rust
/// Read a line from stdin with echo disabled.
///
/// Prints `prompt` to stderr (with flush), disables terminal echo,
/// reads one line, restores echo, and prints a newline to stderr
/// (to move past the hidden input line).
///
/// Returns the trimmed line wrapped in `Zeroizing`.
///
/// In pipe mode (stdin is not a TTY): reads normally without echo manipulation.
/// The prompt is still printed to stderr.
///
/// If `tcgetattr` fails (e.g., not a real terminal), falls back to normal read.
pub fn read_hidden(prompt: &str) -> Result<Zeroizing<String>>;
```

This replaces both `read_secret_line()` in `cli/secret.rs` and `read_line_hidden()` in `cli/device.rs`. The termios manipulation logic exists in exactly one place.

**Echo restoration safety:** The function saves the original termios state before disabling echo, and restores it in all code paths. If `stdin.lock().lines().next()` returns an error, echo is still restored before the error propagates. The `Drop` guard pattern is used:

```rust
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
```

### `confirm`

Ask a yes/no confirmation question.

```rust
/// Ask a yes/no confirmation question.
///
/// Prints `prompt` to stderr (with flush), reads one line from stdin.
///
/// If `default_yes` is true, the prompt convention is `[Y/n]` and empty
/// input means yes. If false, the convention is `[y/N]` and empty input
/// means no.
///
/// The caller includes the `[Y/n]` or `[y/N]` hint in the prompt string.
///
/// Returns `true` for yes, `false` for no.
///
/// In pipe mode: always returns the default (empty stdin line = default).
pub fn confirm(prompt: &str, default_yes: bool) -> Result<bool>;
```

Accepts `y`, `yes` (case-insensitive) as affirmative. Everything else (including empty with `default_yes=false`) is negative.

### `confirm_destructive`

Confirmation for dangerous operations that requires typing `yes` in full.

```rust
/// Ask for explicit "yes" confirmation for destructive operations.
///
/// Prints `prompt` to stderr (with flush), reads one line from stdin.
/// Returns `true` only if the user types exactly "yes" (case-sensitive).
/// Any other input (including "y", "Y", empty) returns `false`.
pub fn confirm_destructive(prompt: &str) -> Result<bool>;
```

Used for: removing the last enrolled device. The intent is to prevent accidental confirmation.

### `select`

Present a numbered menu and get the user's selection.

```rust
/// Present a numbered menu and get a selection.
///
/// Prints each item as `"  [N] {label}"` to stderr, then prompts for
/// selection. Returns the 0-based index of the selected item.
///
/// If there is only one item, selects it automatically without prompting
/// and prints a status message instead (e.g., "Found YubiKey with serial 12345678").
///
/// `items`: Slice of display labels for each option.
/// `prompt`: The selection prompt (e.g., "Select a device").
/// `auto_select_message`: Message to print when auto-selecting a single item
///   (e.g., "Found YubiKey with serial 12345678"). If None, the item label is used.
///
/// Returns error if input is out of range or not a valid number.
pub fn select(
    items: &[String],
    prompt: &str,
    auto_select_message: Option<&str>,
) -> Result<usize>;
```

## PIN Collection

The `pinentry.rs` module is absorbed into `ui.rs`. All PIN collection logic lives here, including the Assuan protocol implementation and the fallback chain.

### `collect_pin`

```rust
/// Collect a YubiKey PIN, trying pinentry first with stdin fallback.
///
/// 1. Attempts to launch a pinentry GUI program (see pinentry selection order below).
/// 2. If pinentry succeeds, returns the PIN from the GUI dialog.
/// 3. If the user cancels the pinentry dialog, returns an error (not a fallback).
/// 4. If pinentry is not available (binary not found, launch failure),
///    falls back to `read_hidden("YubiKey PIN: ")`.
///
/// The fallback is logged at `debug` level: "Pinentry unavailable, falling back to stdin".
pub fn collect_pin(request: &PinRequest) -> Result<Zeroizing<String>>;
```

### `PinRequest`

```rust
/// Request parameters for a pinentry dialog.
pub struct PinRequest {
    /// Main description text shown to the user (e.g., "Enter the PIN for your YubiKey")
    pub description: String,
    /// Short prompt label (e.g., "PIN:")
    pub prompt: String,
    /// Window title (e.g., "YubiKey PIN")
    pub title: String,
    /// Optional error message (e.g., "Wrong PIN, 2 attempts remaining")
    pub error: Option<String>,
}
```

### `PinentryError`

```rust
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
```

### Pinentry Selection Order

Unchanged from the existing implementation:

1. `$PINENTRY_PROGRAM` environment variable
2. `pinentry-gnome3`
3. `pinentry-gtk-2`
4. `pinentry-qt`
5. `pinentry-curses`
6. `pinentry`

### Assuan Protocol

The Assuan protocol implementation (send commands, read OK/ERR/D responses, handle percent-encoding) moves from `pinentry.rs` into `ui.rs` as private implementation detail. The public API is only `collect_pin` and `PinRequest`/`PinentryError`.

### Fallback Behavior

- **Pinentry not found**: Falls back to `read_hidden`. This is logged at `debug` level.
- **User cancels pinentry dialog**: Returns `PinentryError::Cancelled`. No fallback — cancellation is an explicit user action.
- **Pinentry protocol error**: Falls back to `read_hidden`. Logged at `debug` level.
- **Pinentry I/O error**: Falls back to `read_hidden`. Logged at `debug` level.

## Secret Value Collection

```rust
/// Collect a secret value from stdin.
///
/// **TTY mode (interactive):**
/// - Prompts with `read_hidden("Enter secret value: ")`
/// - Prompts again with `read_hidden("Confirm secret value: ")`
/// - If the two inputs don't match, returns an error
/// - Returns the value as bytes
///
/// **Pipe mode (non-interactive):**
/// - Reads all bytes from stdin until EOF
/// - Trims a single trailing newline if present
/// - No prompt, no confirmation
/// - Returns error if input is empty
///
/// Returns `Zeroizing<Vec<u8>>` — the caller is responsible for encrypting
/// the value and letting the `Zeroizing` wrapper clean up.
pub fn collect_secret_value() -> Result<Zeroizing<Vec<u8>>>;
```

This replaces `collect_secret_value()` in `cli/secret.rs` and `read_secret_line()` (which it called internally).

## Management Key Collection

```rust
/// Collect a management key as hex input from stdin.
///
/// Prompts with `read_hidden("Enter management key (hex): ")`.
/// Parses the hex string using `PivManager::parse_mgm_key` with the
/// given algorithm.
///
/// Returns error if:
/// - Input is empty ("Management key is required. No default is used.")
/// - Hex is invalid or wrong length for the algorithm
///
/// The `algorithm` parameter comes from the `--mgm-algorithm` CLI flag
/// and determines the expected key length.
pub fn collect_mgm_key(algorithm: yubikey::MgmAlgorithmId) -> Result<yubikey::MgmKey>;
```

This replaces `collect_mgm_key()` in `cli/device.rs`.

## PIN-if-Needed Collection

```rust
/// Check if any enrolled connected device requires a PIN, and if so, collect it.
///
/// Inspects enrolled devices in the vault against connected YubiKeys.
/// If any has a PIN policy other than `Never`, invokes `collect_pin`
/// (pinentry with stdin fallback).
///
/// Returns `None` if no PIN is needed (all connected enrolled devices
/// have PIN policy `Never`).
pub fn collect_pin_if_needed(
    vault_path: &Path,
    piv: &PivManager,
) -> Result<Option<Zeroizing<String>>>;
```

This replaces `collect_pin_if_needed()` in `cli/device.rs`. It uses `collect_pin` internally instead of duplicating the pinentry/fallback logic.

## Data Output Convention

Data output to stdout is routed through `ui::output()` for table listings and metadata display. Raw secret bytes (`secret get`) are written directly via `io::stdout().write_all()` in the CLI command handler, since they are not line-oriented text.

- **Secret values** (`secret get`): Raw bytes written to stdout via `io::stdout().write_all()`
- **Table listings** (`device list`, `secret list`): Formatted via `ui::output()` in the command handler
- **Metadata display** (`secret show`): Formatted via `ui::output()` in the command handler

## Security Considerations

### Sensitive Data Handling

- All functions returning sensitive data use `Zeroizing<T>` wrappers
- `read_hidden` returns `Zeroizing<String>`
- `collect_secret_value` returns `Zeroizing<Vec<u8>>`
- `collect_pin` returns `Zeroizing<String>`
- Terminal echo is restored via a `Drop` guard, ensuring cleanup even on panics
- Secret values, PINs, and management keys are never logged at any level
- The `status` and `warn` functions must never be called with sensitive data

### Pinentry Subprocess

- Pinentry subprocess stderr is redirected to null (prevents leaking error messages)
- Pinentry subprocess stdin/stdout are piped (Assuan protocol)
- The PIN received from pinentry is stored in `Zeroizing<String>`
- Pinentry binary is located via `which` crate (PATH search), not hardcoded paths

### TTY State

- Termios state is saved and restored via RAII guard
- If the process is killed with SIGKILL during hidden input, the terminal may remain in no-echo mode. This is an inherent limitation of all terminal programs that disable echo. Users can run `stty echo` or `reset` to recover.

## Error Handling

The module uses `anyhow::Result` for all public functions. Low-level errors (I/O, pinentry protocol) are wrapped with context:

- I/O errors from stdin/stderr propagate as-is
- Pinentry errors are either handled (fallback to stdin) or returned (user cancellation)
- Termios failures trigger silent fallback to normal reads (not an error)
- Validation errors (empty input, mismatched confirmation) use `anyhow::bail!`

`PinentryError` is the only custom error type in the module. It is public so callers can match on `Cancelled` specifically (used in `collect_pin_if_needed` to distinguish cancellation from fallback).

## Migration Summary

The following existing code is replaced by `ui.rs` functions:

| Current Location | Current Code | Replacement |
|---|---|---|
| `cli/mod.rs:199-204` | `init_logging()` | `ui::init_logging()` |
| `cli/secret.rs:29-58` | `collect_secret_value()` | `ui::collect_secret_value()` |
| `cli/secret.rs:61-89` | `read_secret_line()` | (absorbed into `ui::read_hidden`) |
| `cli/device.rs:18-67` | `collect_pin_if_needed()` | `ui::collect_pin_if_needed()` |
| `cli/device.rs:78-100` | `collect_mgm_key()` | `ui::collect_mgm_key()` |
| `cli/device.rs:102-128` | `read_line_hidden()` | (absorbed into `ui::read_hidden`) |
| `pinentry.rs` (entire file) | Pinentry Assuan protocol | `ui.rs` (private functions, public `collect_pin`) |
| `cli/init.rs:55-66` | Device selection prompt | `ui::select()` |
| `cli/init.rs:89-102` | Device name prompt | `ui::prompt_line()` |
| `cli/device.rs:314-327` | Device name prompt | `ui::prompt_line()` |
| `cli/device.rs:393-409` | Removal confirmations | `ui::confirm_destructive()` / `ui::confirm()` |
| `cli/secret.rs:123-133` | Description prompt | `ui::prompt_line()` |
| `cli/secret.rs:349-356` | Removal confirmation | `ui::confirm()` |
| All `eprintln!(...)` status messages | Raw eprintln | `ui::status()` |
| All `eprintln!("WARNING: ...")` | Raw eprintln with prefix | `ui::warn()` |

After migration, the CLI command files (`init.rs`, `device.rs`, `secret.rs`, `unlock.rs`, `rotate.rs`) contain only command logic and call `ui::*` functions for all user interaction. The `pinentry.rs` file is removed.

## Public API Summary

```rust
// === Logging ===
pub fn init_logging(verbose: bool);

// === Output (stdout) ===
pub fn output(msg: &str);

// === Output (stderr) ===
pub fn status(msg: &str);
pub fn warn(msg: &str);
pub fn blank_line();

// === Input ===
pub fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String>;
pub fn read_hidden(prompt: &str) -> Result<Zeroizing<String>>;
pub fn confirm(prompt: &str, default_yes: bool) -> Result<bool>;
pub fn confirm_destructive(prompt: &str) -> Result<bool>;
pub fn select(items: &[String], prompt: &str, auto_select_message: Option<&str>) -> Result<usize>;

// === PIN Collection ===
pub struct PinRequest { ... }
pub fn collect_pin(request: &PinRequest) -> Result<Zeroizing<String>>;

// === Credential Collection ===
pub fn collect_pin_if_needed(vault_path: &Path, piv: &PivManager) -> Result<Option<Zeroizing<String>>>;
pub fn collect_secret_value() -> Result<Zeroizing<Vec<u8>>>;
pub fn collect_mgm_key(algorithm: yubikey::MgmAlgorithmId) -> Result<yubikey::MgmKey>;

// === Error Types ===
pub enum PinentryError { NotFound, Cancelled, Protocol(String), Io(std::io::Error) }
```

## Cross-References

- **CLI Specification** (`cli.md`): The logging section and output convention section are superseded by this spec. The CLI spec's `init_logging` reference should point here.
- **Secret Management Specification** (`secret-management.md`): The "Secret Value Input", "Management Key Input", and "PIN Entry via Pinentry" sections describe the user-facing behavior. This spec describes the implementation module that provides that behavior.
- **PIV Management Specification** (`piv-management.md`): The management key collection and PIN policy sections reference collection mechanisms now owned by this module.
