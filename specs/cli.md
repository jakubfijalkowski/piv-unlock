# CLI Specification

## Overview

This specification describes the CLI layer of `piv-keyring-unlock` — argument parsing, error presentation, logging, and the top-level error handling strategy.

## Dependencies

```toml
[dependencies]
clap = { version = "4", features = ["derive"] }
anyhow = "1"
log = "0.4"
env_logger = "0.11"
```

## Error Handling Strategy

Each module defines its own strongly-typed error enum (see individual specs):

| Module | Error Type |
|--------|-----------|
| `crypto` | `CryptoError` |
| `piv` | `PivError` |
| `vault` | `VaultError` |
| `pinentry` | `PinentryError` |
| `notify` | `NotifyError` |
| `action` | `ActionError` |

At the CLI layer, `anyhow::Error` is used as the unified error type. Module errors are converted via `?` with contextual messages using `anyhow::Context`:

```rust
use anyhow::{Context, Result};

fn main() -> Result<()> {
    // Module errors are automatically converted to anyhow::Error
    let vault = Vault::load()
        .context("failed to load vault")?;

    let master_key = decrypt_master_key(&vault, &piv)
        .context("failed to decrypt master key")?;

    // ...
    Ok(())
}
```

This approach:
- Keeps module-level errors strongly typed and testable
- Provides human-readable error chains at the CLI layer
- Avoids a monolithic top-level Error enum that couples all modules

## Logging

Logging uses the `log` crate facade with `env_logger` as the backend.

**Default behavior (no flags):** Only errors are printed to stderr. No log output.

**`--verbose` / `-v` flag:** Enables `info`-level logging to stderr. Shows operational progress (e.g., "Decrypting master key...", "Executing action...").

**`RUST_LOG` environment variable:** For debugging, overrides the log level entirely. Example: `RUST_LOG=debug piv-keyring-unlock unlock`.

```rust
fn init_logging(verbose: bool) {
    let mut builder = env_logger::Builder::from_default_env();
    if verbose {
        builder.filter_level(log::LevelFilter::Info);
    }
    // RUST_LOG takes precedence if set
    builder.init();
}
```

## Global CLI Options

These flags are available on all subcommands:

| Flag | Short | Description |
|------|-------|-------------|
| `--verbose` | `-v` | Enable info-level logging to stderr |
| `--vault-path <PATH>` | | Override vault file location (default: `~/.local/share/piv-keyring-unlock/vault.json`) |
| `--touch-timeout <SECS>` | | Override touch timeout in seconds (default: 15) |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error (vault not found, crypto failure, etc.) |
| 2 | CLI usage error (bad arguments, missing subcommand) |

## Output Convention

- Normal output goes to **stdout** (secret values, list output, status)
- Progress messages and logging go to **stderr** (via `log` crate)
- Error messages go to **stderr** (via `anyhow` display)
- Secrets are never logged, even at `trace` level
