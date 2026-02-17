# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Environment

All development happens inside a sandboxed podman container. The container is based on Arch Linux and includes Rust (edition 2024, requires 1.85+), pcsclite, yubikey tooling, and Claude Code. The host's YubiKey is accessed via a bind-mounted pcscd socket.

If you are reading this from inside the container, run cargo commands directly. From the host, use `just` recipes which wrap podman-compose.

## Build & Test Commands

**From inside the container (or via `just shell`):**
- `cargo build` — build the project
- `cargo test` — run unit tests (no YubiKey required)
- `cargo test --features integration` — run integration tests (requires YubiKey with factory-default credentials on slot R20)

**From the host:**
- `just build-image` — build the dev container image
- `just dev` — launch Claude Code inside the container (with `--dangerously-skip-permissions`)
- `just shell` — interactive bash inside the container
- `just build` — cargo build via container
- `just test` — unit tests via container
- `just test-integration` — integration tests via container (requires YubiKey)
- `just clean` — remove container image and build artifacts

## Project Overview

`piv-keyring-unlock` is a CLI tool that uses YubiKey PIV smartcard operations to protect Gnome Keyring unlock secrets via a two-stage encryption scheme:

1. **Master key layer:** A random AES-256 key encrypted via ECIES (ECC P-256 + HKDF-SHA256 + AES-256-GCM) to each enrolled YubiKey's public key
2. **Secrets layer:** Individual secrets encrypted with the master key using AES-256-GCM with AAD binding

This design allows adding/removing YubiKeys without re-encrypting all secrets, and changing secrets without re-encrypting for all devices.

## Architecture

The codebase is a single Rust binary crate (~5,400 lines). Detailed specifications exist in `specs/` covering the CLI, crypto module, PIV management, secret management, dev environment, and testing strategy. The implementation follows these specs; deviations are tracked in `DIVERGE.md`.

### Module layout

```
src/
├── main.rs          Entry point, CLI dispatch, memory protection init
├── cli/             CLI command implementations
│   ├── mod.rs       clap definitions (Cli, Commands, subcommands, value enums, policy converters)
│   ├── init.rs      Vault creation with first YubiKey enrollment
│   ├── device.rs    device add/list/remove, master key decryption
│   ├── secret.rs    secret add/get/list/remove/show (secret values via stdin)
│   ├── unlock.rs    unlock (execute all actions or single secret)
│   └── rotate.rs    Master key rotation (re-encrypts all secrets + all device copies)
├── crypto/          Cryptographic operations (no hardware dependency)
│   ├── types.rs     MasterKey, SecretValue, EciesEncryptedData, EncryptedSecret
│   ├── ecies.rs     ECIES encrypt/decrypt (ephemeral ECDH + HKDF + AES-256-GCM)
│   ├── symmetric.rs AES-256-GCM secret encrypt/decrypt with AAD binding
│   ├── kdf.rs       HKDF-SHA256 key derivation
│   ├── util.rs      Master key generation, fingerprinting, base64 helpers
│   └── error.rs     CryptoError enum
├── piv/             YubiKey PIV operations
│   ├── manager.rs   PivManager: key generation, ECDH, slot inspection, mgm-key parsing
│   ├── types.rs     PivConfig, YubiKeyInfo, SlotInfo
│   ├── error.rs     PivError enum (WrongPin, TouchTimeout, etc.)
│   ├── test_defaults.rs  Factory-default PIN/PUK/mgm-key constants [integration only]
│   └── test_harness.rs   Integration test helpers [integration only]
├── vault/           Vault storage
│   ├── mod.rs       Vault I/O (load/save with atomic write + fsync + rename)
│   ├── types.rs     Vault, Device, SecretEntry structs
│   └── error.rs     VaultError enum
├── action/          Action execution engine
│   ├── mod.rs       ActionExecutor, ordered execution of all actions
│   ├── cmd.rs       RunCmd: spawn process with secret on stdin
│   └── error.rs     ActionError enum
├── ui.rs            User interaction: output, input, PIN/secret/mgm-key collection, pinentry
├── notify.rs        Desktop notifications via notify-send (touch prompts)
└── memory.rs        PR_SET_DUMPABLE, mlock/munlock
```

### Key dependencies

- **`yubikey`** — Pinned to git dependency from `iqlusioninc/yubikey.rs` (main branch) for AES management-key APIs not yet on crates.io. This pulls in pre-release crypto crates; see `DIVERGE.md` for exact version pins.
- **`p256`** (`=0.14.0-pre.11`) — P-256 ECDH, key parsing, arithmetic
- **`aes-gcm`** (`0.10`) — AES-256-GCM symmetric encryption
- **`hkdf`** (`=0.13.0-rc.1`) + **`sha2`** (`=0.11.0-rc.2`) — Key derivation
- **`zeroize`** (`1`) — Secure memory cleanup for all sensitive types
- **`clap`** (`4`) — CLI parsing with derive macros
- **`anyhow`** — Application-level error handling
- **`serde`** + **`serde_json`** — Vault serialization
- **`libc`** — Linux syscalls (prctl, mlock)

### Key design details

- **Vault location:** `~/.local/share/piv-keyring-unlock/vault.json` — stores enrolled devices (with per-device encrypted master key) and encrypted secrets.
- **YubiKey slots:** R1 for production, R20 for integration tests.
- **Policies:** PIN policy and touch policy are mandatory CLI flags on `init` and `device add` (no defaults).
- **Action model:** Actions are plain command arrays (`Option<Vec<String>>`), specified via `-- cmd args` on `secret add`. No special-case action types.
- **AAD binding:** Secret ciphertext is bound to `secret_id || version || action_json` via AES-GCM AAD — prevents swapping, rollback, and action substitution.
- **Atomic vault writes:** write to `.tmp` → fsync → rename, with 0600 file / 0700 directory permissions.
- **User interaction:** All user-facing I/O goes through `ui::*` functions. PIN entry uses pinentry (Assuan protocol) with echo-disabled stdin fallback via `ui::collect_pin()`.
- **Secret values:** Collected via `ui::collect_secret_value()` (TTY: hidden double-entry with confirmation; pipe: read until EOF).
- **Management keys:** Collected via `ui::collect_mgm_key()` as hex (TTY: hidden input; pipe: read line). No factory defaults used.
- **Memory protection:** `PR_SET_DUMPABLE=0` at startup; all sensitive types use `Zeroizing<T>`.

## Workflow

Implementation is driven by `IMPLEMENTATION_PLAN.md` which is organized into phases of atomic tasks. Use the slash commands:

- `/spec` — write or adjust a specification in `specs/`
- `/impl-plan` — create or extend the implementation plan
- `/go` — implement a single task from the plan, test it, mark complete, and commit
- `/fix` — debug and fix a specific issue

When implementing (`/go`): do one task at a time, test thoroughly, record deviations in `DIVERGE.md`, and stop after each task.

## Pre-commit Checklist

Before every commit, run **`cargo clippy`** and ensure there are zero warnings. Fix all warnings before committing.

## Rust Defaults

- **Edition:** 2024
- **Error handling:** `anyhow` for application errors, `thiserror` for library-style error enums
- **CLI parsing:** `clap` with derive macros
- **Logging:** `env_logger` — default filter `error`, `-v` flag switches to `info`
- **Crypto:** `p256` (ECDH), `aes-gcm` (symmetric encryption), `hkdf` + `sha2` (key derivation)
- **Memory safety:** All sensitive data uses `zeroize`/`Zeroizing` types — secrets must never be logged at any level
- **Testing:** Unit tests use software P-256 key pairs (no hardware); integration tests are gated behind the `integration` feature flag and require a real YubiKey with factory-default credentials

## Code rules

- **No dead code:** Do not use `#[allow(dead_code)]` — remove unused functions, methods, fields, and imports instead
- **No test-specific methods** Do not create `#[cfg(test)]` functions unless completely unavoidable
- **No raw printing** Do not print to console directly, always use `ui` module
