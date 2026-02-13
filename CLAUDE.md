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

The codebase is a single Rust binary crate. Detailed specifications exist in `specs/` covering the CLI, crypto module, PIV management, secret management, dev environment, and testing strategy. The implementation follows these specs; deviations are tracked in `DIVERGE.md`.

**Key dependencies:** The `yubikey` crate is pinned to a git dependency from `iqlusioninc/yubikey.rs` (main branch) for newer management-key APIs.

**Vault location:** `~/.local/share/piv-keyring-unlock/vault.json` — stores enrolled devices (with per-device encrypted master key) and encrypted secrets.

**YubiKey slots:** R1 for production, R20 for integration tests. Default PIN policy is `Once`, touch policy is `Never`.

## Workflow

Implementation is driven by `IMPLEMENTATION_PLAN.md` which is organized into phases of atomic tasks. Use the slash commands:

- `/spec` — write or adjust a specification in `specs/`
- `/impl-plan` — create or extend the implementation plan
- `/go` — implement a single task from the plan, test it, mark complete, and commit
- `/fix` — debug and fix a specific issue

When implementing (`/go`): do one task at a time, test thoroughly, record deviations in `DIVERGE.md`, and stop after each task.

## Rust Defaults

- **Edition:** 2024
- **Error handling:** `anyhow` for application errors
- **CLI parsing:** `clap`
- **Logging:** `env_logger`
- **Crypto:** `p256` (ECDH/ECDSA), `aes-gcm` (symmetric encryption), `hkdf` + `sha2` (key derivation)
- **Memory safety:** All sensitive data uses `zeroize`/zeroizing types — secrets must never be logged at any level
- **Testing:** Unit tests use software P-256 key pairs (no hardware); integration tests are gated behind the `integration` feature flag and require a real YubiKey with factory-default credentials
