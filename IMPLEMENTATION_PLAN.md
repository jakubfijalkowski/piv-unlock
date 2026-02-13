# Implementation Plan

## [x] Phase 1: Development Environment Infrastructure

Podman-based dev environment per `specs/dev-environment.md`. Created `dev/Containerfile` (Arch Linux base with pcsclite, Rust, Claude Code), `dev/gitconfig` (credential store + HTTPS rewrite), `dev/compose.yaml` (userns keep-id, pcscd socket, workspace mount), and `justfile` (build-image, dev, shell, build, test, clean recipes). Built and verified the container image with all toolchain checks. Divergences documented in `DIVERGE.md`: shared Rust toolchain paths (`RUSTUP_HOME=/opt/rustup`, `CARGO_HOME=/opt/cargo`), `x-podman: in_pod: false` to avoid userns conflict, and `cargo-cache` named volume for writable cargo home.
