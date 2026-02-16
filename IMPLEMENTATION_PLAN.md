# Implementation Plan

## [x] Phase 1: Development Environment Infrastructure

Podman-based dev environment per `specs/dev-environment.md`. Created `dev/Containerfile` (Arch Linux base with pcsclite, Rust, Claude Code), `dev/gitconfig` (credential store + HTTPS rewrite), `dev/compose.yaml` (userns keep-id, pcscd socket, workspace mount), and `justfile` (build-image, dev, shell, build, test, clean recipes). Built and verified the container image with all toolchain checks. Divergences documented in `DIVERGE.md`: shared Rust toolchain paths (`RUSTUP_HOME=/opt/rustup`, `CARGO_HOME=/opt/cargo`), `x-podman: in_pod: false` to avoid userns conflict, and `cargo-cache` named volume for writable cargo home.

## [x] Phase 2: PIV Management Module

Library-only phase implementing the `piv` module for YubiKey interaction and the `pinentry` module for secure credential collection (8 tasks, ~1,275 lines).

Completed:
- Project structure with pre-release dependency pins (`p256 =0.14.0-pre.11`, `elliptic-curve =0.14.0-rc.14`, etc.) to match `yubikey` git dependency; `PivError` enum (18 variants), `PivConfig` struct (slot R1, PinPolicy::Once, TouchPolicy::Never, 15s timeout), `YubiKeyInfo`/`SlotInfo` types
- Integration test harness: `integration` feature flag, `test_defaults.rs` (factory-default PIN/PUK/mgm-key), `test_harness.rs` (slot R20, `open_test_yubikey()`, `generate_test_key()`)
- `PivManager`: device discovery (`list_connected`, `open`), slot inspection (`check_slot` via PIV metadata + SPKI parsing), ECC P-256 key generation with management key auth, ECDH key agreement (`decrypt_data` on hardware, SEC1 encoding, optional PIN verification), PIN/management key changes, firmware-aware default mgm key (3DES vs AES-192 at firmware 5.7+), hex mgm key parsing (32/48/64 chars)
- `pinentry` module: binary discovery (`$PINENTRY_PROGRAM` then well-known names via `which`), Assuan protocol implementation (`get_pin`, `get_secret` with confirm/SETREPEAT), percent-encoding for special characters

## [x] Phase 3: Crypto Module

Two-stage encryption system: ECIES for master key protection and AES-256-GCM for secret encryption (~850 lines). All unit tests use software P-256 key pairs; integration tests validate hardware ECDH round-trips.

Completed:
- Types: `MasterKey` (`Zeroizing<[u8; 32]>`), `SecretValue` (`Zeroizing<Vec<u8>>`), `EciesEncryptedData`, `EncryptedSecret` with serde serialization; `CryptoError` enum (9 variants)
- Utilities: `generate_master_key()` (32 random bytes via OsRng), `fingerprint()` (SHA-256 of uncompressed SEC1 point, `"sha256:{hex}"`), base64 encode/decode
- HKDF-SHA256 key derivation: no salt, info string `"piv-keyring-unlock-ecies-v1"`, 32-byte output
- ECIES: `encrypt_for_pubkey()` (ephemeral P-256 + ECDH + HKDF + AES-256-GCM, no AAD), `parse_ephemeral_pubkey()`, `decrypt_with_shared_secret()` (for hardware ECDH flow)
- Symmetric: `build_aad()` (`secret_id || version_be32 || tag_byte || action_json`), `encrypt_secret()` / `decrypt_secret()` with AAD binding preventing secret swapping, version rollback, and action substitution
- Integration tests: hardware ECDH round-trip, full secret lifecycle, wrong-key detection, empty-slot error

## [x] Phase 4: Vault & Device Management

Vault persistence, CLI framework, `init`, and device management commands (~2,050 lines across vault/ and cli/).

Completed:
- Vault data model: `SecretAction` enum (`UnlockKeyring`/`RunCmd` with serde tag dispatch), `SecretEntry` (versioned, with optional action/action_order), `Device` (serial, name, fingerprint, ECIES-encrypted master key), `Vault` (version 1, timestamps, master_key_id, devices vec, secrets hashmap); `VaultError` enum (9 variants)
- Vault I/O: atomic write-fsync-rename to `.json.tmp`, 0600 file / 0700 directory permissions, parent dir fsync for durability, `load_from`/`save_to` with version validation; helper methods (`has_device`, `set_device`, `remove_device`, `has_secret`, etc.) with `modified_at` tracking
- CLI framework (clap derive): `Cli` struct with `--verbose`/`--vault-path`/`--touch-timeout` globals, `Commands` enum (Init, Device, Secret, Piv, Unlock, UnlockKeyring, RotateMasterKey), value enums for policies; `init_logging()` with env_logger; exit codes 0/1/2
- `init` command: vault existence check, YubiKey discovery/selection, slot inspection with generate-or-use-existing flow, master key generation + ECIES encryption, vault creation; interactive + non-interactive paths
- `device add`: decrypt master key via existing enrolled device, discover unenrolled connected device, generate/use key, encrypt master key for new device
- `device list`: pretty-print enrolled devices (serial, name, date); no hardware needed
- `device remove`: confirmation prompt, last-device warning, vault update
- `decrypt_master_key()` shared helper: multi-device fallback with fingerprint verification, per-device error logging
- `collect_pin_if_needed()`: smart PIN collection with pinentry-to-stdin fallback

## [x] Phase 5: Secret Management

Secret CRUD and master key rotation (~1,040 lines in cli/secret.rs and cli/rotate.rs).

Completed:
- `secret add`: decrypt master key, collect description + secret value (pinentry with confirm, stdin fallback), encrypt with AAD (preserves existing action), versioning (auto-increment on update)
- `secret get`: decrypt and output raw bytes to stdout for piping; AAD reconstructed from stored metadata
- `secret list`: pretty-print table (ID, description, version, modified date); no decryption
- `secret remove`: confirmation prompt, vault update
- `rotate-master-key`: decrypt all secrets with old key, generate new key + ID, re-encrypt all secrets (preserving versions), re-encrypt master key for each connected enrolled device, remove disconnected devices

## [x] Phase 6: Action Execution & Unlock

Action engine, keyring unlock, command execution, and the `unlock` workflow (~725 lines across action/, keyring.rs, cli/unlock.rs, cli/secret.rs additions).

Completed:
- Action executor: `ActionResult`/`UnlockSummary` types, ordered execution (by `action_order` ascending then `secret_id` alphabetically, unordered last), best-effort continuation on failure, dry-run mode
- Keyring unlock: `gnome-keyring-daemon --unlock` with password on stdin, `KeyringUnlockResult` enum, graceful degradation when daemon unavailable
- Command execution (`run-cmd`): direct `execve` (no shell), secret + newline on stdin, stderr capture, `CmdResult` with exit code
- `unlock` command: decrypt master key, execute all actions via executor, display per-action results + summary, exit code 1 if any failed; `--dry-run` lists planned actions without hardware
- `secret set-action`: re-encrypts secret with new AAD (action change requires decrypt/re-encrypt cycle), supports `unlock-keyring <collection>`, `run-cmd <cmd...>`, `none` (remove)
- `secret show`: display metadata + action config without decryption
- `unlock-keyring` convenience command: finds first secret with `UnlockKeyring` action (by action_order), decrypts and executes

## [x] Phase 7: PIV CLI Commands & Polish

Feature-complete polish: PIV commands, device selection, notifications, timeout, memory protection (~540 lines across cli/piv_cmds.rs, notify.rs, memory.rs, and manager.rs additions).

Completed:
- `piv status`: show connected YubiKeys with slot info and vault enrollment status
- `piv test`: load vault, attempt ECDH + master key decryption, report success with vault stats
- `piv change-pin` / `piv change-mgm-key`: interactive PIN/key change via pinentry with stdin fallback
- Device selection (try-all): implemented in `device.rs::decrypt_master_key()` — enumerates connected enrolled devices, verifies fingerprints, attempts ECDH in vault order, returns first success with per-device error logging
- Notify module: uses `notify-send` CLI (diverged from spec's `zbus` D-Bus — avoids heavy async dependency), `Notifier` struct with graceful degradation, critical urgency + `security-high` icon; `close_notification` not implemented (notify-send limitation)
- Touch timeout: scoped thread + mpsc channel with `recv_timeout`, clamped to [5, 120] seconds (0 = disabled); no timeout overhead for `TouchPolicy::Never`
- Memory protection: `PR_SET_DUMPABLE=0` via prctl at startup, `mlock_buffer`/`munlock_buffer` wrappers (defense-in-depth, non-fatal on failure); all sensitive types already use `Zeroizing<T>`
