# Divergences from Implementation Plan

## Task 2.1: Pre-release dependency version pinning

The yubikey git dependency uses pre-release crypto crates (`p256 =0.14.0-pre.11`, `elliptic-curve 0.14.0-rc.14`, etc.). The plan specified `p256 0.13`, `elliptic-curve 0.13`, `rand 0.8`, and `thiserror 1.0`. These stable versions conflict with the yubikey crate's pre-release dependency tree (duplicate incompatible `p256` versions). We use the matching pre-release versions instead: `p256 =0.14.0-pre.11`, `elliptic-curve =0.14.0-rc.14`, `rand 0.9`, `thiserror 2`.

Additionally, several transitive pre-release dependencies must be pinned to exact versions from the yubikey crate's own Cargo.lock to avoid breaking API changes in newer pre-release versions (e.g. `crypto-bigint 0.7.0-rc.25+` introduced `ctutils` with an incompatible `Choice` type that breaks `primefield` compilation). Pinned transitive deps: `crypto-bigint =0.7.0-rc.6`, `digest =0.11.0-rc.1`, `hkdf =0.13.0-rc.1`, `hmac =0.13.0-rc.1`, `crypto-common =0.2.0-rc.4`, `hybrid-array =0.4.0`, `rfc6979 =0.5.0-rc.1`, `crypto-primes =0.7.0-pre.3`.

## Task 3.3: sha2 pinned to pre-release 0.11.0-rc.2

The plan specified `sha2 = "0.10"` but this uses `digest 0.10` (stable), which is incompatible with the pre-release `hkdf = "0.13.0-rc.1"` (requires `digest 0.11.0-rc.1`). Pinned `sha2 = "=0.11.0-rc.2"` to match the digest version.

## Task 2.6: OsRng API change in rand_core 0.9

In rand_core 0.9, `OsRng` implements `TryCryptoRng` (fallible) instead of `CryptoRng` (infallible). The `EphemeralSecret::random(&mut OsRng)` API no longer works. Integration tests use `EphemeralSecret::try_from_rng(&mut OsRng).unwrap()` instead, importing `OsRng` from `rand_core` rather than `rand::rngs`.

## Task 7.5: Notify module uses notify-send instead of zbus D-Bus

The plan specified using `zbus = "4"` for D-Bus desktop notifications. Instead, the notify module uses `notify-send` (a CLI tool) via `std::process::Command`. This avoids adding the heavy `zbus` dependency and its async runtime. The module gracefully degrades when `notify-send` is not available. The `close_notification` method was not implemented since `notify-send` doesn't support programmatic notification dismissal.

## Task 7.6: Touch timeout uses scoped threads

The plan specified spawning ECDH on a separate thread with a join deadline. The implementation uses `std::thread::scope` with `mpsc::channel` + `recv_timeout` for safety. Because scoped threads must be joined before the scope exits, the total blocking time may exceed the configured timeout if the hardware ECDH call blocks longer (bounded by hardware/PCSC transport timeouts). This is an acceptable trade-off for memory safety and correct borrow handling.

## Phase 9: Tasks 9.1–9.5 combined into single pass

The plan expected Task 9.1 (delete `SecretAction` enum) to compile with only dead-code warnings, leaving other files for subsequent tasks. In practice, removing `SecretAction` causes hard compile errors across `action/mod.rs`, `cli/secret.rs`, `cli/unlock.rs`, and `cli/rotate.rs` since they all reference the type directly. All five tasks were implemented as a single atomic change to maintain compilability.

## Phase 10: Management key collection via stdin instead of factory default

The original implementation used `PivManager::get_default_mgm_key()` (factory-default 3DES key) for `init` and `device add`. Phase 10 changed this to require the management key as hex input via stdin, with echo-disabled TTY prompts. The factory-default helper is retained only for integration tests.

## Phase 10: Secret values collected via stdin instead of pinentry

The original implementation collected secret values via the `pinentry` program (Assuan protocol with SETREPEAT for confirmation). Phase 10 replaced this with direct stdin collection: TTY mode uses echo-disabled double-entry for confirmation, pipe mode reads all bytes until EOF. The `pinentry` module is now PIN-only (`get_pin`); `get_secret` and SETREPEAT handling were removed.

## Phase 10: Action model simplified from SecretAction enum to Vec<String>

The original `SecretAction` tagged enum (`UnlockKeyring { collection }` / `RunCmd { command }`) was replaced with a plain `Option<Vec<String>>` command array. The `unlock-keyring` convenience command, `secret set-action` command, and `keyring.rs` module were removed. Actions are now specified as trailing args on `secret add` (after `--`). The `unlock` command accepts an optional secret ID for single-secret execution.

## Phase 12: PIN stdin fallback uses echo-disabled input

The previous `pinentry.rs` stdin fallback read the PIN as a raw line from stdin without disabling echo. In the new `ui.rs` module, the stdin fallback uses `ui::read_hidden()` with `EchoGuard` (termios echo disable/restore) so the PIN is not echoed to the terminal. This is an improvement over the original behavior.

## Phase 12: `find_pinentry()` changed from pub to private

The `find_pinentry()` function was `pub` in the old `pinentry.rs` module. In `ui.rs` it is a private implementation detail of `collect_pin()` since no external caller needs it.

## F2 Fix: `--mgm-algorithm` flag used instead of firmware version heuristic

The original `parse_mgm_key` inferred the management key algorithm from byte length combined with a firmware version heuristic (firmware >= 5.7 → AES-192, otherwise → 3DES for 24-byte keys). This meant the `--mgm-algorithm` CLI flag was accepted but silently ignored. Fixed by changing `parse_mgm_key` to accept an explicit `MgmAlgorithmId` (converted from the `--mgm-algorithm` flag) instead of a `Version`. The hex input length is now validated against the expected size for the specified algorithm. No automatic detection of any kind remains.

