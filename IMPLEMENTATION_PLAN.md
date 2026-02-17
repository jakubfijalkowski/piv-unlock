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

## [x] Phase 8: Remove PIV CLI Commands

Remove all `piv` subcommands (`piv status`, `piv test`, `piv change-pin`, `piv change-mgm-key`). This tool is not a general-purpose YubiKey administration utility; users should use `ykman` for those operations.

Completed:
- Deleted `src/cli/piv_cmds.rs` (170 lines), removed `PivCommands` enum and `Piv` variant from `Commands`, removed `PivCommands` import and match arm from `main.rs`, removed `test_parse_piv_status` unit test.

### [x] Task 8.1: Delete PIV CLI commands and clean up dispatch

**What to change:**

1. **Delete `src/cli/piv_cmds.rs`** entirely (170 lines). This file contains `run_status`, `run_test`, `run_change_pin`, `run_change_mgm_key`, and `collect_pin_with_prompt`.

2. **`src/cli/mod.rs`:**
   - Remove `pub mod piv_cmds;` declaration (line 3).
   - Remove `Piv` variant from `Commands` enum (lines 60–64):
     ```rust
     Piv {
         #[command(subcommand)]
         subcommand: PivCommands,
     },
     ```
   - Remove entire `PivCommands` enum (lines 151–164).
   - Remove `test_parse_piv_status` unit test (lines 306–315).

3. **`src/main.rs`:**
   - Remove `PivCommands` from the import on line 13.
   - Remove the entire `Commands::Piv { subcommand }` match arm (lines 108–127).

**Testing:** `cargo build` compiles. `cargo test` passes — all remaining unit tests succeed. The removed test (`test_parse_piv_status`) no longer exists.

## [x] Phase 9: Simplify Action Model & Remove Dead Code

Replace the `SecretAction` tagged enum (`UnlockKeyring`/`RunCmd`) with a plain `Option<Vec<String>>` command array. Remove the `keyring` module, `unlock-keyring` command, and `secret set-action` command. This is a **vault format breaking change** — existing vault files with `SecretAction` JSON will not be loadable (acceptable since the tool is pre-release).

Completed (all tasks combined — see DIVERGE.md):
- Deleted `SecretAction` enum, replaced `action: Option<SecretAction>` with `action: Option<Vec<String>>`, changed `action_order: Option<i32>` to `Option<u32>`
- Deleted `src/keyring.rs` (82 lines), removed `mod keyring` from main.rs, removed `KeyringUnlock` from `ActionError`
- Rewrote action executor to treat `&[String]` as command args via `run_command_with_secret()`
- Removed `UnlockKeyring` command, `SetAction` subcommand, `run_unlock_keyring()`, `run_set_action()`
- Updated `secret add` to accept `--action-order` and trailing `-- cmd args` for action specification
- Updated `unlock` to accept optional `<ID>` for single-secret unlock via `run_single()`
- Updated `secret show` and `rotate` for new action model
- Updated vault re-exports, all tests, and CLI parsing tests

### [x] Task 9.1: Replace SecretAction enum with Option<Vec<String>> in vault types

**What to change:**

1. **`src/vault/types.rs`:**
   - Delete the `SecretAction` enum entirely (lines 9–17):
     ```rust
     #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
     #[serde(tag = "type", rename_all = "kebab-case")]
     pub enum SecretAction {
         UnlockKeyring { collection: String },
         RunCmd { command: Vec<String> },
     }
     ```
   - In `SecretEntry`, change `action: Option<SecretAction>` to `action: Option<Vec<String>>`.
   - In `SecretEntry`, change `action_order: Option<i32>` to `action_order: Option<u32>` (spec says `u32`).
   - Update all unit tests in this file that reference `SecretAction::UnlockKeyring` or `SecretAction::RunCmd` to use `Vec<String>` instead. For example, a test that previously set `action: Some(SecretAction::RunCmd { command: vec!["cat".into()] })` should become `action: Some(vec!["cat".into()])`.

2. **`src/vault/mod.rs`:**
   - Remove `SecretAction` from re-exports (line 4). The re-export line should become:
     ```rust
     pub use types::{Device, SecretEntry, Vault, generate_master_key_id};
     ```

3. **Delete `src/keyring.rs`** entirely (82 lines). The `KeyringUnlockResult` enum and `unlock_keyring` function are only used by the `UnlockKeyring` action path which no longer exists.

4. **`src/main.rs`:**
   - Remove `mod keyring;` declaration (line 4).

5. **`src/action/error.rs`:**
   - Remove the `KeyringUnlock` variant from `ActionError` if present.

**Testing:** `cargo build` compiles (will have dead code warnings for items referencing `SecretAction` in other files — these are addressed in subsequent tasks). `cargo test` for vault module passes.

### [x] Task 9.2: Rewrite action executor for Vec<String> model

**What to change:**

1. **`src/action/mod.rs`:**
   - Remove `use crate::vault::SecretAction;` import.
   - Change `execute_action` signature from `action: &SecretAction` to `action: &[String]`:
     ```rust
     pub fn execute_action(
         &self,
         secret_id: &str,
         action: &[String],
         secret_value: &[u8],
     ) -> ActionResult {
     ```
   - Replace the body: remove `match action { SecretAction::UnlockKeyring { .. } => ..., SecretAction::RunCmd { command } => ... }` dispatch. Instead, treat the `&[String]` directly as a command to execute via `cmd::run_command_with_secret()`. The dry-run branch should show `"Would run: {}"` with the command joined by spaces.
   - Remove the `use crate::keyring` import if present.
   - Update `collect_ordered_secrets()` to return `Vec<(String, Vec<String>, Option<u32>)>` (was `Option<i32>` for action_order, now `Option<u32>`). Filter for entries with `action: Some(...)` and clone the `Vec<String>`.
   - Update `execute_all()` to use the new types: iterate ordered secrets, decrypt each, call `execute_action` with `&action` (a `&[String]`), serialize the `Vec<String>` for AAD.
   - Update all unit tests to use `Vec<String>` instead of `SecretAction`.

**Testing:** `cargo test` for the `action` module passes. All action unit tests exercise the new `Vec<String>` model.

### [x] Task 9.3: Remove unlock-keyring and set-action CLI commands

**What to change:**

1. **`src/cli/mod.rs`:**
   - Remove `UnlockKeyring` variant from `Commands` enum (line 73–74).
   - Remove `SetAction` variant from `SecretCommands` enum (lines 126–142).

2. **`src/main.rs`:**
   - Remove `Commands::UnlockKeyring` match arm (lines 138–143).
   - Remove `SecretCommands::SetAction { .. }` match arm (lines 87–104).

3. **`src/cli/secret.rs`:**
   - Delete `run_set_action()` function entirely.
   - Delete `set_action_non_interactive()` function entirely.
   - Delete all tests that call `set_action_non_interactive`.

4. **`src/cli/unlock.rs`:**
   - Delete `run_unlock_keyring()` function entirely (lines 100–181).
   - Remove `use crate::vault::SecretAction;` import.

**Testing:** `cargo build` compiles. `cargo test` passes.

### [x] Task 9.4: Update secret add to accept action via trailing args

**What to change:**

1. **`src/cli/mod.rs`:**
   - Modify `SecretCommands::Add` to accept optional trailing command and action order:
     ```rust
     Add {
         /// Secret identifier
         id: String,
         /// Human-readable description
         #[arg(long)]
         description: Option<String>,
         /// Execution order for action (lower runs first)
         #[arg(long)]
         action_order: Option<u32>,
         /// Action command to execute during unlock (everything after --)
         #[arg(last = true)]
         action_cmd: Vec<String>,
     },
     ```
   - Add unit test for parsing `secret add my-id -- gnome-keyring-daemon --unlock`.
   - Update existing `test_parse_secret_add` to include the new empty `action_cmd` field.

2. **`src/main.rs`:**
   - Update `SecretCommands::Add` match arm to destructure and pass the new fields:
     ```rust
     SecretCommands::Add { id, description, action_order, action_cmd } => {
         ...
         cli::secret::run_add(
             &vault_path, &id, description.as_deref(),
             &action_cmd, action_order,
             &piv_mgr, pin_ref,
         )
     }
     ```

3. **`src/cli/secret.rs`:**
   - Update `action_json()` helper to work with `Option<&Vec<String>>` (or `Option<&[String]>`):
     ```rust
     fn action_json(action: Option<&Vec<String>>) -> Result<Option<String>> {
         match action {
             Some(cmd) if !cmd.is_empty() => {
                 Ok(Some(serde_json::to_string(cmd)
                     .context("Failed to serialize action for AAD")?))
             }
             _ => Ok(None),
         }
     }
     ```
   - Update `run_add()` signature to accept action_cmd and action_order:
     ```rust
     pub fn run_add(
         vault_path: &Path,
         id: &str,
         description: Option<&str>,
         action_cmd: &[String],
         action_order: Option<u32>,
         piv: &PivManager,
         pin: Option<&[u8]>,
     ) -> Result<()> {
     ```
   - In `run_add()` body: when creating/updating a `SecretEntry`, set `action` from `action_cmd` (convert non-empty vec to `Some`, empty to `None`). Set `action_order` from the parameter. When updating an existing secret, if no new action_cmd is provided (empty), preserve the existing action.
   - Update `run_get()` to use the new `action_json()` helper with `entry.action.as_ref()`.
   - Update `add_non_interactive()` similarly for test helpers.
   - Update unit tests for secret add.

**Testing:** `cargo test` passes. Unit test verifies `secret add my-id --action-order 10 -- gnome-keyring-daemon --unlock` parses correctly.

### [x] Task 9.5: Update unlock, secret show, and rotate for new action model

**What to change:**

1. **`src/cli/unlock.rs` — `run()`:**
   - Update dry-run display: replace `SecretAction::UnlockKeyring`/`RunCmd` matching with direct display of the `Vec<String>` command:
     ```rust
     let desc = format!("run: {}", action.join(" "));
     ```
   - Update `execute_all` call to work with new model (may already be correct if Task 9.2 is done).

2. **`src/cli/unlock.rs` — add `run_single()` function:**
   - New function for `unlock <ID>`:
     ```rust
     pub fn run_single(
         vault_path: &Path,
         id: &str,
         piv: &PivManager,
         pin: Option<&[u8]>,
     ) -> Result<()> {
     ```
   - Load vault, find secret by ID, check it has an action (`bail!` if `action.is_none()`), decrypt master key, decrypt secret, execute the action command via `cmd::run_command_with_secret()`, display result.

3. **`src/cli/mod.rs`:**
   - Modify `Commands::Unlock` to accept optional ID:
     ```rust
     Unlock {
         /// Secret ID to unlock (omit for all)
         id: Option<String>,
         /// Show what would be done without executing
         #[arg(long)]
         dry_run: bool,
     },
     ```

4. **`src/main.rs`:**
   - Update `Commands::Unlock` match arm to handle `id`:
     ```rust
     Commands::Unlock { id: Some(id), dry_run: _ } => {
         // single secret unlock (dry_run not supported for single)
         let piv_mgr = make_piv_manager(touch_timeout);
         let pin = cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?;
         let pin_ref = pin.as_ref().map(|s| s.as_bytes());
         cli::unlock::run_single(&vault_path, &id, &piv_mgr, pin_ref)
     }
     Commands::Unlock { id: None, dry_run } => {
         // existing unlock-all logic
     }
     ```

5. **`src/cli/secret.rs` — `run_show()`:**
   - Update action display: replace `SecretAction::UnlockKeyring`/`RunCmd` matching with:
     ```rust
     match &entry.action {
         Some(cmd) => println!("Action: {}", cmd.join(" ")),
         None => println!("Action: (none)"),
     }
     ```
   - Display `action_order` if present.

6. **`src/cli/rotate.rs`:**
   - Update AAD serialization to use the new `action_json()` approach — serialize `entry.action` (which is now `Option<Vec<String>>`) directly:
     ```rust
     let action_json = entry.action.as_ref()
         .filter(|cmd| !cmd.is_empty())
         .map(|cmd| serde_json::to_string(cmd))
         .transpose()
         .context("Failed to serialize action for AAD")?;
     ```
   - Apply same pattern in the re-encryption loop (both decrypt and encrypt calls).
   - Update unit tests.

7. **Update `test_parse_unlock_dry_run` test** in `src/cli/mod.rs` if needed.

**Testing:** `cargo test` passes. Unit tests for unlock (dry-run display), secret show, and rotate all work with `Vec<String>` action model. New test for `unlock <id>` CLI parsing.

## [x] Phase 10: Input & Policy Changes

Make PIN/touch policy mandatory CLI flags (no defaults), collect management keys via stdin (not factory defaults), collect secret values via stdin (not pinentry), and restrict pinentry to PIN-only.

Completed:
- Removed pin_policy/touch_policy from PivConfig, made them explicit generate_key() parameters
- Made --pin-policy, --touch-policy, --mgm-algorithm mandatory on both init and device add
- Added collect_mgm_key() helper with TTY echo-disabled input; replaced factory-default usage in init and device add
- Changed secret value collection to stdin (TTY: hidden double-entry; pipe: read until EOF); removed pinentry::get_secret() and SETREPEAT

### [x] Task 10.1: Update PivConfig and generate_key() signature

**What to change:**

1. **`src/piv/types.rs`:**
   - Remove `pin_policy` and `touch_policy` fields from `PivConfig`. New struct:
     ```rust
     pub struct PivConfig {
         pub slot: RetiredSlotId,
         pub touch_timeout_secs: u64,
     }
     ```
   - Update `Default` impl to only set `slot: R1` and `touch_timeout_secs: 15`.
   - Update `test_piv_config_default` test to not check `pin_policy`/`touch_policy`.

2. **`src/piv/manager.rs` — `generate_key()`:**
   - Add `pin_policy: PinPolicy` and `touch_policy: TouchPolicy` as explicit parameters:
     ```rust
     pub fn generate_key(
         &self,
         yubikey: &mut YubiKey,
         mgm_key: &MgmKey,
         pin_policy: PinPolicy,
         touch_policy: TouchPolicy,
     ) -> Result<PublicKey, PivError> {
     ```
   - Replace `self.config.pin_policy` / `self.config.touch_policy` in the body with the parameters.

3. **`src/piv/test_harness.rs`:**
   - Update `test_piv_config()` to not set `pin_policy`/`touch_policy`.
   - Update `generate_test_key()` to pass `PinPolicy::Once` and `TouchPolicy::Never` explicitly to `generate_key()`.

4. **`src/cli/init.rs`:**
   - Remove `PivConfig { pin_policy, touch_policy, ... }` construction — instead construct `PivConfig { touch_timeout_secs, ..PivConfig::default() }` and pass policies directly to `generate_key()`.
   - Update `generate_key()` call to pass `to_pin_policy(pin_policy)` and `to_touch_policy(touch_policy)` as arguments.

5. **`src/cli/device.rs` — `run_add()`:**
   - Update `generate_key()` call to pass explicit policies (for now, use the policies from the connected device's slot info — this will be updated in Task 10.2 to use CLI flags).

6. **`src/main.rs` — `make_piv_manager()`:**
   - Simplify to only set `touch_timeout_secs`:
     ```rust
     fn make_piv_manager(touch_timeout: Option<u64>) -> piv::PivManager {
         match touch_timeout {
             Some(secs) => {
                 let config = piv::PivConfig {
                     touch_timeout_secs: secs,
                     ..piv::PivConfig::default()
                 };
                 piv::PivManager::with_config(config)
             }
             None => piv::PivManager::new(),
         }
     }
     ```
     (This may already be correct after removing the policy fields, but verify `..PivConfig::default()` still works.)

**Testing:** `cargo build` compiles. `cargo test` passes. Integration tests (if run with `--features integration`) still pass since `generate_test_key` passes explicit policies.

### [x] Task 10.2: Make policies mandatory on init and device add; add to device add CLI

**What to change:**

1. **`src/cli/mod.rs` — `Commands::Init`:**
   - Remove `default_value = "once"` from `pin_policy` arg. Remove `default_value = "never"` from `touch_policy` arg. Remove `default_value = "tdes"` from `mgm_algorithm` arg. These become required:
     ```rust
     Init {
         #[arg(long)]
         pin_policy: PinPolicyArg,
         #[arg(long)]
         touch_policy: TouchPolicyArg,
         #[arg(long)]
         mgm_algorithm: MgmAlgorithmArg,
     },
     ```

2. **`src/cli/mod.rs` — `DeviceCommands::Add`:**
   - Add mandatory `--pin-policy`, `--touch-policy`, `--mgm-algorithm` flags:
     ```rust
     Add {
         #[arg(long)]
         name: Option<String>,
         #[arg(long)]
         pin_policy: PinPolicyArg,
         #[arg(long)]
         touch_policy: TouchPolicyArg,
         #[arg(long)]
         mgm_algorithm: MgmAlgorithmArg,
     },
     ```

3. **`src/main.rs`:**
   - Update `DeviceCommands::Add` match arm to destructure and pass the new fields to `run_add`.

4. **`src/cli/device.rs` — `run_add()`:**
   - Accept `pin_policy: &PinPolicyArg`, `touch_policy: &TouchPolicyArg`, `mgm_algorithm: &MgmAlgorithmArg` parameters.
   - Use `to_pin_policy()`/`to_touch_policy()` conversions (move these from `init.rs` to a shared location, or duplicate in `device.rs`).
   - Pass explicit policies to `generate_key()`.

5. **`src/cli/mod.rs` tests:**
   - Update `test_parse_init_defaults` — rename to `test_parse_init_requires_policies` and test that parsing `["piv-keyring-unlock", "init"]` fails (missing required args). Add a new test that passes all required args.
   - Update `test_parse_device_add` to include `--pin-policy once --touch-policy never --mgm-algorithm tdes`.

**Testing:** `cargo test` passes. CLI parsing tests verify that `init` and `device add` fail without mandatory policy flags.

### [x] Task 10.3: Add management key stdin collection; update init and device add

**What to change:**

1. **`src/cli/device.rs`** — Add a new shared helper function:
   ```rust
   /// Collect management key from stdin as hex input.
   /// In TTY mode: prompt on stderr with hidden input.
   /// In pipe mode: read a line from stdin.
   pub fn collect_mgm_key(
       piv: &PivManager,
       yubikey: &YubiKey,
   ) -> Result<MgmKey> {
   ```
   - Prompt: `"Enter management key (hex): "` on stderr.
   - If stdin is a TTY, disable echo for the read (use `libc::tcgetattr`/`tcsetattr` or a simple approach — read line, restore).
   - Parse the hex string via `PivManager::parse_mgm_key(hex, yubikey.version())`.
   - Error if input is empty: `"Management key is required. No default is used."`.

2. **`src/cli/init.rs`:**
   - Remove the `PivManager::get_default_mgm_key()` call (line 82–83).
   - Instead, after selecting the device and determining the slot is empty, call `collect_mgm_key()` to get the management key from stdin.
   - Pass the collected key to `generate_key()`.

3. **`src/cli/device.rs` — `run_add()`:**
   - Remove the `PivManager::get_default_mgm_key()` call.
   - Call `collect_mgm_key()` instead.

4. **`src/piv/manager.rs`:**
   - Keep `get_default_mgm_key()` for now (it's used by integration tests), but it is no longer called from CLI commands.
   - Ensure `parse_mgm_key()` is public and takes `version: Version` (it already does).

**Testing:** `cargo build` compiles. `cargo test` passes (unit tests use `_non_interactive` variants that don't call `collect_mgm_key`). Manual test: running `init` without piping a management key prompts on stderr.

### [x] Task 10.4: Change secret value collection to stdin; remove pinentry::get_secret()

**What to change:**

1. **`src/cli/secret.rs` — `run_add()`:**
   - Replace the pinentry-based secret collection with stdin-based collection:
     ```rust
     let secret_value = collect_secret_value()
         .context("Failed to read secret value")?;
     ```
   - Add a new helper function:
     ```rust
     /// Collect secret value from stdin.
     /// TTY mode: hidden prompt with double-entry confirmation.
     /// Pipe mode: read all bytes until EOF.
     fn collect_secret_value() -> Result<Zeroizing<Vec<u8>>> {
     ```
   - **TTY mode** (detect via `libc::isatty(0)`):
     - Prompt on stderr: `"Enter secret value: "`.
     - Read line with echo disabled (via `termios`).
     - Prompt again: `"Confirm secret value: "`.
     - Read second line with echo disabled.
     - Compare — bail if they don't match.
     - Return the value as bytes.
   - **Pipe mode**:
     - Read all bytes from stdin until EOF via `io::stdin().read_to_end()`.
     - Trim trailing newline if present (single `\n`).
     - Return as `Zeroizing<Vec<u8>>`.

2. **`src/pinentry.rs`:**
   - Remove `get_secret()` function entirely.
   - Remove `SETREPEAT` handling from `build_commands()` if it was only for `get_secret`.
   - Keep `get_pin()` intact — it remains for PIN collection.
   - Update unit tests if any test `get_secret`.

**Testing:** `cargo test` passes. The `run_add` path no longer references pinentry for secret values. Manual test: `echo "my-secret" | piv-keyring-unlock secret add test-id --description "test"` reads from pipe.

## [x] Phase 11: Integration Tests & Cleanup

Update integration tests, documentation, and cross-references for the simplified model.

Completed:
- Fixed crypto/ecies.rs integration test PivConfig (removed obsolete policy fields)
- All integration tests compile with --features integration
- Updated CLAUDE.md module layout, design details
- Updated DIVERGE.md with Phase 9/10 divergences
- Marked all phases complete in IMPLEMENTATION_PLAN.md

### [x] Task 11.1: Update integration tests for new model

**What to change:**

1. **`src/crypto/ecies.rs` integration tests:**
   - If any reference `SecretAction`, update to use `Vec<String>` for action parameter.

2. **`src/crypto/symmetric.rs` unit tests:**
   - Update action-related tests: replace `SecretAction` references with `Vec<String>` serialization. The `build_aad` function already takes `Option<&str>` (action JSON), so test callers just need to serialize `Vec<String>` instead of `SecretAction`.

3. **`src/cli/init.rs` integration tests:**
   - Update `run_non_interactive()` if it references policies from config — pass explicit policies.
   - Ensure the test passes management key to `generate_key()` correctly.

4. **`src/cli/device.rs` integration tests (if any):**
   - Update for new `run_add()` signature with explicit policies.

5. **`src/cli/secret.rs` integration tests:**
   - Update `add_non_interactive()` to not require `SecretAction` — use `Option<Vec<String>>` for action.
   - Update all test calls.

6. **`src/action/mod.rs` integration tests (if any):**
   - Ensure action executor tests work with `Vec<String>`.

**Testing:** `cargo test` passes (all unit tests). `cargo test --features integration` passes with a connected YubiKey with factory-default credentials on slot R20.

### [x] Task 11.2: Update CLAUDE.md, DIVERGE.md, and IMPLEMENTATION_PLAN.md

**What to change:**

1. **`CLAUDE.md`:**
   - Update module layout: remove `keyring.rs` entry, remove `cli/piv_cmds.rs` entry.
   - Update "Key design details" section: remove mentions of `pinentry` for secrets, update action model description, remove `unlock-keyring` references.
   - Update CLI command list if present.

2. **`DIVERGE.md`:**
   - Add entry documenting that management key collection changed from factory-default to stdin.
   - Add entry documenting action model simplification (`SecretAction` enum → `Option<Vec<String>>`).
   - Add entry documenting pinentry restricted to PIN-only (secret values via stdin).

3. **`IMPLEMENTATION_PLAN.md`:**
   - Mark Phase 8–11 tasks as completed with summaries.

**Testing:** No code changes — documentation only. Verify `cargo build` and `cargo test` still pass.

## [ ] Phase 12: User Interaction Subsystem

Centralize all user-facing I/O into a single `src/ui.rs` module per `specs/ui.md`. This replaces scattered `eprint!`/`eprintln!`/`io::stdin()` calls across the CLI layer with a cohesive set of free functions. The `pinentry.rs` module is absorbed into `ui.rs`. Existing `_non_interactive` test helpers are preserved since there is no DI mechanism.

### [x] Task 12.1: Create ui.rs with output functions and init_logging

**What to change:**

1. **Create `src/ui.rs`:**
   - Add output functions:
     ```rust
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
     ```
   - Move `init_logging()` from `src/cli/mod.rs` (lines 198–204) into `ui.rs`:
     ```rust
     /// Initialize the logging backend.
     pub fn init_logging(verbose: bool) {
         let env = env_logger::Env::default()
             .default_filter_or(if verbose { "info" } else { "error" });
         env_logger::Builder::from_env(env)
             .format_timestamp(None)
             .init();
     }
     ```

2. **`src/main.rs`:**
   - Add `mod ui;` declaration (after existing module declarations).
   - Change `cli::init_logging(cli.verbose)` to `ui::init_logging(cli.verbose)`.

3. **`src/cli/mod.rs`:**
   - Remove the `init_logging()` function body (lines 198–204).
   - Replace it with a thin re-export for compilation continuity: `pub fn init_logging(verbose: bool) { crate::ui::init_logging(verbose); }`. (This re-export will be removed in Task 12.9.)

**Testing:** `cargo build` compiles. `cargo test` passes. Verify `ui::status`, `ui::warn`, `ui::blank_line` exist and compile via a unit test in `ui.rs`:
```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_output_functions_do_not_panic() {
        status("test status");
        warn("test warning");
        blank_line();
    }
}
```

### [x] Task 12.2: Add core input functions to ui.rs

**What to change:**

1. **`src/ui.rs` — Add `EchoGuard` struct (private):**
   ```rust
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
   ```

2. **`src/ui.rs` — Add `read_hidden()`:**
   ```rust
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
           let _guard = EchoGuard { fd: libc::STDIN_FILENO, old_termios };

           let stdin = io::stdin();
           let line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
           eprintln!(); // newline after hidden input

           // Guard drops here, restoring echo
           Ok(Zeroizing::new(line.trim().to_string()))
       }
   }
   ```
   Note: This uses the `EchoGuard` Drop pattern from the spec for safe echo restoration, replacing the manual `tcsetattr` restore pattern in the existing `read_secret_line()` and `read_line_hidden()`.

3. **`src/ui.rs` — Add `prompt_line()`:**
   ```rust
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
   ```

4. **`src/ui.rs` — Add `confirm()`:**
   ```rust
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
   ```

5. **`src/ui.rs` — Add `confirm_destructive()`:**
   ```rust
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
   ```

6. **`src/ui.rs` — Add `select()`:**
   ```rust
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
   ```

**Testing:** `cargo build` compiles. `cargo test` passes. Add unit tests:
```rust
#[test]
fn test_confirm_logic() {
    // Test the parsing logic by verifying the function compiles
    // (actual stdin testing requires integration tests or mocking)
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
```

### [x] Task 12.3: Absorb pinentry into ui.rs and add collect_pin

**What to change:**

1. **`src/ui.rs` — Add public types from `pinentry.rs`:**
   - Move `PinRequest` struct (lines 20–29 of `pinentry.rs`) into `ui.rs` as a public struct.
   - Move `PinentryError` enum (lines 7–17 of `pinentry.rs`) into `ui.rs` as a public enum. Keep the `thiserror` derive.

2. **`src/ui.rs` — Add private Assuan protocol functions from `pinentry.rs`:**
   - Move `assuan_escape()` (lines 70–81) as a private function.
   - Move `build_commands()` (lines 84–95) as a private function.
   - Move `find_pinentry()` (lines 44–65) as a private function (was previously `pub`).
   - Move the pinentry subprocess logic from `get_pin()` (lines 98–171) into a private function `pinentry_get_pin(request: &PinRequest) -> Result<Zeroizing<String>, PinentryError>`. This is the raw pinentry interaction without any fallback.

3. **`src/ui.rs` — Add `collect_pin()` public function:**
   ```rust
   /// Collect a YubiKey PIN, trying pinentry first with stdin fallback.
   ///
   /// 1. Attempts pinentry GUI. If successful, returns PIN.
   /// 2. If user cancels pinentry, returns error (no fallback).
   /// 3. If pinentry unavailable or protocol error, falls back to read_hidden().
   pub fn collect_pin(request: &PinRequest) -> Result<Zeroizing<String>> {
       match pinentry_get_pin(request) {
           Ok(pin) => Ok(pin),
           Err(PinentryError::Cancelled) => {
               Err(PinentryError::Cancelled.into())
           }
           Err(e) => {
               log::debug!("Pinentry unavailable ({e}), falling back to stdin");
               read_hidden(&request.prompt)
                   .map(|pin| {
                       if pin.is_empty() {
                           Err(anyhow::anyhow!("No PIN provided."))
                       } else {
                           Ok(pin)
                       }
                   })?
           }
       }
   }
   ```
   Uses `request.prompt` for the stdin fallback prompt text (per user preference).

4. **`src/ui.rs` — Move unit tests from `pinentry.rs`:**
   - Move all 5 tests (`test_pinentry_discovery`, `test_assuan_escape`, `test_assuan_protocol_formatting`, `test_pin_request_with_error`, `test_assuan_protocol_with_special_chars`) into the `ui.rs` tests module.
   - Update test references from `super::find_pinentry` to `super::find_pinentry` (same name, now private but still accessible from tests within the module).

5. **`src/pinentry.rs` — Replace with re-exports:**
   - Replace the entire file contents with re-exports from `ui` for compilation continuity:
     ```rust
     // Re-exports from ui module — to be removed in Task 12.9
     pub use crate::ui::{PinRequest, PinentryError};

     pub fn get_pin(request: &PinRequest) -> Result<Zeroizing<String>, PinentryError> {
         crate::ui::pinentry_get_pin(request)
     }

     pub fn find_pinentry() -> Result<std::path::PathBuf, PinentryError> {
         crate::ui::find_pinentry_binary()
     }
     ```
   - Note: This requires `pinentry_get_pin` and `find_pinentry_binary` (renamed to avoid collision) to be `pub(crate)` temporarily in `ui.rs`.

   **Alternative (simpler):** Since the only caller of `pinentry::get_pin` is `cli/device.rs::collect_pin_if_needed()`, and the only caller of `pinentry::find_pinentry` is `pinentry::get_pin` itself, we can instead just update `cli/device.rs::collect_pin_if_needed()` to call `crate::ui::collect_pin()` directly in this task. This avoids the re-export complexity. **Preferred approach:** do the simpler alternative — update the one call site in `cli/device.rs` to use `ui::collect_pin()`:
   - In `collect_pin_if_needed()` (device.rs lines 37–66), replace:
     ```rust
     match crate::pinentry::get_pin(&crate::pinentry::PinRequest { ... }) {
         Ok(pin) => return Ok(Some(pin)),
         Err(crate::pinentry::PinentryError::Cancelled) => { bail!("PIN entry cancelled."); }
         Err(e) => { log::debug!("Pinentry unavailable ({e}), falling back to stdin"); }
     }
     // Fallback stdin read
     eprint!("YubiKey PIN: ");
     ...
     ```
     With:
     ```rust
     let pin = crate::ui::collect_pin(&crate::ui::PinRequest {
         title: "YubiKey PIN".to_string(),
         description: "Enter the PIN for your YubiKey".to_string(),
         prompt: "PIN: ".to_string(),
         error: None,
     })?;
     return Ok(Some(pin));
     ```
     This eliminates the manual fallback code since `collect_pin()` handles it internally. Note the `?` propagates `PinentryError::Cancelled` as an anyhow error.
   - Remove the stdin fallback block (lines 57–66) from `collect_pin_if_needed()`.

   Then `pinentry.rs` has **no callers** and can be left as dead code until Task 12.9 deletes it.

**Testing:** `cargo build` compiles. `cargo test` passes. All 5 pinentry unit tests pass in their new location in `ui.rs`. The `collect_pin` function compiles and the fallback chain works (tested manually or via the existing `test_pinentry_discovery` pattern).

### [x] Task 12.4: Add credential collection functions to ui.rs

**What to change:**

1. **`src/ui.rs` — Add `collect_secret_value()`:**
   ```rust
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

           Ok(Zeroizing::new(first.into_bytes()))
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
   ```

2. **`src/ui.rs` — Add `collect_mgm_key()`:**
   ```rust
   /// Collect a management key as hex input from stdin.
   ///
   /// Prompts with read_hidden. Parses hex using PivManager::parse_mgm_key.
   pub fn collect_mgm_key(algorithm: yubikey::MgmAlgorithmId) -> Result<yubikey::MgmKey> {
       let line = read_hidden("Enter management key (hex): ")?;
       let trimmed = line.trim();

       if trimmed.is_empty() {
           bail!("Management key is required. No default is used.");
       }

       crate::piv::PivManager::parse_mgm_key(trimmed, algorithm)
           .context("Invalid management key")
   }
   ```
   Note: Unlike the existing `collect_mgm_key` in `device.rs`, this always uses `read_hidden()` (which internally handles TTY/pipe detection), simplifying the code.

3. **`src/ui.rs` — Add `collect_pin_if_needed()`:**
   ```rust
   /// Check if any enrolled connected device requires a PIN, and if so, collect it.
   ///
   /// Returns None if no PIN needed (all connected enrolled devices have PIN policy Never).
   pub fn collect_pin_if_needed(
       vault_path: &Path,
       piv: &PivManager,
   ) -> Result<Option<Zeroizing<String>>> {
       let vault = Vault::load_from(vault_path).context("Failed to load vault")?;
       let connected = piv.list_connected()
           .context("Failed to list connected YubiKeys")?;

       let needs_pin = vault.devices.iter().any(|enrolled| {
           connected.iter().any(|yk| {
               u32::from(yk.serial) == enrolled.serial
                   && yk.slot_info.as_ref()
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
   ```
   Note: This is cleaner than the current `device.rs` version because:
   - Uses `collect_pin()` which handles the pinentry→stdin fallback internally.
   - The stdin fallback now uses `read_hidden()` (echo disabled), fixing the security improvement noted earlier.

4. **Add necessary imports to `ui.rs`:**
   ```rust
   use std::path::Path;
   use yubikey::piv::PinPolicy;
   use crate::piv::PivManager;
   use crate::vault::Vault;
   ```

**Testing:** `cargo build` compiles. `cargo test` passes. Add a unit test for `collect_secret_value` in pipe mode (if feasible — may require integration test). At minimum, verify the functions compile and the module's public API matches the spec.

### [ ] Task 12.5: Migrate cli/init.rs to use ui:: functions

**What to change:**

1. **`src/cli/init.rs`** — Replace device selection (lines 46–66) with `ui::select()`:
   ```rust
   // Before (inline device selection):
   let selected_idx = if devices.len() == 1 {
       eprintln!("Found YubiKey with serial {}", ...);
       0
   } else {
       eprintln!("Multiple YubiKeys detected:");
       for (i, dev) in devices.iter().enumerate() {
           eprintln!("  [{}] Serial: {}", i + 1, ...);
       }
       eprint!("Select a device [1-{}]: ", devices.len());
       // ... stdin read ...
   };

   // After:
   let labels: Vec<String> = devices
       .iter()
       .map(|d| format!("Serial: {}", u32::from(d.serial)))
       .collect();
   let auto_msg = format!("Found YubiKey with serial {}", u32::from(devices[0].serial));
   let selected_idx = crate::ui::select(
       &labels,
       &format!("Select a device [1-{}]:", devices.len()),
       Some(&auto_msg),
   )?;
   ```
   Remove `use std::io::{self, BufRead, Write};` if no longer needed.

2. **`src/cli/init.rs`** — Replace key status messages (lines 73, 77) with `ui::status()`:
   ```rust
   // Before:
   eprintln!("Using existing key in slot.");
   eprintln!("No key found in slot. Generating a new ECC P-256 key...");
   // After:
   crate::ui::status("Using existing key in slot.");
   crate::ui::status("No key found in slot. Generating a new ECC P-256 key...");
   ```

3. **`src/cli/init.rs`** — Replace management key collection (line 81) with `ui::collect_mgm_key()`:
   ```rust
   // Before:
   let mgm_key = super::device::collect_mgm_key(to_mgm_algorithm(mgm_algorithm))
       .context("Failed to collect management key")?;
   // After:
   let mgm_key = crate::ui::collect_mgm_key(to_mgm_algorithm(mgm_algorithm))
       .context("Failed to collect management key")?;
   ```

4. **`src/cli/init.rs`** — Replace device name prompt (lines 88–102) with `ui::prompt_line()`:
   ```rust
   // Before (inline eprint + stdin read):
   eprint!("Enter a name for this device [YubiKey {}]: ", u32::from(serial));
   io::stderr().flush()?;
   let stdin = io::stdin();
   let name_line = stdin.lock().lines().next().unwrap_or(Ok(String::new()))?;
   let name = name_line.trim().to_string();
   let name = if name.is_empty() { format!("YubiKey {}", ...) } else { name };

   // After:
   let default_name = format!("YubiKey {}", u32::from(serial));
   let name = crate::ui::prompt_line(
       &format!("Enter a name for this device [{}]: ", default_name),
       Some(&default_name),
   )?;
   ```

5. **`src/cli/init.rs`** — Replace vault creation message (lines 127–132) with `ui::status()`:
   ```rust
   // Before:
   eprintln!(
       "Vault created at {} with device '{}' (serial {})",
       vault_path.display(), name, u32::from(serial)
   );
   // After:
   crate::ui::status(&format!(
       "Vault created at {} with device '{}' (serial {})",
       vault_path.display(), name, u32::from(serial)
   ));
   ```

6. **`src/cli/init.rs`** — Clean up imports:
   - Remove `use std::io::{self, BufRead, Write};` (no longer needed in this file).

**Testing:** `cargo build` compiles. `cargo test` passes. Integration tests (`cargo test --features integration`) still compile.

### [ ] Task 12.6: Migrate cli/device.rs to use ui:: functions

**What to change:**

1. **`src/cli/device.rs`** — Remove `collect_pin_if_needed()` function (lines 12–68). This function is now in `ui.rs`. (The caller in `main.rs` will be updated in Task 12.8.)

2. **`src/cli/device.rs`** — Remove `collect_mgm_key()` function (lines 70–100). This function is now in `ui.rs`.

3. **`src/cli/device.rs`** — Remove `read_line_hidden()` function (lines 102–128). This is replaced by `ui::read_hidden()`.

4. **`src/cli/device.rs` — `run_add()`:**
   - Replace `eprintln!("Decrypting master key using enrolled device...");` with `crate::ui::status("Decrypting master key using enrolled device...");` (line 264).
   - Replace `eprintln!("Found new YubiKey with serial {}", ...);` with `crate::ui::status(...)` (line 293).
   - Replace `eprintln!("Using existing key in slot.");` with `crate::ui::status(...)` (line 297).
   - Replace `eprintln!("No key found in slot. Generating a new ECC P-256 key...");` with `crate::ui::status(...)` (line 300).
   - Replace `collect_mgm_key(to_mgm_algorithm(mgm_algorithm))` with `crate::ui::collect_mgm_key(to_mgm_algorithm(mgm_algorithm))` (line 302).
   - Replace inline device name prompt (lines 314–328) with `crate::ui::prompt_line()`:
     ```rust
     let name = if let Some(n) = device_name {
         n.to_string()
     } else {
         let default_name = format!("YubiKey {}", u32::from(serial));
         crate::ui::prompt_line(
             &format!("Enter a name for this device [{}]: ", default_name),
             Some(&default_name),
         )?
     };
     ```
   - Replace final `eprintln!("Device '{}' (serial {}) enrolled successfully.", ...);` with `crate::ui::status(...)` (line 347).

5. **`src/cli/device.rs` — `run_remove()`:**
   - Replace last-device warning `eprintln!("WARNING: ...");` with `crate::ui::warn(...)` (line 389). Note: strip the `"WARNING: "` prefix since `ui::warn()` adds it automatically:
     ```rust
     crate::ui::warn(
         "This is the last enrolled device. \
          Removing it will make the vault permanently unrecoverable!"
     );
     ```
   - Replace last-device confirmation `eprint!("Type 'yes' to confirm removal: ");` + stdin read (lines 393–400) with:
     ```rust
     if !crate::ui::confirm_destructive("Type 'yes' to confirm removal: ")? {
         bail!("Removal cancelled.");
     }
     ```
   - Replace normal confirmation `eprint!("Remove device {} from vault? [y/N]: ", serial);` + stdin read (lines 402–409) with:
     ```rust
     if !crate::ui::confirm(&format!("Remove device {} from vault? [y/N]: ", serial), false)? {
         bail!("Removal cancelled.");
     }
     ```
   - Replace `eprintln!("Device '{}' (serial {}) removed.", ...);` with `crate::ui::status(...)` (line 416).
   - Replace `eprintln!("Note: The PIV key remains on the YubiKey. ...");` with `crate::ui::status(...)` (line 417).

6. **`src/cli/device.rs`** — Clean up imports:
   - Remove `use crate::pinentry` imports if any remain.
   - Remove `use std::io::{self, BufRead, Write};` (no longer needed, stdin reads are in ui.rs).
   - Keep `use std::io` only if still needed for other I/O.

**Testing:** `cargo build` compiles. `cargo test` passes. All device unit tests still pass (`test_device_list_format`, `test_device_remove_updates_vault`, `test_device_remove_nonexistent`).

### [ ] Task 12.7: Migrate cli/secret.rs to use ui:: functions

**What to change:**

1. **`src/cli/secret.rs`** — Remove `collect_secret_value()` function (lines 25–58). This function is now in `ui.rs`.

2. **`src/cli/secret.rs`** — Remove `read_secret_line()` function (lines 60–89). This is replaced by `ui::read_hidden()`.

3. **`src/cli/secret.rs` — `run_add()`:**
   - Replace `eprintln!("Decrypting master key...");` with `crate::ui::status("Decrypting master key...");` (line 104).
   - Replace `eprintln!("Secret '{}' already exists, updating ...");` with `crate::ui::status(...)` (line 109).
   - Replace inline description prompt (lines 123–133) with:
     ```rust
     let desc = if let Some(d) = description {
         d.to_string()
     } else {
         crate::ui::prompt_line("Description: ", None)?
     };
     ```
   - Replace `collect_secret_value()` call with `crate::ui::collect_secret_value()` (line 136).
   - Replace `eprintln!("Secret '{}' saved (version {}).", ...);` with `crate::ui::status(...)` (line 184).

4. **`src/cli/secret.rs` — `run_remove()`:**
   - Replace inline confirmation (lines 349–356) with:
     ```rust
     if !crate::ui::confirm(&format!("Remove secret '{}'? [y/N]: ", id), false)? {
         bail!("Removal cancelled.");
     }
     ```
   - Replace `eprintln!("Secret '{}' removed.", id);` with `crate::ui::status(...)` (line 362).

5. **`src/cli/secret.rs`** — Clean up imports:
   - Remove `use std::io::{self, BufRead, Read, Write};` — keep only what's needed (likely `io::Write` for `run_get` stdout output, `io` for `stdout()`).
   - Remove `use std::mem::MaybeUninit;` if no longer used.
   - Remove any `libc` imports used only by the removed functions.

**Testing:** `cargo build` compiles. `cargo test` passes. All 11 secret unit tests still pass (they use `add_non_interactive` / `get_non_interactive` / `remove_non_interactive` / `set_action_non_interactive` which bypass UI).

### [ ] Task 12.8: Migrate cli/unlock.rs, cli/rotate.rs, and main.rs

**What to change:**

1. **`src/cli/unlock.rs` — `run()`:**
   - Line 17: `eprintln!("No secrets configured...")` → `crate::ui::status("No secrets configured. Nothing to do.");`
   - Lines 24–25: `eprintln!("Dry run — showing planned actions:");` + `eprintln!();` → `crate::ui::status("Dry run — showing planned actions:");` + `crate::ui::blank_line();`
   - Line 47: `eprintln!("  [dry-run] {id}: {desc}");` → `crate::ui::status(&format!("  [dry-run] {id}: {desc}"));`
   - Lines 57–58: `eprintln!();` + `eprintln!("  {} secret(s) have no action configured.", no_action);` → `crate::ui::blank_line();` + `crate::ui::status(&format!("  {} secret(s) have no action configured.", no_action));`
   - Line 63: `eprintln!("Decrypting master key...");` → `crate::ui::status("Decrypting master key...");`
   - Line 71: `eprintln!();` → `crate::ui::blank_line();`
   - Line 74: `eprintln!("  [{}] {}: {}", icon, ...);` → `crate::ui::status(&format!("  [{}] {}: {}", icon, result.secret_id, result.message));`
   - Line 80: `eprintln!();` → `crate::ui::blank_line();`
   - Lines 81–84: `eprintln!("Summary: {} succeeded, ...");` → `crate::ui::status(&format!("Summary: {} succeeded, {} failed, {} skipped", succeeded, failed, summary.skipped));`

2. **`src/cli/unlock.rs` — `run_single()`:**
   - Line 113: `eprintln!("Decrypting master key...");` → `crate::ui::status("Decrypting master key...");`
   - Line 142: `eprintln!("Command succeeded: {}", ...);` → `crate::ui::status(&format!("Command succeeded: {}", action.join(" ")));`

3. **`src/cli/rotate.rs` — `run()`:**
   - Line 18: `eprintln!("Decrypting current master key...");` → `crate::ui::status("Decrypting current master key...");`
   - Line 22: `eprintln!("Decrypting {} secrets...", ...);` → `crate::ui::status(&format!("Decrypting {} secrets...", vault.secrets.len()));`
   - Line 52: `eprintln!("Generated new master key (id: {new_key_id})");` → `crate::ui::status(&format!("Generated new master key (id: {new_key_id})"));`
   - Line 80: `eprintln!("Re-encrypting master key for {} devices...", ...);` → `crate::ui::status(&format!("Re-encrypting master key for {} devices...", vault.devices.len()));`
   - Lines 100–103: `eprintln!("WARNING: Device '{}' ...connected but has no key in slot. Skipping.", ...);` → `crate::ui::warn(&format!("Device '{}' (serial {}) is connected but has no key in slot. Skipping.", device.name, device.serial));` (strip `WARNING:` prefix).
   - Lines 114–117: `eprintln!("  Updated device '{}' (serial {})", ...);` → `crate::ui::status(&format!("  Updated device '{}' (serial {})", device.name, device.serial));`
   - Lines 120–123: `eprintln!("WARNING: Device '{}' ... is not connected. It will lose access to the vault!", ...);` → `crate::ui::warn(&format!("Device '{}' (serial {}) is not connected. It will lose access to the vault!", device.name, device.serial));` (strip `WARNING:` prefix).
   - Lines 131–134: `eprintln!("Removing {} unreachable device(s) from vault.", ...);` → `crate::ui::status(&format!("Removing {} unreachable device(s) from vault.", skipped.len()));`
   - Line 145: `eprintln!("Master key rotation complete.");` → `crate::ui::status("Master key rotation complete.");`

4. **`src/main.rs`:**
   - Change all 6 occurrences of `cli::device::collect_pin_if_needed(&vault_path, &piv_mgr)?` to `ui::collect_pin_if_needed(&vault_path, &piv_mgr)?`.
   - The `eprintln!("Error: {e:#}")` in main error handling (line 20) stays — this is the top-level error reporter, not a UI status message.

5. **Clean up imports in `unlock.rs` and `rotate.rs`:**
   - Remove unused `io`-related imports if any.

**Testing:** `cargo build` compiles. `cargo test` passes. All existing tests (action, rotate, unlock) still pass.

### [ ] Task 12.9: Delete pinentry.rs and final cleanup

**What to change:**

1. **Delete `src/pinentry.rs`** entirely. All its functionality now lives in `src/ui.rs`.

2. **`src/main.rs`:**
   - Remove `mod pinentry;` declaration.

3. **`src/cli/mod.rs`:**
   - Remove the `init_logging()` re-export added in Task 12.1 (it's no longer called from anywhere outside `ui.rs`).

4. **`src/cli/device.rs`:**
   - Verify no remaining references to `crate::pinentry`.

5. **Verify all imports are clean:**
   - No file should import from `crate::pinentry`.
   - All `eprintln!`/`eprint!` in CLI files should be replaced (except `main.rs` error handler and stdout data output in `run_list`/`run_get`/`run_show`).
   - `io::stdin()` should only appear in `ui.rs` (for user interaction) and `action/cmd.rs` (for piping secrets to subprocesses).

6. **Update `CLAUDE.md`:**
   - Update module layout: remove `pinentry.rs` entry, add `ui.rs` entry with description:
     ```
     ├── ui.rs            User interaction: output, input, PIN/secret/mgm-key collection, pinentry
     ```
   - Update "Key design details" section: mention that all user-facing I/O goes through `ui::*` functions; PIN entry uses pinentry with stdin fallback via `ui::collect_pin()`.

7. **Update `DIVERGE.md`:**
   - Add entry documenting that PIN stdin fallback now uses echo-disabled input (via `ui::read_hidden` with `EchoGuard`), improving on the previous raw stdin read.
   - Add entry noting `find_pinentry()` changed from `pub` to private (implementation detail of `ui::collect_pin`).

**Testing:** `cargo build` compiles with no warnings about dead code in removed modules. `cargo test` passes. `cargo test --features integration` still compiles. Grep the codebase to verify:
- No remaining `mod pinentry` declaration.
- No remaining `crate::pinentry::` references.
- No remaining `cli::init_logging` calls (all should be `ui::init_logging`).
- `eprintln!` only appears in `main.rs` error handler and `ui.rs` implementation.
- `eprint!` only appears in `ui.rs` implementation.
- `io::stdin()` only appears in `ui.rs` and `action/cmd.rs`.
