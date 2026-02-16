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
