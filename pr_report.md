# Full Code Review Report

**Date:** 2026-02-14
**Scope:** Full repository review of `piv-keyring-unlock`
**Methodology:** 10 parallel Opus review agents, each focused on a different angle

---

## Bugs Fixed

### 1. Dry-run sort no-op tiebreaker (unlock.rs:41)

**File:** `src/cli/unlock.rs:41`
**Severity:** LOW (harmless but confusing)

The dry-run sort had `a.cmp(&b).then_with(|| a.cmp(&b))` -- the inner `then_with` repeats the exact same comparison, making it a no-op. The outer `.then_with(|| a.0.cmp(b.0))` already handles the ID-based tiebreak correctly, so this was dead code from a copy-paste error.

**Fix:** Removed the redundant inner `then_with`.

---

### 2. `truncate()` panics on multi-byte UTF-8 (secret.rs:232-238)

**File:** `src/cli/secret.rs:232-238`
**Severity:** MEDIUM

The `truncate()` function used byte-level slicing `&s[..max - 3]` which panics if the byte position falls within a multi-byte UTF-8 character. Since descriptions come from user input and may contain emoji, CJK, or accented characters, this is a real crash risk in `secret list`.

**Fix:** Changed to use `char_indices()` for safe character-boundary truncation.

---

### 3. Vault temp file permissions and cleanup (vault/types.rs:188-198)

**File:** `src/vault/types.rs:188-198`
**Severity:** MEDIUM (security)

Three issues in `save_to()`:
- Temp file created with default umask (potentially world-readable 0644), briefly exposing vault data
- Permissions (0600) set *after* rename instead of *before*, creating a TOCTOU window
- No cleanup of temp file on error paths, leaving sensitive data on disk

**Fix:** Set 0600 permissions on the temp file immediately after creation and before writing data. Added error-path cleanup that removes the temp file if write, fsync, or rename fails.

---

### 4. `process::exit(1)` bypasses Zeroizing drop (unlock.rs:100-102)

**File:** `src/cli/unlock.rs:100-102`
**Severity:** MEDIUM (security)

`std::process::exit(1)` terminates without running destructors, so the `master_key` (`Zeroizing<[u8; 32]>`) on the stack wouldn't be securely zeroed. While PR_SET_DUMPABLE=0 mitigates this somewhat, it violates the project's security invariant.

**Fix:** Explicitly `drop(master_key)` before the `process::exit(1)` call.

---

### 5. Management key leaked in error message (piv/manager.rs:328-332)

**File:** `src/piv/manager.rs:328-332`
**Severity:** MEDIUM (security)

`parse_mgm_key()` included the full hex management key value in the error message: `"Invalid hex string for management key: {hex_string:?}"`. If this error propagates to stderr or logs, the key is exposed.

**Fix:** Removed the hex value from the error message; now says `"Invalid hex string for management key"`.

---

## Security Findings (Report Only)

These are security observations that were identified but not fixed, either because they require architectural changes, are documented design trade-offs, or have mitigating factors.

### S1. PIN/secret read from stdin without echo suppression

**Files:** `src/cli/device.rs:57-70`, `src/cli/secret.rs:57-60`, `src/cli/piv_cmds.rs:89-96`
**Severity:** MEDIUM

When pinentry is unavailable, PINs fall back to stdin with terminal echo enabled. The `secret add` command always reads from stdin, never using pinentry. The `get_secret()` function in `pinentry.rs` exists but is marked `#[allow(dead_code)]`.

**Assessment:** This is a known gap vs. the spec which says "All PINs and secrets collected via pinentry." The pinentry primary path is correctly implemented; the stdin fallback is a usability trade-off. Not changed because it would alter CLI functionality.

### S2. Decrypted plaintext not zeroized in ECIES decrypt

**File:** `src/crypto/ecies.rs:99-110`
**Severity:** LOW

In `decrypt_with_shared_secret`, the decrypted `Vec<u8>` is copied into a `Zeroizing<[u8; 32]>` but the original Vec is dropped without being zeroized. The master key temporarily exists unprotected on the heap.

**Assessment:** Real but low risk given PR_SET_DUMPABLE=0 protection. Fixing this requires wrapping the aes-gcm decrypt output in `Zeroizing`, which is a straightforward change but touches crypto internals. Noted for future hardening.

### S3. AES key schedule not zeroized in cipher object

**Files:** `src/crypto/ecies.rs:47,98`
**Severity:** LOW

`Aes256Gcm` internally copies the key material and does not implement `Zeroize`. This is a known limitation of the `aes-gcm 0.10` crate.

**Assessment:** Upstream limitation, not fixable in this codebase. Accept as residual risk.

### S4. HKDF with no salt

**File:** `src/crypto/kdf.rs:14-15`
**Severity:** LOW

HKDF uses `None` for salt. While acceptable per RFC 5869, using the concatenated public keys as salt would strengthen KDF per SEC 1 v2 ECIES recommendations.

**Assessment:** Acceptable as-is per RFC 5869. Would require changing the crypto interface to pass public keys down to the KDF, which is an architectural change.

### S5. `mlock` never called for sensitive memory

**File:** `src/memory.rs:26-51`
**Severity:** LOW

`mlock_buffer` and `munlock_buffer` are defined but never called. Sensitive key material could be swapped to disk.

**Assessment:** This is dead code from an incomplete feature. The mlock functions are correctly implemented but never integrated. On systems with swap enabled, this leaves key material vulnerable to swap-based forensics.

### S6. Predictable temp file path (potential symlink attack)

**File:** `src/vault/types.rs:189`
**Severity:** LOW

Temp file is always `vault.json.tmp` -- predictable. However, the vault directory should be 0700, limiting this attack surface to same-UID processes.

**Assessment:** Low risk given the 0700 directory permission. Would be fully mitigated by using `tempfile::NamedTempFile`.

### S7. AAD concatenation without length prefix

**File:** `src/crypto/symmetric.rs:15-28`
**Severity:** LOW

The AAD is constructed by simple concatenation of `secret_id || version || tag || action_json` without a length prefix on the variable-length `secret_id`. Theoretically allows ambiguity, though in practice the u32 constraint on version makes collisions infeasible.

**Assessment:** Theoretical concern. Fixing would require a vault format version bump (AAD change breaks existing ciphertexts).

### S8. ECIES encryption has no AAD (no recipient binding)

**File:** `src/crypto/ecies.rs:45-50`
**Severity:** LOW

ECIES ciphertext doesn't bind to device identity. While the ECDH shared secret inherently binds to the recipient's key, AAD would prevent ciphertext transplant between device entries.

**Assessment:** The fingerprint check in `decrypt_master_key` provides compensating control.

### S9. Rotate silently removes disconnected devices

**File:** `src/cli/rotate.rs:116-133`
**Severity:** MEDIUM

During master key rotation, disconnected enrolled devices are permanently removed with only a warning printed to stderr -- no confirmation prompt. A user rotating the key while their backup YubiKey is in a safe loses access for that device.

**Assessment:** This is a dangerous behavior that should ideally require explicit confirmation. Not fixed because it would change CLI functionality per the review rules, but this should be addressed in a future iteration.

### S10. `PR_SET_DUMPABLE` failure is non-fatal and silent

**File:** `src/memory.rs:5-15`
**Severity:** LOW

If `PR_SET_DUMPABLE` fails, the program logs a warning (at `warn` level, which is suppressed by default since the default filter is `error`) and continues. Memory protection is silently absent.

**Assessment:** Low risk since this only fails in unusual environments. The warning should arguably go to stderr unconditionally rather than through the log framework.

---

## Code Quality Observations (Not Fixed)

These are structural observations that don't warrant code changes under the "don't change functionalities" rule but are worth tracking for future refactoring.

### Q1. No PivManager trait -- prevents unit testing CLI logic

All CLI functions accept `&PivManager` concretely. This forces the project to maintain duplicated `*_non_interactive` test variants (~400+ lines) that reimplement business logic without hardware dependencies.

**Assessment:** Real architectural concern. Introducing a `PivOperations` trait would eliminate the test duplication, but it's a significant refactor beyond the scope of a review fix.

### Q2. `EncryptedSecret` reconstruction repeated 8+ times

The pattern `EncryptedSecret { nonce: entry.nonce.clone(), ciphertext: entry.ciphertext.clone() }` appears in 8 locations.

**Assessment:** Would be cleaner as a method `SecretEntry::encrypted_secret()` or by embedding `EncryptedSecret` in `SecretEntry` with `#[serde(flatten)]`. Not changed as it's working correctly and doesn't affect functionality.

### Q3. `action_json` serialization duplicated across 6+ locations

The AAD action JSON serialization pattern is repeated in `cli/secret.rs`, `cli/unlock.rs`, `cli/rotate.rs`, and `action/mod.rs`.

**Assessment:** Should be a method on `SecretEntry`. Not changed as it works correctly.

### Q4. Sort-by-action-order logic duplicated 3 times

Three independent implementations of the same ordering logic exist across `cli/unlock.rs` (dry-run and keyring) and `action/mod.rs`.

**Assessment:** Should use the existing `collect_ordered_secrets` from `action/mod.rs`. Not changed as it's a refactoring concern.

### Q5. Dead code: `ActionError` enum entirely unused

**File:** `src/action/error.rs`

The `ActionError` enum is defined but never used. The action executor uses `ActionResult` structs instead.

### Q6. Dead code: `Notifier` struct never integrated

**File:** `src/notify.rs`

The `Notifier` struct is implemented but never instantiated or called from any code path.

### Q7. Dead code: `get_secret` in pinentry never called

**File:** `src/pinentry.rs:106-109`

Available for secure secret collection but marked `#[allow(dead_code)]`.

### Q8. Dead code: `mlock_buffer`/`munlock_buffer` never called

**File:** `src/memory.rs:25-51`

Implemented but never integrated into the crypto flow.

### Q9. Double vault loading

`collect_pin_if_needed` loads the vault from disk, then every command function loads it again. The vault is deserialized twice per command.

### Q10. `init.rs` constructs PivManager internally

Unlike all other CLI commands that receive `&PivManager` from `main.rs`, the `init` command constructs its own, breaking the pattern.

---

## Spec Compliance Observations

### C1. `secret add` reads from stdin instead of pinentry (spec says pinentry)
### C2. `secret get` missing `--show` flag (spec says mask by default)
### C3. `set-action` uses `--action-type` flag instead of positional argument
### C4. `device add` missing `--pin-policy`, `--touch-policy`, `--mgm-algorithm` flags
### C5. `init` uses default management key without prompting (spec says pinentry prompt)
### C6. `action_order` is `i32` instead of spec's `u32`
### C7. `encrypt_secret`/`decrypt_secret` take `action_json: Option<&str>` instead of `Option<&SecretAction>`
### C8. Several spec deviations not documented in DIVERGE.md

**Assessment:** These are documented design decisions or deliberate simplifications. None were changed per the review rules.

---

## Positive Observations

The codebase demonstrates strong security practices:

1. Proper `Zeroizing<T>` usage for master keys and secret values throughout
2. AAD binding correctly prevents secret swapping, version rollback, and action substitution
3. Random nonces from `OsRng` for every encryption with length validation on decryption
4. Atomic vault writes (write-fsync-rename) prevent data corruption
5. No `unsafe` code in application logic (only in memory protection syscalls)
6. Generic crypto error messages don't leak information
7. Fingerprint verification during master key decryption detects re-keyed slots
8. Ephemeral key per ECIES encryption eliminates nonce reuse concerns
9. P-256 curve point validation via the `p256` crate
10. Thorough test coverage for crypto operations, AAD binding, and vault I/O
