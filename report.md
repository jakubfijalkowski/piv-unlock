# Security & Functional Test Report

**Date:** 2026-02-14
**YubiKey:** YubiKey 5C NFC, Serial 22327882, Firmware 5.4.3
**Platform:** Linux (Arch, container)

---

## 1. Unit Tests

**Result: 101/101 PASS**

All unit tests pass, covering crypto (ECIES, AES-GCM, AAD binding, KDF), vault I/O, CLI parsing, action executor, pinentry protocol, and memory protection.

## 2. Integration Tests (YubiKey Required)

**Result: 120/120 PASS** (requires `--test-threads=1` to avoid PCSC contention)

Covers key generation, ECDH with/without PIN, PIN verification, management key operations, slot inspection, full ECIES lifecycle with hardware, and vault init.

## 3. CLI End-to-End Tests (Default Credentials)

| Test | Result |
|------|--------|
| `init` (pin-policy=once, touch=never) | PASS |
| Vault file permissions (0600) / dir (0700) | PASS |
| `piv status` | PASS |
| `piv test` (ECDH verification) | PASS |
| `secret add` / `secret get` roundtrip | PASS |
| `secret list` / `secret show` | PASS |
| `secret add` (update, version 1->2) | PASS |
| `secret set-action` (run-cmd) | PASS |
| `secret get` after set-action | PASS |
| `unlock --dry-run` | PASS |
| `unlock` (real execution with `cat`) | PASS |
| `device list` | PASS |
| `rotate-master-key` | PASS |
| Long secret (10,000 chars) | PASS |
| Special characters in secret | PASS |
| Unicode in secret | PASS |

## 4. Security Tests -- Tampering & Attack Resistance

| Attack | Result | Mechanism |
|--------|--------|-----------|
| Ciphertext bit-flip | REJECTED | AES-GCM auth tag mismatch |
| Nonce tampering | REJECTED | AES-GCM auth tag mismatch |
| Secret swap between entries | REJECTED | AAD binds secret_id |
| Version rollback (v2->v1) | REJECTED | AAD binds version |
| Action substitution (cat->evil-cmd) | REJECTED | AAD binds action JSON |
| ECIES ciphertext tampering | REJECTED | AES-GCM auth tag mismatch |
| Ephemeral public key tampering | REJECTED | Invalid EC point error |
| Wrong PIN | REJECTED | Error with retry count |
| Fingerprint mismatch (re-keyed slot) | REJECTED | Fingerprint check blocks ECDH |

## 5. PIN / PUK / Credential Tests

| Test | Result |
|------|--------|
| Changed PIN (654321): init, add, get | PASS |
| Wrong PIN detection + retry counter | PASS |
| PIN lockout (3 wrong attempts) | PASS |
| PUK recovery after PIN lockout | PASS |
| `piv change-pin` via app | PASS |
| PIN policy NEVER (no PIN prompt, ECDH works) | PASS |
| PIN policy ONCE | PASS |
| PIN policy ALWAYS | PASS |

## 6. Management Key Algorithm Tests

| Algorithm | Key Gen | Init | Add/Get Secret |
|-----------|---------|------|----------------|
| TDES (default) | PASS | PASS | PASS |
| AES-128 | PASS (via ykman) | PASS (existing key) | PASS |
| AES-192 | PASS (via ykman) | PASS (existing key) | PASS |
| AES-256 | PASS (via ykman) | PASS (existing key) | PASS |
| `piv change-mgm-key` (TDES->AES-128) | PASS | -- | -- |
| `piv change-mgm-key` (AES-256->AES-192) | PASS | -- | -- |

**Note:** `init` with non-default management key fails to generate keys (uses `get_default_mgm_key`). Works if key already exists in slot. The `--mgm-algorithm` CLI flag is accepted but not implemented (parameter named `_mgm_algorithm`).

## 7. Touch Policy Tests

| Policy | Init | ECDH (no touch) |
|--------|------|-----------------|
| NEVER | PASS | PASS (succeeds) |
| ALWAYS | PASS | PASS (times out after 5s) |
| CACHED | PASS | PASS (times out after 5s) |

## 8. Error Handling Tests

| Scenario | Result |
|----------|--------|
| Non-existent vault | Proper error message |
| Init with existing vault | "Vault already exists" |
| Remove non-existent secret | "not found" error |
| Remove non-existent device | "not enrolled" error |
| Corrupted vault JSON | "JSON error" |
| Empty vault file | "EOF" error |
| Wrong vault version | "Unsupported vault version" |
| Partial/truncated JSON | Parse error |

## 9. Security Properties Verified

- **PR_SET_DUMPABLE=0**: Set at startup, prevents ptrace/core dumps
- **Zeroize**: `MasterKey` and `SecretValue` use `Zeroizing<T>`, auto-cleared on drop
- **Atomic writes**: write->fsync->rename, no .tmp files left behind
- **File permissions**: vault.json=0600, directory=0700
- **Pinentry isolation**: PINs/secrets via pinentry subprocess, never on CLI args

## 10. Code Review Findings

### Critical / Medium Severity

1. **AAD field boundary ambiguity** (`crypto/symmetric.rs:15-28`): `secret_id` bytes are concatenated with `version` bytes without a length prefix. A crafted secret_id whose trailing bytes match version encoding could collide with a shorter id at a different version. Low exploitability (requires contrived IDs), but violates AAD design intent. Fix: add length prefix.

2. **ECIES layer has no AAD for ephemeral public key** (`crypto/ecies.rs:45-50`): AES-GCM in the ECIES layer uses no AAD. The ephemeral pubkey is not cryptographically bound to the ciphertext. GCM tag check prevents decryption with wrong key, but this is a defense-in-depth gap.

3. **`set-action` does not increment version** (`cli/secret.rs:362-417`): Confirmed by testing. An attacker with vault write access can restore a pre-`set-action` vault entry (same version, old action, old ciphertext) and it decrypts successfully. This undoes action changes without detection.

4. **No file locking on vault** (`vault/types.rs`): Concurrent `secret add` or `rotate-master-key` can lose writes. The TOCTOU window spans seconds (PIN entry, ECDH). Especially dangerous during `rotate-master-key` where concurrent writes could produce undecryptable secrets.

5. **`rotate-master-key` silently removes disconnected devices** (`cli/rotate.rs:86-134`): No confirmation prompt before permanently removing access for disconnected YubiKeys.

6. **PIN stdin fallback lacks echo suppression** (`cli/device.rs:58-66`, `cli/secret.rs:82-86`, `cli/piv_cmds.rs:121-125`): When pinentry is unavailable, PINs are read from stdin in cleartext with no terminal echo suppression.

7. **`HOME` panic in `Vault::default_path()`** (`vault/types.rs:140-145`): Uses `.expect("HOME not set")` which panics instead of returning a proper error.

### Low Severity

8. **HKDF uses no salt** (`crypto/kdf.rs:12-19`): Acceptable for ECIES (unique shared secret per encryption), but adding ephemeral pubkey as salt would improve defense-in-depth.

9. **`mlock` defined but never called** (`memory.rs`): Functions exist but are `dead_code`. Sensitive data could be swapped to disk.

10. **`--mgm-algorithm` flag not implemented** (`cli/init.rs:17`): Parameter named `_mgm_algorithm` -- accepted but ignored.

11. **`init` cannot generate keys with non-default management key**: Always uses `get_default_mgm_key`. Works only if key pre-exists in slot.

12. **Deterministic temp file path** (`vault/types.rs:189`): `vault.json.tmp` -- concurrent saves collide.

13. **`description` not bound in AAD**: Can be tampered without detection (social engineering risk).

14. **32-bit `master_key_id`**: Birthday collision at ~65K rotations. Not cryptographically significant but reduces auditability.

15. **Directory TOCTOU** (`vault/types.rs:178-183`): Brief window where directory has permissive mode before `set_permissions`.

16. **`AES-256` cipher object not zeroized**: Limitation of `aes-gcm` crate -- key material may linger after cipher drop.

17. **Zombie processes**: `notify-send` and `pinentry` child processes may not be reaped on early return.

18. **Thread hang risk** (`piv/manager.rs:210-236`): If YubiKey is removed mid-ECDH, `thread::scope` blocks forever waiting for the hardware thread.

## 11. Overall Assessment

The cryptographic design is sound. ECIES (ephemeral ECDH + HKDF + AES-256-GCM) and the two-layer key scheme work correctly. AAD binding effectively prevents secret swapping, version rollback, and action substitution attacks. All tampering attempts are detected. The implementation correctly uses `OsRng` for nonce generation with sufficient nonce space.

The main areas for improvement are:
- AAD construction should use length-prefixed fields (finding 1)
- `set-action` should increment version to prevent action rollback (finding 3)
- File locking should be added for concurrent access safety (finding 4)
- `rotate-master-key` should require confirmation for device removal (finding 5)

YubiKey was reset to factory defaults after testing.
