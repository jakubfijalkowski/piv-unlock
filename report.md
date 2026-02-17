# piv-keyring-unlock Test Report

**Date:** 2026-02-17
**YubiKey:** 5C NFC, Serial 22327882, Firmware 5.4.3
**Environment:** Arch Linux container, Rust edition 2024

---

## 1. Unit Tests

**Result: PASS (106/106)**

All unit tests pass covering CLI parsing, ECIES, AES-256-GCM + AAD binding, vault I/O, atomic writes, file permissions (0600/0700), memory protection (PR_SET_DUMPABLE, mlock), and KDF.

## 2. Integration Tests

**Result: PASS (125/125)** (must run with `--test-threads=1` due to single YubiKey)

All 19 integration tests pass including hardware ECDH round-trip, PIN change/restore, mgm key change/restore, full secret lifecycle, wrong PIN detection, and empty/populated slot checks.

**Note:** Running integration tests with default parallelism causes failures due to concurrent access to the single YubiKey device. This is expected.

---

## 3. Basic Workflow (pin-policy=never, touch-policy=never)

| Test | Result |
|------|--------|
| Init vault (AES256 mgm) | PASS |
| Vault file permissions (0600) | PASS |
| Vault dir permissions (0700) | PASS |
| Vault JSON structure valid | PASS |
| Add secret (no action, piped stdin) | PASS |
| Get secret (round-trip matches) | PASS |
| Add secret with action (`echo received:`) | PASS |
| Secret list | PASS |
| Secret show (metadata, action, order) | PASS |
| Unlock single secret (action executed) | PASS |
| Unlock dry-run | PASS |
| Unlock all (succeeded/failed/skipped counts) | PASS |
| Device list | PASS |

---

## 4. PIN Policy Tests

| Policy | Init | Add (PIN+secret on stdin) | Get (PIN on stdin) |
|--------|------|---------------------------|--------------------|
| never | PASS | PASS (no PIN needed) | PASS |
| once | PASS | PASS | PASS |
| always | PASS | PASS | PASS |

### PIN Error Handling

| Test | Result |
|------|--------|
| Wrong PIN rejected ("2 attempts remaining") | PASS |
| Correct PIN after wrong PIN restores access | PASS |
| PIN counter restored to 3/3 after correct PIN | PASS |
| 3 wrong PINs -> lockout (0 remaining) | PASS |
| Correct PIN rejected when locked | PASS |
| PUK recovery restores access | PASS |
| Changed PIN works | PASS |
| Old PIN rejected after change | PASS |
| PIN change mid-session (vault still works) | PASS |

---

## 5. Management Key Algorithm Tests

| Algorithm | Init (key gen) | Secret Add/Get |
|-----------|----------------|----------------|
| TDES (factory default key) | **FAIL** (see ISSUE-1) | N/A |
| TDES (non-default key) | PASS | PASS |
| AES-128 (16 bytes) | PASS | PASS |
| AES-192 (24 bytes) | PASS | PASS |
| AES-256 (32 bytes) | PASS | PASS |

---

## 6. Custom Credentials

| Test | Result |
|------|--------|
| Custom PIN (987654) | PASS |
| Custom PUK (99887766) | PASS |
| Custom AES256 mgm key | PASS |
| Wrong mgm key during init | PASS (rejected: "Wrong management key") |
| Wrong mgm key hex | PASS (rejected) |

---

## 7. Vault Tampering / Security Tests

| Attack | Detected | Mechanism |
|--------|----------|-----------|
| Ciphertext bit-flip (secret) | YES | AES-GCM auth tag mismatch |
| Nonce tampering (secret) | YES | AES-GCM auth tag mismatch |
| Secret swap (swap ct+nonce between entries) | YES | AAD binds secret_id |
| Version rollback (change version field) | YES | AAD binds version |
| Action substitution (change action) | YES | AAD binds action JSON |
| Action removal (Some -> None) | YES | AAD tag byte 0x01 vs 0x00 |
| Action addition (None -> Some) | YES | AAD tag byte mismatch |
| ECIES ephemeral pubkey tampering | YES | Invalid EC point / wrong shared secret |
| ECIES ciphertext tampering | YES | AES-GCM auth tag mismatch |
| ECIES nonce tampering | YES | AES-GCM auth tag mismatch |
| Fingerprint mismatch (re-keyed slot) | YES | Fingerprint check rejects device |
| Re-keying slot invalidates vault | YES | New private key can't decrypt old ECIES |
| Wrong vault version (99) | YES | "Unsupported vault version" |
| Corrupt JSON | YES | Parse error |
| Empty vault file | YES | "EOF while parsing" |
| Re-init on existing vault | YES | "Vault already exists" |
| Description tampering | **NO** | Description not in AAD (see ISSUE-2) |
| action_order tampering | **NO** | Execution order not in AAD (see ISSUE-3) |

---

## 8. Edge Cases

| Test | Result |
|------|--------|
| Empty secret value | PASS (rejected: "No secret value provided") |
| Single byte secret | PASS |
| 100KB secret | PASS (round-trips correctly) |
| Binary data (all 256 byte values) | PASS |
| Unicode / emoji / CJK / Cyrillic | PASS |
| Multiline secret (embedded newlines) | PASS |
| Special characters (`p@$$w0rd!#&*(){}[]<>`) | PASS |
| Secret update (version 1 -> 2) | PASS |
| Remove secret | PASS |
| Remove nonexistent secret | PASS (error) |
| Get nonexistent secret | PASS (error) |
| Nonexistent vault file | PASS (error: "Vault not found") |
| Get secret with no enrolled devices | PASS (error) |
| Remove last device (destructive confirm) | PASS |
| Nonce uniqueness across vault entries | PASS (all unique) |

---

## 9. Master Key Rotation

| Test | Result |
|------|--------|
| Rotation succeeds | PASS |
| master_key_id changes | PASS |
| All secret ciphertexts change | PASS |
| Device ECIES ciphertext changes | PASS |
| Secret versions preserved | PASS |
| All secrets decrypt after rotation | PASS |
| Unlock works after rotation | PASS |
| Old master key can't decrypt (unit test) | PASS |

---

## 10. Security Properties Verified

- **PR_SET_DUMPABLE=0**: Confirmed in verbose output at startup
- **File permissions**: vault.json=0600, directory=0700
- **Atomic writes**: write->.tmp->fsync->rename, no leftover temp files
- **No shell injection**: `Command::new()` with args array (execvp, not shell)
- **Nonce uniqueness**: All 12-byte nonces unique across vault entries
- **HKDF domain separation**: Info string `"piv-keyring-unlock-ecies-v1"`
- **Ephemeral keys**: Fresh P-256 key pair per ECIES encryption (verified: two encryptions of same plaintext produce different ephemeral pubkeys and ciphertexts)
- **Zeroize**: All `MasterKey`, `SecretValue` types wrapped in `Zeroizing<T>`

---

## 11. Findings

### ISSUE-1: Factory Default 3DES Key Rejected [Medium]

**Location:** `piv/manager.rs` `parse_mgm_key()` -> `MgmKey::from_bytes()`

The factory default 3DES key (`010203040506070801020304050607080102030405060708`) has three identical 8-byte sub-keys, triggering the yubikey crate's DES weak-key check. Users must change the key via `ykman` before using the tool with `--mgm-algorithm tdes`.

**Recommendation:** Detect the default key pattern and use `MgmKey::get_default()`, or document the limitation.

### ISSUE-2: Description Not Bound in AAD [Low]

**Location:** `crypto/symmetric.rs:15-28`

The `description` field is not included in AAD. An attacker with vault write access could change descriptions to mislead users about what a secret is for.

### ISSUE-3: action_order Not Bound in AAD [Low]

**Location:** `crypto/symmetric.rs:15-28`, `action/mod.rs`

Execution order is not authenticated. An attacker could reorder actions (e.g., make a cleanup action run before the action it should follow).

### ISSUE-4: Rotate Silently Removes Disconnected Devices [Medium]

**Location:** `cli/rotate.rs:129-136`

During rotation, disconnected devices are warned about but removed without confirmation. A backup YubiKey stored in a safe would permanently lose vault access.

**Recommendation:** Require `--force` or interactive confirmation before removing disconnected devices.

### ISSUE-5: AAD Lacks Length Prefix on secret_id [Low]

**Location:** `crypto/symmetric.rs:15-28`

AAD = `secret_id_bytes || version_be32 || tag_byte || action_json`. Without a length prefix, a crafted ID whose trailing bytes match version encoding could theoretically collide. Practically negligible since IDs are user-chosen and versions are sequential.

### ISSUE-6: secret get Appends Newline to Binary Output [Low]

**Location:** `cli/secret.rs:193`

`run_get()` always appends `\n` after the output. For binary secrets piped to another process, this extra byte may corrupt data. Consider only adding newline when stdout is a TTY.

---

## 12. Overall Assessment

The cryptographic design is sound:
- ECIES (ephemeral ECDH + HKDF-SHA256 + AES-256-GCM) correctly protects the master key per device
- AES-256-GCM with AAD binding prevents secret swap, version rollback, and action substitution
- Two-layer key scheme works correctly (add/remove devices without re-encrypting secrets, change secrets without re-encrypting per device)
- All tampering attempts against ciphertext, nonces, ephemeral keys, and AAD-bound fields are detected
- Memory protection, file permissions, and atomic writes are properly implemented

Prioritized improvements:
1. **ISSUE-1** (Medium): Handle factory default TDES key
2. **ISSUE-4** (Medium): Confirm before removing disconnected devices during rotation
3. **ISSUE-2/3** (Low): Include description and action_order in AAD
4. **ISSUE-5/6** (Low): Length-prefix AAD, conditional newline on get output

YubiKey was reset to factory defaults after testing.
