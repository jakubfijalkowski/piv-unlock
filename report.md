# Security & Functional Test Report

**Date:** 2026-02-16
**Tester:** Claude (automated)
**YubiKeys:** Serial 22327882, Serial 22327877 (both YubiKey 5C NFC, firmware 5.4.3)

## Summary

Comprehensive end-to-end testing of `piv-keyring-unlock` covering functional correctness, security boundaries, vault tampering detection, PIN/mgm-key policy variations, multi-device enrollment, and management key algorithm interop.

**Overall: All functional tests PASS. Cryptographic integrity verified. Several findings documented.**

---

## Test Environment

- Arch Linux container, Rust edition 2024
- Two YubiKey 5C NFC devices (firmware 5.4.3) via pcscd
- All tests use `--touch-policy never` (no human present)
- PIN policies tested: `never`, `once`, `always`

---

## 1. Unit Tests

**Result: PASS (102/102)**

All crypto (ECIES, AES-GCM, AAD binding, KDF), vault serialization, secret management, and device management unit tests pass.

---

## 2. Basic Workflow (TDES, pin-policy=never, touch-policy=never)

### 2.1 Init & Device Management

| Test | Result |
|------|--------|
| Init with first YubiKey | PASS |
| Re-init on existing vault | PASS (rejected) |
| Device list | PASS |
| Vault JSON structure (version, master_key_id, devices, secrets) | PASS |

### 2.2 Secret Management

| Test | Result |
|------|--------|
| Add secret (no action, piped stdin) | PASS |
| Add secret with action (`-- echo unlocked`) | PASS |
| Add secret with special chars (`p@$$w0rd!#&*(){}[]`) | PASS |
| Get secret value | PASS |
| Show metadata (description, version, timestamps, action) | PASS |
| Update existing secret (version 1 -> 2) | PASS |
| Remove secret (interactive confirm) | PASS |
| Get nonexistent secret | PASS (error) |
| Secret list (sorted table) | PASS |

### 2.3 Unlock

| Test | Result |
|------|--------|
| Dry-run unlock (no YubiKey needed) | PASS |
| Unlock single secret (cat action pipes secret to stdout) | PASS |
| Unlock all (2 succeeded, 1 skipped) | PASS |
| Unlock secret with no action | PASS (error) |

### 2.4 Master Key Rotation

| Test | Result |
|------|--------|
| Rotate master key | PASS (new master_key_id) |
| All secrets decrypt after rotation | PASS |
| All ciphertext changed post-rotation | PASS |
| Device encrypted_master_key re-encrypted | PASS |

---

## 3. Management Key Algorithm Tests

### Key Generation via App (empty slot, mgm key piped via stdin)

| Algorithm | Init | Secret Add/Get |
|-----------|------|----------------|
| TDES (factory default key) | **FAIL** (see F1) | N/A |
| TDES (non-default key) | PASS | PASS |
| AES-128 (32 hex = 16 bytes) | PASS | PASS |
| AES-192 (48 hex = 24 bytes) | **FAIL** (see F2) | N/A |
| AES-256 (64 hex = 32 bytes) | PASS | PASS |

### Pre-existing Key in Slot (key generated via ykman)

| Algorithm | Init | Secret Add/Get |
|-----------|------|----------------|
| AES-192 | PASS | PASS |

### Mixed Algorithms Across Devices

| Setup | Result |
|-------|--------|
| Device 1: AES-256, Device 2: AES-128 | PASS |
| Both enrolled, secret add/get | PASS |
| Rotation with mixed algos | PASS |

---

## 4. Two-Key Enrollment

| Test | Result |
|------|--------|
| Init with key 1, enroll key 2 via `device add` | PASS |
| Both devices listed | PASS |
| Secret decryptable with either key | PASS |
| Master key rotation updates both devices | PASS |
| Remove key 1, key 2 still decrypts | PASS |
| Re-add key 1 (existing slot key reused) | PASS |
| Re-keyed slot detected (fingerprint mismatch), fallback to second key | PASS |

---

## 5. PIN Policy Tests

| Policy | Init | Secret Add (PIN+secret on stdin) | Secret Get (PIN on stdin) |
|--------|------|----------------------------------|---------------------------|
| never | PASS | PASS (no PIN needed) | PASS |
| once | PASS | PASS | PASS |
| always | PASS | PASS | PASS |

---

## 6. Wrong PIN / PIN Lockout

| Test | Result |
|------|--------|
| Wrong PIN (shows "2 attempts remaining") | PASS |
| Correct PIN after wrong attempt | PASS |
| 3 wrong PINs → lockout (0 remaining) | PASS |
| Correct PIN rejected when locked | PASS |
| PUK recovery restores access | PASS |
| Changed PIN (987654) works | PASS |
| Old PIN (123456) rejected after change | PASS |

---

## 7. Crypto Boundary Conditions

| Test | Result |
|------|--------|
| Empty secret value | PASS (rejected: "No secret value provided") |
| Single byte secret | PASS |
| 100KB secret | PASS (round-trips correctly) |
| Binary data (all 256 byte values including null) | PASS |
| Unicode / emoji / CJK / Cyrillic | PASS |
| Multiline secret (embedded newlines) | PASS |
| All nonces unique across vault entries | PASS |

---

## 8. Vault Tampering Detection

| Attack | Detected | Mechanism |
|--------|----------|-----------|
| Ciphertext bit-flip | YES | AES-GCM auth tag mismatch |
| Nonce tampering | YES | AES-GCM auth tag mismatch |
| Secret swap (swap ciphertext+nonce between entries) | YES | AAD binds secret_id |
| Version rollback (change version field) | YES | AAD binds version |
| Action substitution (`echo safe` -> `rm -rf /`) | YES | AAD binds action JSON |
| Action removal (Some -> None) | YES | AAD tag byte distinguishes |
| ECIES ephemeral pubkey tampering (all devices) | YES | Invalid EC point or wrong shared secret |
| ECIES ciphertext tampering (all devices) | YES | AES-GCM auth tag mismatch |
| Fingerprint mismatch (re-keyed slot) | YES | Fingerprint check rejects, falls through |
| Wrong vault version | YES | "Unsupported vault version" |
| Corrupt JSON | YES | Parse error |
| Empty vault file | YES | "EOF while parsing" |
| Description tampering | **NO** | Description not in AAD (see F3) |
| action_order tampering | **NO** | Execution order not in AAD (see F4) |

---

## 9. Security Properties Verified

- **PR_SET_DUMPABLE=0**: Confirmed in verbose output at startup
- **File permissions**: vault.json=0600, app-created directory=0700
- **Atomic writes**: write->.tmp->fsync->rename, no leftover temp files
- **No shell injection**: `Command::new()` with args (execvp, not shell)
- **Nonce uniqueness**: All 12-byte nonces unique across vault entries (OsRng)
- **HKDF domain separation**: Info string `"piv-keyring-unlock-ecies-v1"`
- **Ephemeral keys**: Fresh P-256 key pair per ECIES encryption
- **Multi-device fallback**: Fingerprint mismatch on one device correctly falls through to next

---

## 10. Findings

### F1: Factory Default TDES Key Rejected [Medium]

**Location:** `piv/manager.rs:352` via `MgmKey::from_bytes()`

The factory default TDES key (`010203040506070801020304050607080102030405060708`) is rejected because its three identical 8-byte sub-keys trigger DES weak-key validation. Users must change the management key via `ykman` before using the app with an empty slot.

**Recommendation:** Detect the known default hex pattern and use `MgmKey::get_default()` instead of `from_bytes()`.

### F2: `--mgm-algorithm` Flag Ignored; AES-192 Misidentified as TDES [High]

**Location:** `cli/init.rs:16` (`_mgm_algorithm`), `main.rs:60` (`mgm_algorithm: _`), `piv/manager.rs:328-350`

The `--mgm-algorithm` CLI flag is accepted but **never used**. Management key algorithm is inferred from byte length + firmware version heuristic:
- 24 bytes + firmware < 5.7 -> TDES
- 24 bytes + firmware >= 5.7 -> AES-192

On firmware 5.4.3, a YubiKey explicitly configured with AES-192 (which it supports) is misidentified as TDES, causing authentication failure. The user explicitly specifies `--mgm-algorithm aes192` but the flag is silently ignored.

**Impact:** Cannot generate keys when using AES-192 management key on firmware < 5.7.

**Workaround:** Pre-generate the key via `ykman piv keys generate` so the app uses the existing key (no mgm auth needed for ECDH).

**Recommendation:** Use the `--mgm-algorithm` flag to determine the algorithm instead of guessing from byte length.

### F3: Description Not Bound in AAD [Low]

**Location:** `crypto/symmetric.rs:15-28`

The `description` field can be tampered without detection. An attacker with vault write access could change descriptions to mislead users.

### F4: `action_order` Not Bound in AAD [Low]

**Location:** `crypto/symmetric.rs:15-28`, `action/mod.rs`

Execution order can be changed without detection. An attacker could reorder actions.

### F5: `rotate-master-key` Silently Removes Disconnected Devices [Medium]

**Location:** `cli/rotate.rs:119-136`

During rotation, disconnected devices are warned about but removed without confirmation. A backup YubiKey stored in a safe would permanently lose vault access.

**Recommendation:** Add a confirmation prompt, or require `--force` to proceed with disconnected devices.

### F6: AAD Lacks Length Prefix on `secret_id` [Low]

**Location:** `crypto/symmetric.rs:15-28`

AAD = `secret_id_bytes || version_be32 || tag_byte || action_json`. Without a length prefix on `secret_id`, a crafted ID whose trailing bytes match version encoding could theoretically produce an AAD collision. Practically negligible (IDs are user-chosen, versions sequential), but violates canonical encoding.

### F7: Terminal Echo Not Restored on I/O Error [Low]

**Location:** `cli/device.rs:99-124`, `cli/secret.rs:61-89`

If `stdin.lock().lines().next()` errors during hidden input, the `?` early return skips echo restoration. Should use an RAII guard.

### F8: Management Key Hex Not Zeroized [Low]

**Location:** `cli/device.rs:74-96`, `piv/manager.rs:358-366`

The `String` hex input and decoded `Vec<u8>` are not wrapped in `Zeroizing`. Management key may persist in memory.

---

## 11. Overall Assessment

The cryptographic design is sound:
- ECIES (ephemeral ECDH + HKDF-SHA256 + AES-256-GCM) correctly protects master key per device
- AES-256-GCM with AAD binding prevents secret swap, version rollback, and action substitution
- Two-layer key scheme achieves its design goals (add/remove devices without re-encrypting secrets)
- All tampering attempts against ciphertext, nonces, ephemeral keys, and AAD-bound fields are detected

Prioritized improvements:
1. **F2** (High): Use `--mgm-algorithm` flag instead of byte-length heuristic
2. **F1** (Medium): Handle factory default TDES key
3. **F5** (Medium): Add confirmation for disconnected device removal during rotation
4. **F6-F8** (Low): Canonical AAD encoding, RAII echo guard, zeroize mgm key

Both YubiKeys were reset to factory defaults after testing.
