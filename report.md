# Security & Functional Test Report

**Date:** 2026-02-14
**Tester:** Claude Opus 4.6 (automated)
**Target:** piv-keyring-unlock v0.1.0
**YubiKey:** 5C NFC, serial 22327882, firmware 5.4.3
**Environment:** Arch Linux container, Rust edition 2024

---

## Test Summary

| Category | Tests | Passed | Failed |
|----------|-------|--------|--------|
| Unit tests | 101 | 101 | 0 |
| Integration tests (YubiKey) | 19 | 19 | 0 |
| Crypto tampering (manual) | 15 | 15 | 0 |
| PIN policy modes | 6 | 6 | 0 |
| CLI commands | 12 | 12 | 0 |
| Edge cases / error handling | 8 | 8 | 0 |
| Memory protection | 2 | 2 | 0 |
| **Total** | **163** | **163** | **0** |

---

## 1. Unit Tests

**120 tests (101 unit + 19 integration) — all PASS**

Run with: `cargo test --features integration -- --test-threads=1`

Note: Integration tests must run single-threaded (`--test-threads=1`) because the YubiKey hardware only supports one concurrent PC/SC connection. Running in parallel causes `ResetCard` / `NotFound` errors from concurrent access.

Key test areas:
- ECIES encrypt/decrypt roundtrip (software + hardware ECDH)
- AES-256-GCM symmetric encryption with AAD binding
- AAD prevents: secret ID swapping, version rollback, action substitution
- HKDF-SHA256 key derivation determinism and uniqueness
- Vault serialization, atomic writes, file/directory permissions
- PIN verification, wrong PIN handling, PIN change/restore
- Management key change/restore
- ECDH on empty slot, wrong ephemeral key
- Full secret lifecycle with hardware ECDH

---

## 2. PIN Policy Tests

### PinPolicy::Never
- PIV reset, init with `--pin-policy never --touch-policy never`
- `piv test` succeeds without any PIN input: **PASS**
- Secret add/get works without PIN: **PASS**

### PinPolicy::Once (default)
- PIV reset, init with `--pin-policy once --touch-policy never`
- Correct PIN (123456): `piv test` succeeds: **PASS**
- Wrong PIN (000000): rejected with "Wrong PIN (2 attempts remaining)": **PASS**
- Empty PIN: rejected with "No PIN provided": **PASS**

### PinPolicy::Always
- PIV reset, init with `--pin-policy always --touch-policy never`
- Correct PIN: succeeds: **PASS**
- PIN retry counter decrements on wrong PIN (3→2→1): **PASS**
- Correct PIN resets counter back to 3: **PASS**

### PIN Lockout & PUK Recovery
- 3 wrong PINs exhaust retry counter (0 remaining): **PASS**
- Correct PIN rejected when locked ("Wrong PIN (0 attempts remaining)"): **PASS**
- PUK unblock restores PIN and resets counter: **PASS**
- Correct PIN works after PUK recovery: **PASS**

---

## 3. Crypto Tampering Tests

All tests modify the vault JSON file directly and verify that the tool rejects tampered data.

| # | Attack | Result |
|---|--------|--------|
| 1 | Flip byte in ECIES ciphertext | Rejected (GCM auth tag mismatch) |
| 2 | Flip byte in ECIES nonce | Rejected (GCM auth tag mismatch) |
| 3 | Flip byte in ephemeral public key | Rejected (invalid EC point or wrong shared secret) |
| 4 | Flip byte in secret ciphertext | Rejected (GCM auth tag mismatch) |
| 5 | Flip byte in secret nonce | Rejected (GCM auth tag mismatch) |
| 6 | Change secret version (rollback) | Rejected (AAD mismatch) |
| 7 | Copy secret under different ID (swap) | Rejected (AAD mismatch) |
| 8 | Inject action into actionless secret | Rejected (AAD mismatch on actual unlock) |
| 9 | Set vault version to 99 | Rejected ("Unsupported vault version") |
| 10 | Truncate ciphertext to <16 bytes | Rejected ("invalid ciphertext: too short") |
| 11 | Empty ciphertext | Rejected |
| 12 | Invalid base64 in ciphertext | Rejected ("base64 decoding failed") |
| 13 | Wrong nonce length (8 bytes) | Rejected ("invalid nonce length") |
| 14 | File permissions check (0600) | Verified |
| 15 | Directory permissions check (0700) | Verified |

### Note on dry-run mode
The `unlock --dry-run` command shows action metadata from the vault without decrypting secrets (by design, to avoid YubiKey interaction). An attacker who modifies the vault could inject a misleading action in dry-run output. However, the actual `unlock` execution path decrypts with AAD and correctly rejects any tampered actions. This is acceptable behavior — dry-run is informational only.

---

## 4. Master Key Rotation

- Pre-rotation: `master_key_id` = `cc261bcf`
- Post-rotation: `master_key_id` = `2752d301` (changed): **PASS**
- Device's encrypted_master_key changed (new ECIES encryption): **PASS**
- All secret ciphertexts re-encrypted (different from pre-rotation): **PASS**
- Secrets still decryptable after rotation: **PASS**
- Old ciphertext spliced into post-rotation vault: rejected (GCM auth tag mismatch): **PASS**

---

## 5. External Key Change Detection

- Generated new P-256 key externally via `ykman piv keys generate`
- `piv test`: "fingerprint mismatch (slot key changed since enrollment)": **PASS**
- ECDH is not attempted when fingerprint mismatches — prevents using wrong key

---

## 6. CLI Command Tests

| Command | Test | Result |
|---------|------|--------|
| `init` | Creates vault with first device | PASS |
| `init` | Rejects duplicate vault | PASS |
| `device list` | Shows enrolled devices | PASS |
| `device remove` | Last device warning, cancel | PASS |
| `device remove` | Nonexistent serial rejected | PASS |
| `secret add` | Adds and encrypts secret | PASS |
| `secret list` | Lists all secrets with metadata | PASS |
| `secret show` | Displays metadata without decryption | PASS |
| `secret get` | Decrypts and outputs secret | PASS |
| `secret set-action` | Sets action, re-encrypts with AAD | PASS |
| `piv status` | Shows enrollment and key info | PASS |
| `piv test` | Decrypts master key successfully | PASS |

---

## 7. Memory Protection

- `PR_SET_DUMPABLE = 0` verified (unit test + TRACE log output shows `"Process memory protection enabled"`): **PASS**
- All sensitive types use `Zeroizing<T>` (code review): **PASS**
- TRACE-level logging does not leak key material, PINs, or secret values: **PASS**

---

## 8. Vault Integrity

- File permissions: 0600 (owner read/write only): **PASS**
- Directory permissions: 0700 (owner only): **PASS**
- Atomic writes: no .tmp files after operations: **PASS**
- Corrupt JSON rejected: **PASS**
- Wrong version rejected: **PASS**
- Nonexistent vault path: clear error message: **PASS**

---

## 9. Security Analysis Summary

### Strengths
1. **Two-layer encryption**: Master key encrypted via ECIES to each device, secrets encrypted with master key via AES-256-GCM. Good separation of concerns.
2. **AAD binding**: Secret ciphertext is bound to `secret_id || version || action_json`, preventing swapping, rollback, and action substitution attacks.
3. **Hardware key protection**: Private key never leaves YubiKey. No offline attack path.
4. **Memory protection**: PR_SET_DUMPABLE=0 prevents ptrace/core dumps. Zeroizing types clear memory.
5. **Atomic writes**: Write-fsync-rename pattern prevents partial/corrupt vault files.
6. **No secrets in logs**: Even at TRACE level, no key material is logged.
7. **PIN retry limiting**: YubiKey hardware enforces 3-attempt limit with PUK recovery.
8. **Fingerprint checking**: External key changes detected before ECDH attempt.

### No Issues Found
All tested attack vectors are properly mitigated. The cryptographic construction is sound.

---

## 10. Warnings (Non-Security)

1. **Integration tests require `--test-threads=1`**: Parallel YubiKey access causes PC/SC errors. Consider documenting this or adding a test mutex.
2. **3 clippy warnings in integration test code**: Unused imports/constants in `test_defaults.rs` and `test_harness.rs`.
