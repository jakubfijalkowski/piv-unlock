# piv-keyring-unlock Test Report

**Date:** 2026-02-17
**YubiKey:** 5C NFC, Serial 22327882, Firmware 5.4.3
**Environment:** Arch Linux container, Rust edition 2024

---

## 1. Unit Tests

**Result: PASS (106/106)**

All unit tests pass covering:
- CLI parsing (all commands, subcommands, global options)
- Crypto: ECIES encrypt/decrypt round-trip, AAD binding, nonce validation, corrupted ciphertext detection
- Symmetric: AES-256-GCM round-trip, AAD prevents swapping/rollback/action substitution
- Vault: serialize/deserialize, atomic writes, file permissions (0600), directory permissions (0700)
- Memory: PR_SET_DUMPABLE, mlock
- KDF: deterministic output, correct length

## 2. Factory Default Tests (pin-policy=never)

**Setup:** PIV reset, mgm key changed to AES256 (factory 3DES default key rejected -- see ISSUE-1).

| Test | Result |
|------|--------|
| Init vault (pin=never, touch=never, aes256 mgm) | PASS |
| Vault file permissions (0600) | PASS |
| Vault dir permissions (0700) | PASS |
| Vault structure valid (version=1, 1 device, fingerprint) | PASS |
| Add secret (no action) | PASS |
| Get secret (round-trip matches) | PASS |
| Add secret with action (`echo received:`) | PASS |
| Secret list (formatting, both secrets shown) | PASS |
| Secret show (metadata, action, order) | PASS |
| Unlock single secret (action executed) | PASS |
| Unlock dry-run (no execution, shows plan) | PASS |
| Unlock all (1 succeeded, 0 failed, 1 skipped) | PASS |
| Device list | PASS |

## 3. PIN Policy Tests

### pin-policy=once (AES256 mgm key)
| Test | Result |
|------|--------|
| Init vault | PASS |
| Add secret (PIN piped via stdin) | PASS |
| Get secret (PIN piped via stdin) | PASS |
| Wrong PIN rejected ("2 attempts remaining") | PASS |
| Correct PIN after wrong PIN restores access | PASS |
| PIN counter restored to 3/3 after correct PIN | PASS |

### pin-policy=always (AES128 mgm key)
| Test | Result |
|------|--------|
| Init vault | PASS |
| Add secret (PIN required per operation) | PASS |
| Get secret (PIN required per operation) | PASS |

## 4. Management Key Algorithm Tests

Testing in progress...

## 5. Custom PIN/PUK/Management Key Tests

Testing in progress...

## 6. Security Tests

Testing in progress...

## 7. Edge Cases

Testing in progress...

## 8. Master Key Rotation

Testing in progress...

## Known Issues

### ISSUE-1: Factory default 3DES management key rejected
**Severity:** Medium
**Description:** The factory default 3DES management key (`010203040506070801020304050607080102030405060708`) is rejected by `MgmKey::from_bytes()` as a weak key. All three 8-byte sub-keys are identical (`0102030405060708`), making it effectively single DES.
**Impact:** Users with factory-default YubiKeys cannot use `--mgm-algorithm tdes` with the default key. They must first change the management key via `ykman`.
**Recommendation:** Detect the known default hex pattern and use `MgmKey::get_default()` instead, or document the requirement to change the key first.
