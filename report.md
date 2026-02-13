# Security Testing Report

**Date:** 2026-02-13
**Tester:** Claude Opus 4.6 (automated)
**Target:** piv-keyring-unlock v0.1.0
**YubiKey:** 5C NFC, serial 22327882, firmware 5.4.3

---

## Test Matrix

| # | Category | Test | Result |
|---|----------|------|--------|
| 1 | PIN Policy | PinPolicy::Never — ECDH without PIN | PASS |
| 2 | PIN Policy | PinPolicy::Never — PIN not prompted | PASS |
| 3 | PIN Policy | PinPolicy::Once — ECDH requires PIN | PASS |
| 4 | PIN Policy | PinPolicy::Once — wrong PIN rejected | PASS |
| 5 | PIN Policy | PinPolicy::Once — retry counter decrements | PASS |
| 6 | PIN Policy | PinPolicy::Once — correct PIN resets counter | PASS |
| 7 | PIN Policy | PinPolicy::Always — PIN required every time | PASS |
| 8 | Crypto | Ciphertext tampering detected | |
| 9 | Crypto | Nonce tampering detected | |
| 10 | Crypto | Ephemeral pubkey tampering detected | |
| 11 | Crypto | Secret ID swap detected (AAD binding) | |
| 12 | Crypto | Action substitution detected (AAD binding) | |
| 13 | Crypto | Version rollback detected (AAD binding) | |
| 14 | Crypto | Each encryption produces unique ciphertext | |
| 15 | Crypto | Master key rotation re-encrypts all secrets | |
| 16 | Crypto | Old master key cannot decrypt after rotation | |
| 17 | Crypto | Different vaults produce different master keys | |
| 18 | Vault | File permissions enforced (0600) | |
| 19 | Vault | Directory permissions enforced (0700) | |
| 20 | Vault | Atomic write (no partial writes) | |
| 21 | Vault | Corrupt JSON rejected | |
| 22 | Vault | Wrong version rejected | |
| 23 | Edge | Empty secret value | |
| 24 | Edge | Large secret (64 KB) | |
| 25 | Edge | Special characters in secret ID | |
| 26 | Edge | Unicode in description/secret | |
| 27 | Edge | Multiple secrets (10+) | |
| 28 | Edge | Device remove last device warning | |
| 29 | Edge | Nonexistent vault path | |
| 30 | Edge | Re-init same slot overwrites key | |

---

## Phase 1: PinPolicy::Never

### Setup

- Reset PIV to factory defaults (`ykman piv reset --force`)
- Initialized with `--pin-policy never`
- Verified slot shows `PIN policy: Never`

### Test 1: ECDH without PIN — PASS

`piv test` succeeds with no stdin input. Master key decrypted successfully.

### Test 2: No PIN prompt in Never mode — PASS

Stderr output contains no "YubiKey PIN:" prompt. `collect_pin_if_needed` detects PinPolicy::Never and skips PIN collection.

### Test 2b: Secret add/get without PIN — PASS

Full secret lifecycle (add, get) works with no PIN input required.

---

## Phase 2: PinPolicy::Once (default)

### Setup

- Reset PIV, initialized with default policy
- Verified slot shows `PIN policy: Once`

### Test 3: ECDH requires PIN — PASS

Without stdin: exits with "No PIN provided." With correct PIN (123456): succeeds.

### Test 4: Wrong PIN rejected — PASS

PIN "000000" rejected with "Wrong PIN (2 attempts remaining)".

### Test 5: Retry counter decrements — PASS

First wrong PIN: 2 remaining. Second wrong PIN: 1 remaining. Counter correctly decrements from 3.

### Test 6: Correct PIN resets counter — PASS

After reducing counter to 1, correct PIN succeeded. Next wrong PIN showed "2 attempts remaining", proving counter reset to 3.

---

## Phase 3: PinPolicy::Always

### Setup

- Reset PIV, initialized with `--pin-policy always`
- Verified slot shows `PIN policy: Always`

### Test 7: PIN required every time — PASS

Without PIN: fails. With PIN: succeeds. Repeated with PIN: succeeds again. Each invocation correctly requires PIN.

---
