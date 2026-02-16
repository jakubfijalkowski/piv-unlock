# Security & Functional Test Report

**Date:** 2026-02-16
**Tester:** Claude (automated)
**YubiKeys:** Serial 22327882, Serial 22327877 (both YubiKey 5C NFC 5.4.3)

## Summary

Comprehensive end-to-end testing of `piv-keyring-unlock` covering functional correctness, security boundaries, vault tampering detection, PIN/mgm-key policy variations, multi-device enrollment, and management key algorithm interop.

**Status: IN PROGRESS**

---

## Test Environment

- Arch Linux container, Rust edition 2024
- Two YubiKey 5C NFC devices (firmware 5.4.3) connected via pcscd
- All tests use `--touch-policy never` (no human present)
- PIN policies tested: `never`, `once`, `always`

---

## 1. Unit Tests

**Result: PASS (102/102)**

All crypto (ECIES, AES-GCM, AAD binding, KDF), vault serialization, secret management, and device management unit tests pass.

---

## 2. Basic Workflow (TDES mgm key, pin-policy=never, touch-policy=never)

### 2.1 Init

| Test | Result | Notes |
|------|--------|-------|
| Init with first YubiKey | PASS | Vault created, device enrolled |
| Re-init on existing vault | PASS | Correctly rejected with error |
| Device list shows enrolled key | PASS | Serial, name, enrolled date shown |
| Vault JSON structure | PASS | version=1, master_key_id, devices[1], secrets{} |

### 2.2 Secret Management

| Test | Result | Notes |
|------|--------|-------|
| Add secret (no action) | PASS | Piped via stdin, version=1 |
| Add secret with action | PASS | `-- echo unlocked` stored correctly |
| Add secret with special chars | PASS | `p@$$w0rd!#&*(){}[]` round-trips |
| Get secret value | PASS | Exact value returned |
| Show secret metadata | PASS | Description, version, timestamps, action shown |
| Update existing secret | PASS | Version incremented to 2 |
| Remove secret | PASS | Interactive confirmation, then removed |
| Get nonexistent secret | PASS | Error with correct message |
| Secret list | PASS | Sorted, formatted table |

### 2.3 Unlock

| Test | Result | Notes |
|------|--------|-------|
| Dry-run unlock | PASS | Shows planned actions without YubiKey use |
| Unlock single secret (cat action) | PASS | Secret piped to cat |
| Unlock all | PASS | 2 succeeded, 0 failed, 1 skipped (no-action) |
| Unlock secret with no action | PASS | Error: "has no action configured" |

### 2.4 Master Key Rotation

| Test | Result | Notes |
|------|--------|-------|
| Rotate master key | PASS | New master_key_id generated |
| Secrets decrypt after rotation | PASS | All 3 secrets return original values |
| Ciphertext changed | PASS | All secret ciphertexts differ post-rotation |
| Device encrypted_master_key changed | PASS | Re-encrypted for enrolled device |

---

## 3. Finding: Factory Default TDES Key Rejected

**Severity: Medium (UX issue)**

The factory default TDES management key (`010203040506070801020304050607080102030405060708`) is rejected by `MgmKey::from_bytes()` in the yubikey crate. This is because the default key has three identical 8-byte DES sub-keys, which triggers DES weak-key rejection.

**Impact:** Users cannot use the app immediately after a PIV reset without first changing the management key via `ykman`.

**Recommendation:** Use `MgmKey::get_default()` when the entered hex matches the known default, or document the requirement.

---

## 4. Management Key Algorithm Tests

*(in progress)*

## 5. Two-Key Enrollment

*(in progress)*

## 6. Security Tests

*(in progress)*
