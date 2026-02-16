# Security & Functional Test Report

**Date:** 2026-02-16
**YubiKey:** YubiKey 5C NFC, Serial 22327882, Firmware 5.4.3
**Platform:** Linux (Arch, container)
**Tester:** Automated (Claude Code)

---

## 1. Unit Tests

**Result: 102/102 PASS**

All unit tests pass, covering crypto (ECIES, AES-GCM, AAD binding, KDF), vault I/O, CLI parsing, action executor, pinentry protocol, and memory protection.

## 2. Integration Tests (YubiKey Required)

**Result: 121/121 PASS** (with `--test-threads=1` to avoid PCSC contention)

Covers key generation, ECDH with/without PIN, PIN verification, management key operations, slot inspection, full ECIES lifecycle with hardware, vault init, and more.

## 3. CLI End-to-End Tests (Default Credentials, PIN policy=never, touch=never)

| Test | Result | Notes |
|------|--------|-------|
| `init` (existing key in R1) | PASS | Key pre-generated via ykman (see finding F1) |
| Vault file permissions (0600) | PASS | `stat -c %a` confirms 600 |
| Vault structure valid | PASS | version=1, 1 device, fingerprint present |
| `secret add` / `secret get` roundtrip | PASS | Plaintext matches exactly |
| `secret list` / `secret show` | PASS | Metadata correct |
| `secret add` (update, version 1->2) | PASS | Version incremented, value updated |
| `secret add` with action (`-- cat`) | PASS | Action stored in metadata |
| `secret get` after set-action | PASS | Decryption works with action AAD |
| `unlock --dry-run` | PASS | Shows planned actions |
| `unlock` (single secret, action=cat) | PASS | Command executes |
| `unlock` (all secrets) | PASS | 1 succeeded, 0 failed, 1 skipped |
| `device list` | PASS | Correct format |
| `rotate-master-key` | PASS | New master_key_id, secrets still decrypt |
| Long secret (10,000 chars) | PASS | Roundtrips correctly |
| Special characters in secret | PASS | All special chars preserved |
| Unicode in secret | PASS | Emoji, CJK, Cyrillic preserved |
| Binary data (null bytes, 0xFF) | PASS | Raw bytes roundtrip correctly |

