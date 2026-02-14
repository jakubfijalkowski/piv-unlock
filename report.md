# Security & Functional Test Report

**Date:** 2026-02-14
**YubiKey:** YubiKey 5C NFC, Serial 22327882, Firmware 5.4.3
**Platform:** Linux (Arch, container)

---

## 1. Unit Tests

**Result: 101/101 PASS**

All unit tests pass, covering:
- Crypto: ECIES roundtrip, corrupted ciphertext detection, wrong shared secret detection, AAD binding (swap, rollback, action substitution)
- Symmetric: encrypt/decrypt roundtrip, AAD prevents swapping/rollback/action-change
- KDF: deterministic output, different inputs produce different keys
- Vault: serialization, atomic writes, file/directory permissions, load/save roundtrip
- CLI parsing: all subcommands and options
- Action executor: ordering, dry-run, failure continuation
- Pinentry: assuan protocol formatting, escaping
- Memory: PR_SET_DUMPABLE, mlock

## 2. Integration Tests (YubiKey Required)

**Result: 120/120 PASS** (single-threaded; parallel execution causes YubiKey contention — 7 failures from device contention, not bugs)

Integration tests cover:
- Key generation in slot R20
- ECDH with and without PIN
- PIN verification (correct and wrong)
- Management key change and restore
- Slot checking (empty and populated)
- Full ECIES lifecycle with hardware ECDH
- Vault init (creates vault, rejects duplicate)

**Note:** Tests must run with `--test-threads=1` to avoid PCSC contention on a single YubiKey. This is expected behavior, not a bug.

## 3. CLI End-to-End Tests (Default Credentials)

All tests use factory-default PIN (123456), PUK (12345678), and TDES management key.

| Test | Result | Notes |
|------|--------|-------|
| `init` (PIN policy=once, touch=never) | PASS | Vault created, key generated in R1 |
| Vault file permissions (0600) | PASS | Owner-only read/write |
| Vault directory permissions (0700) | PASS | Owner-only |
| `piv status` | PASS | Shows enrolled device, fingerprint, policies |
| `piv test` (ECDH verification) | PASS | Master key decrypted successfully |
| `secret add` | PASS | Secret encrypted and stored |
| `secret get` (decrypt) | PASS | Returns original plaintext |
| `secret list` | PASS | Shows all secrets with metadata |
| `secret show` (metadata only) | PASS | No decryption needed |
| `secret add` (update existing) | PASS | Version incremented (1→2) |
| `secret set-action` (run-cmd) | PASS | Action stored, secret re-encrypted with new AAD |
| `secret get` after set-action | PASS | Decryption works with updated AAD |
| `unlock --dry-run` | PASS | Shows planned actions without YubiKey |
| `unlock` (real execution) | PASS | Runs `cat` with secret on stdin |
| `device list` | PASS | Shows enrolled devices |
| `rotate-master-key` | PASS | Key ID changed, all secrets re-encrypted, still decryptable |

## 4. Security Tests — Tampering & Attack Resistance

| Attack | Result | Detection Mechanism |
|--------|--------|---------------------|
| Ciphertext bit-flip | REJECTED | AES-GCM authentication tag mismatch |
| Nonce tampering | REJECTED | AES-GCM authentication tag mismatch |
| Secret swap (swap ciphertext between secrets) | REJECTED | AAD binding includes secret_id |
| Version rollback (v2→v1) | REJECTED | AAD binding includes version |
| Action substitution (cat→evil-command) | REJECTED | AAD binding includes action JSON |
| ECIES ciphertext tampering | REJECTED | AES-GCM tag mismatch on master key decryption |
| Ephemeral public key tampering | REJECTED | Invalid EC point / crypto error |
| Wrong PIN | REJECTED | "Wrong PIN (N attempts remaining)" |
| PIN retry counter | WORKS | Decremented on wrong PIN, reset on correct PIN |

## 5. Security Properties Verified

- **PR_SET_DUMPABLE=0**: Set at startup, prevents ptrace/core dumps
- **Zeroize**: MasterKey (`Zeroizing<[u8;32]>`) and SecretValue (`Zeroizing<Vec<u8>>`) auto-cleared on drop
- **Atomic writes**: write→fsync→rename pattern, no .tmp files left behind
- **File permissions**: vault.json=0600, directory=0700
- **Pinentry isolation**: PINs/secrets collected via pinentry subprocess, never on CLI args or logged

## 6. Tests with Changed PIN/PUK/Management Key

*(Testing in progress...)*

## 7. PIN Policy Tests

*(Testing in progress...)*

## 8. Management Key Algorithm Tests

*(Testing in progress...)*
