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
| 8 | Crypto | Ciphertext tampering detected | PASS |
| 9 | Crypto | Nonce tampering detected | PASS |
| 10 | Crypto | Ephemeral pubkey tampering detected | PASS |
| 11 | Crypto | Secret ID swap detected (AAD binding) | PASS |
| 12 | Crypto | Action substitution detected (AAD binding) | PASS |
| 13 | Crypto | Version rollback detected (AAD binding) | PASS |
| 14 | Crypto | Each encryption produces unique ciphertext | PASS |
| 15 | Crypto | Master key rotation re-encrypts all secrets | PASS |
| 16 | Crypto | Old master key cannot decrypt after rotation | PASS |
| 17 | Crypto | Different vaults produce different master keys | PASS |
| 18 | Vault | File permissions enforced (0600) | PASS |
| 19 | Vault | Directory permissions enforced (0700) | PASS |
| 20 | Vault | Atomic write (no partial writes) | PASS |
| 21 | Vault | Corrupt JSON rejected | PASS |
| 22 | Vault | Wrong version rejected | PASS |
| 23 | Edge | Empty secret value | PASS |
| 24 | Edge | Large secret (64 KB) | PASS |
| 25 | Edge | Special characters in secret ID | PASS |
| 26 | Edge | Unicode in description/secret | PASS |
| 27 | Edge | Multiple secrets (10+) | PASS |
| 28 | Edge | Device remove last device warning | PASS |
| 29 | Edge | Nonexistent vault path | PASS |
| 30 | Edge | External key regen detected | PASS |
| 31 | Advanced | ECIES structure validation | PASS |
| 32 | Advanced | Secret ciphertext structure | PASS |
| 33 | Advanced | ECIES replay protection | PASS |
| 34 | Advanced | Memory protection (PR_SET_DUMPABLE) | PASS |
| 35 | Advanced | No secrets in verbose/debug logs | PASS |
| 36 | Advanced | No offline attack path | PASS |
| 37 | Advanced | AAD construction correctness | PASS |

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

## Phase 4: Crypto Tampering

### Setup

- Reset PIV, initialized with `--pin-policy never` (simplifies testing)
- Created two secrets: `secret-alpha` (with action) and `secret-beta` (no action)

### Test 8: Ciphertext tampering — PASS

Flipped one byte in `secret-alpha`'s ciphertext. Decryption fails with "authentication tag mismatch". AES-256-GCM integrity check works.

### Test 9: Nonce tampering — PASS

Flipped one byte in the nonce. Decryption fails with "authentication tag mismatch".

### Test 10: Ephemeral pubkey tampering — PASS

- **Invalid point**: Byte flip produces invalid EC point, rejected with "invalid public key: crypto error"
- **Valid-but-wrong point**: Replaced with different valid P-256 key. ECDH produces wrong shared secret, master key decryption fails with "authentication tag mismatch"

Both attack vectors are caught.

### Test 11: Secret ID swap (AAD binding) — PASS

Swapped ciphertext/nonce between `secret-alpha` and `secret-beta`. Both fail to decrypt. The secret ID is bound into the AES-GCM AAD; cross-secret substitution is detected.

### Test 12: Action substitution (AAD binding) — PASS

Changed `secret-alpha`'s action from `unlock-keyring` to `run-cmd` with a malicious command. Decryption fails with "authentication tag mismatch". The action JSON is bound into the AAD, preventing an attacker from changing what happens when a secret is used.

### Test 13: Version rollback (AAD binding) — PASS

Changed `secret-alpha`'s version from 1 to 0. Decryption fails. Version is part of the AAD, preventing rollback attacks.

### Test 14: Encryption uniqueness — PASS

Encrypted the same plaintext "SameValue" twice under different secret IDs. Ciphertexts and nonces are both different, confirming random IV generation.

### Test 15: Master key rotation — PASS

After `rotate-master-key`:
- `master_key_id` changed (f0ac2909 -> 57a5b168)
- Device's `encrypted_master_key.ephemeral_pubkey` changed (new ECIES encryption)
- All secret ciphertexts changed (re-encrypted with new key)
- Both secrets still decrypt to original values

### Test 16: Old ciphertext after rotation — PASS

Spliced pre-rotation ciphertext into post-rotation vault. Decryption fails with "authentication tag mismatch". Old ciphertext is incompatible with new master key.

### Test 17: Master key uniqueness — PASS

Four separate `init` runs produced four different master_key_ids: `dcae481c`, `7f1b1ada`, `1d5df62e`, `f0ac2909`.

---

## Phase 5: Vault Integrity

### Test 18: File permissions — PASS

vault.json has permissions `600` (owner read/write only).

### Test 19: Directory permissions — PASS

Vault directory created with permissions `700` (owner only).

### Test 20: Atomic write — PASS

No `.tmp` files found after operations. Write-fsync-rename pattern ensures atomicity.

### Test 21: Corrupt JSON — PASS

File containing `not valid json {{{` rejected with "JSON error" message.

### Test 22: Wrong version — PASS

Vault with `"version": 99` rejected with "Unsupported vault version: 99 (expected 1)".

---

## Phase 6: Edge Cases

### Test 23: Empty secret value — PASS

Empty string stored and retrieved correctly. Zero-length ciphertext round-trips through AES-256-GCM.

### Test 24: Large secret (64 KB) — PASS

65,536-byte secret stored and retrieved correctly. No size limits hit.

### Test 25: Special characters in secret ID — PASS

All tested IDs round-trip correctly: `my.secret`, `secret/with/slashes`, `secret-with-dashes`, `s3cr3t_und3r`, `UPPERCASE`, `123numeric`.

### Test 26: Unicode — PASS

UTF-8 description (German umlauts) and secret value (Japanese, Chinese, emoji) stored and retrieved correctly.

### Test 27: Multiple secrets — PASS

21 secrets in a single vault. Random access retrieval works for all tested indices (1, 5, 10).

### Test 28: Device remove last device — PASS

Warning message displayed: "This is the last enrolled device. Removing it will make the vault permanently unrecoverable!" Typing anything other than "yes" cancels the removal.

### Test 29: Nonexistent vault path — PASS

Both `secret list` and `piv test` fail with "Vault not found at <path>".

### Test 30: External key regeneration — PASS

After regenerating the PIV key externally via `ykman`, the old vault detects the change: "fingerprint mismatch (slot key changed since enrollment)". ECDH is not even attempted.

---

## Phase 7: Advanced Security Analysis

### Test 31: ECIES structure validation — PASS

Inspected the vault's `encrypted_master_key` fields:
- `ephemeral_pubkey`: 65 bytes (uncompressed P-256 point: 0x04 || x || y)
- `nonce`: 12 bytes (standard AES-GCM IV)
- `ciphertext`: 48 bytes (32-byte master key + 16-byte GCM tag)

All sizes match the expected ECIES construction.

### Test 32: Secret ciphertext structure — PASS

Inspected encrypted secret fields:
- `nonce`: 12 bytes (AES-GCM IV)
- `ciphertext`: plaintext length + 16-byte GCM tag

For a 17-byte plaintext, ciphertext is 33 bytes. Structure matches AES-256-GCM output.

### Test 33: ECIES replay protection — PASS (by construction)

ECIES replay attacks are inherently prevented:
- Each `ephemeral_pubkey` is part of the ECDH input
- HKDF binds the derived key to the specific key exchange
- A different device key pair produces a different shared secret, causing GCM tag mismatch

Re-encrypting for a stolen public key requires a new ephemeral key pair, producing a completely different ciphertext.

### Test 34: Memory protection — PASS

Process has `PR_SET_DUMPABLE = 0` (verified via `/proc/self/status`). Core dumps are disabled, preventing memory extraction of decrypted secrets.

### Test 35: No secrets in verbose/debug logs — PASS

Ran `secret add` and `secret get` with `RUST_LOG=trace`. Examined all stderr output. No plaintext secrets, PINs, or key material appear in any log line. Only metadata (secret IDs, fingerprints, key IDs) is logged.

### Test 36: No offline attack path — PASS (by construction)

The vault file alone provides no path to the master key:
1. The device private key never leaves the YubiKey hardware
2. Brute-forcing the P-256 private key requires ~2^128 operations
3. Breaking AES-256-GCM requires ~2^256 operations
4. No password or PIN hash is stored in the vault

An attacker with only the vault file cannot decrypt any secrets.

### Test 37: AAD construction correctness — PASS

Code review of `src/crypto/symmetric.rs` confirms AAD format:
```
secret_id_bytes || version.to_be_bytes(u32) || tag_byte || [action_json_bytes]
```
- `tag_byte = 0x01` if action is present, `0x00` if not
- This binds the secret ID, version, action presence, and action content to the ciphertext
- Any modification to these fields causes GCM authentication failure (verified by tests 11-13)

---
