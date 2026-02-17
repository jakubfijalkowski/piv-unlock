# piv-keyring-unlock

A CLI tool that uses YubiKey PIV smartcard operations to protect secrets (such as GNOME Keyring unlock passwords) via hardware-bound encryption. Secrets are encrypted so that only a physically present, enrolled YubiKey can decrypt them.

## How it works

`piv-keyring-unlock` stores secrets in an encrypted vault file. Decryption requires a YubiKey to perform an ECDH key agreement in hardware -- the private key never leaves the YubiKey. Multiple YubiKeys can be enrolled, and multiple secrets can be stored, without combinatorial re-encryption (see [Security model](#security-model) below).

A typical use case is automatic GNOME Keyring unlock at login: store your keyring password with an unlock action, and run `piv-keyring-unlock unlock` from a PAM session or login script.

## Requirements

- A YubiKey with PIV support (YubiKey 4, 5, or later)
- Linux with `pcscd` running (PC/SC smart card daemon)
- `pinentry` (from GnuPG) for secure PIN entry
- Optional: `notify-send` for touch-required desktop notifications

## Installation

Build from source (requires Rust 1.85+):

```sh
cargo build --release
cp target/release/piv-keyring-unlock ~/.local/bin/
```

Or using the justfile recipe:

```sh
just install              # installs to ~/.local/bin
just install /usr/local/bin   # custom prefix
```

## Quick start

### 1. Initialize the vault with your first YubiKey

```sh
piv-keyring-unlock init --pin-policy once --touch-policy never --mgm-algorithm tdes
```

This generates an ECC P-256 key pair on the YubiKey (slot R1), creates the vault, and encrypts a new master key to the device. You will be prompted for the YubiKey management key.

### 2. Store a secret with an unlock action

```sh
piv-keyring-unlock secret add gnome-keyring \
    --description "Login keyring password" \
    -- gnome-keyring-daemon --unlock
```

You will be prompted to enter the secret value (via pinentry or hidden stdin). The action command after `--` will be executed during unlock, receiving the decrypted secret on stdin.

### 3. Unlock

```sh
piv-keyring-unlock unlock
```

This decrypts all secrets (using the YubiKey for ECDH) and executes their configured actions in order. A PIN prompt appears if the PIN policy requires it.

To unlock a single secret by ID:

```sh
piv-keyring-unlock unlock gnome-keyring
```

## CLI reference

```
piv-keyring-unlock [OPTIONS] <COMMAND>
```

### Global options

| Option | Description |
|---|---|
| `-v, --verbose` | Enable info-level logging to stderr |
| `--vault-path <PATH>` | Override vault file location (default: `~/.local/share/piv-keyring-unlock/vault.json`) |
| `--touch-timeout <SECS>` | Override touch timeout in seconds (default: 15) |

### Commands

#### `init`

Create a new vault and enroll the first YubiKey. Generates an ECC P-256 key in the PIV retired slot R1.

| Option | Required | Description |
|---|---|---|
| `--pin-policy <POLICY>` | Yes | When PIN is required: `never`, `once` (per session), `always` |
| `--touch-policy <POLICY>` | Yes | When physical touch is required: `never`, `always`, `cached` |
| `--mgm-algorithm <ALG>` | Yes | Management key algorithm: `tdes`, `aes128`, `aes192`, `aes256` |

#### `device add`

Enroll an additional YubiKey. The master key is decrypted using an already-enrolled YubiKey, then re-encrypted to the new device.

| Option | Required | Description |
|---|---|---|
| `--name <NAME>` | No | Human-readable name for the device |
| `--pin-policy <POLICY>` | Yes | When PIN is required: `never`, `once`, `always` |
| `--touch-policy <POLICY>` | Yes | When physical touch is required: `never`, `always`, `cached` |
| `--mgm-algorithm <ALG>` | Yes | Management key algorithm: `tdes`, `aes128`, `aes192`, `aes256` |

#### `device list`

List all enrolled devices with serial number, name, enrollment date, and public key fingerprint.

#### `device remove <SERIAL>`

Remove an enrolled device by its serial number.

#### `secret add <ID>`

Add a new encrypted secret. The secret value is collected via pinentry (or hidden stdin when piped). If the secret ID already exists, it is updated with an incremented version.

| Option | Description |
|---|---|
| `--description <DESC>` | Human-readable description (prompted if omitted) |
| `--action-order <N>` | Execution order for unlock (lower runs first) |
| `-- <CMD> [ARGS...]` | Action command to execute during unlock (receives secret on stdin) |

#### `secret get <ID>`

Decrypt and display a secret value (requires YubiKey).

#### `secret list`

List all stored secrets with their IDs, descriptions, versions, and modification dates.

#### `secret show <ID>`

Show metadata for a single secret without decrypting it (description, version, dates, action).

#### `secret remove <ID>`

Delete a secret from the vault (with confirmation prompt).

#### `unlock [ID]`

Decrypt secrets and execute their configured actions. If `ID` is provided, only that secret's action is executed. If omitted, all secrets with actions are executed in order.

| Option | Description |
|---|---|
| `--dry-run` | Show what would be executed without actually running actions (no YubiKey needed) |

#### `rotate-master-key`

Generate a new master key, re-encrypt all secrets with it, and re-encrypt the new master key to all reachable enrolled devices. Devices that cannot be reached (not connected) are permanently removed from the vault.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | General error |
| 2 | CLI usage error (handled by clap) |

## Security model

### Two-stage encryption

The vault uses a two-layer encryption scheme that decouples device management from secret management:

```
                        ┌──────────────┐
                        │  Master Key  │
                        │  (AES-256)   │
                        └──────┬───────┘
                               │
              ┌────────────────┼────────────────┐
              │                │                │
              ▼                ▼                ▼
     ┌────────────────┐ ┌────────────┐ ┌────────────────┐
     │ ECIES-encrypted│ │   Secret   │ │   Secret       │
     │ copy for       │ │ encrypted  │ │ encrypted      │
     │ YubiKey A      │ │ with AES-  │ │ with AES-      │
     ├────────────────┤ │ 256-GCM    │ │ 256-GCM        │
     │ ECIES-encrypted│ │ + AAD      │ │ + AAD          │
     │ copy for       │ └────────────┘ └────────────────┘
     │ YubiKey B      │
     └────────────────┘
```

**Master key layer (ECIES):** A random 256-bit master key is encrypted separately to each enrolled YubiKey's public key using ECIES:

- Elliptic curve: NIST P-256 (secp256r1)
- Key agreement: ECDH with an ephemeral key pair
- KDF: HKDF-SHA256 with info string `piv-keyring-unlock-ecies-v1`
- Symmetric cipher: AES-256-GCM with a random 96-bit nonce

Each device stores its own encrypted copy of the master key. Adding or removing a YubiKey only requires encrypting/deleting that device's copy -- no secrets need re-encryption.

**Secrets layer (AES-256-GCM):** Individual secrets are encrypted with the master key using AES-256-GCM. Each secret has a unique random 96-bit nonce. Changing a secret only requires re-encrypting that one entry -- no per-device re-encryption needed.

### AAD binding

Each secret's ciphertext is bound to its metadata via AES-GCM Additional Authenticated Data (AAD):

```
AAD = secret_id || version (big-endian u32) || tag_byte || action_json
```

This prevents:
- **Ciphertext swapping:** Moving encrypted data from one secret ID to another fails authentication.
- **Version rollback:** Replaying an older version's ciphertext against a newer version number fails.
- **Action substitution:** Changing the action command without re-encrypting fails authentication.

### Hardware-bound private keys

The YubiKey's PIV private key never leaves the hardware. Decryption works by:

1. Reading the ECIES ephemeral public key from the vault
2. Sending it to the YubiKey, which performs ECDH in hardware and returns the shared secret
3. Deriving the AES key from the shared secret via HKDF
4. Decrypting the master key in software

An attacker who copies the vault file but does not possess a physical enrolled YubiKey cannot decrypt any secrets.

### PIN and touch policies

PIN and touch policies are set at key generation time and enforced by the YubiKey firmware:

| Policy | Values | Effect |
|---|---|---|
| PIN | `never`, `once`, `always` | Controls when PIN entry is required for ECDH. `once` requires PIN once per PIV session (after YubiKey insertion). |
| Touch | `never`, `always`, `cached` | Controls when physical touch of the YubiKey is required. `cached` remembers touch for 15 seconds. |

Policies are mandatory flags on `init` and `device add` -- there are no defaults.

### Memory protection

- **No core dumps:** `PR_SET_DUMPABLE` is set to 0 at startup, preventing ptrace attachment and core dump generation.
- **Zeroization:** All sensitive data (master keys, secret values, PINs) uses `Zeroizing<T>` types that are automatically cleared from memory when dropped.
- **mlock:** Optional memory locking prevents sensitive pages from being swapped to disk.
- **No logging of secrets:** Sensitive values are never written to log output at any level.

### Vault file protection

- Directory permissions: `0700` (owner only)
- File permissions: `0600` (owner read/write only)
- Atomic writes: vault is written to a temp file, fsynced, then atomically renamed to prevent corruption on crash or power loss

### Secure input

PINs are collected via `pinentry` (the GnuPG PIN entry tool), which provides a GUI or curses-based dialog, with echo-disabled stdin as a fallback. Secret values are collected via hidden double-entry with confirmation (TTY) or read from stdin until EOF (pipe).

### Master key rotation

The `rotate-master-key` command generates a fresh master key, re-encrypts all secrets, and re-encrypts the master key to all reachable enrolled devices. Devices that cannot be reached are permanently removed. The old master key ID is replaced, providing forward separation.

## Vault file format

The vault is stored as JSON at `~/.local/share/piv-keyring-unlock/vault.json`:

```json
{
  "version": 1,
  "created_at": "2026-01-18T12:00:00Z",
  "modified_at": "2026-01-18T14:30:00Z",
  "master_key_id": "a1b2c3d4",
  "devices": [
    {
      "serial": 12345678,
      "name": "Primary YubiKey",
      "enrolled_at": "2026-01-18T12:00:00Z",
      "public_key_fingerprint": "sha256:abc123...",
      "encrypted_master_key": {
        "ephemeral_pubkey": "<base64>",
        "nonce": "<base64>",
        "ciphertext": "<base64>"
      }
    }
  ],
  "secrets": {
    "gnome-keyring": {
      "description": "GNOME Keyring login password",
      "created_at": "2026-01-18T12:00:00Z",
      "modified_at": "2026-01-18T12:00:00Z",
      "version": 1,
      "nonce": "<base64>",
      "ciphertext": "<base64>",
      "action": ["gnome-keyring-daemon", "--unlock"],
      "action_order": 10
    }
  }
}
```

## Development

Development uses a podman container with the host YubiKey accessible via a bind-mounted `pcscd` socket.

```sh
# Build the dev container
just build-image

# Interactive shell in the container
just shell

# Build
cargo build           # from inside container
just build            # from host

# Run unit tests (no YubiKey needed)
cargo test            # from inside container
just test             # from host

# Run integration tests (requires YubiKey with factory defaults on slot R20)
cargo test --features integration   # from inside container
just test-integration               # from host
```

## License

See [Cargo.toml](Cargo.toml) for package metadata.
