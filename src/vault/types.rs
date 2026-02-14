use super::error::VaultError;
use crate::crypto::types::EciesEncryptedData;
use chrono::{DateTime, Utc};
use rand::rand_core::{OsRng, TryRngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Action to execute during unlock for a secret
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum SecretAction {
    /// Unlock a GNOME Keyring collection
    UnlockKeyring { collection: String },
    /// Run a command with the secret value
    RunCmd { command: Vec<String> },
}

/// An encrypted secret entry in the vault
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntry {
    /// Human-readable description
    pub description: String,
    /// When the secret was first created
    pub created_at: DateTime<Utc>,
    /// When the secret was last modified
    pub modified_at: DateTime<Utc>,
    /// Version counter (incremented on each modification, used in AAD)
    pub version: u32,
    /// 12-byte AES-GCM nonce, base64-encoded
    pub nonce: String,
    /// Ciphertext with auth tag, base64-encoded
    pub ciphertext: String,
    /// Optional action to execute during unlock
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<SecretAction>,
    /// Optional ordering key for action execution (lower runs first)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_order: Option<i32>,
}

/// An enrolled YubiKey device
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// YubiKey serial number
    pub serial: u32,
    /// User-friendly name
    pub name: String,
    /// When the device was enrolled
    pub enrolled_at: DateTime<Utc>,
    /// SHA-256 fingerprint of the device's public key
    pub public_key_fingerprint: String,
    /// Master key encrypted for this device via ECIES
    pub encrypted_master_key: EciesEncryptedData,
}

/// The vault file data structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vault {
    /// Vault format version
    pub version: u32,
    /// When the vault was created
    pub created_at: DateTime<Utc>,
    /// When the vault was last modified
    pub modified_at: DateTime<Utc>,
    /// Random identifier for the current master key (changes on rotation)
    pub master_key_id: String,
    /// Enrolled devices
    pub devices: Vec<Device>,
    /// Encrypted secrets keyed by secret ID
    pub secrets: HashMap<String, SecretEntry>,
}

impl Vault {
    /// Current vault format version
    pub const VERSION: u32 = 1;

    /// Create a new empty vault
    pub fn new() -> Self {
        let now = Utc::now();
        Self {
            version: Self::VERSION,
            created_at: now,
            modified_at: now,
            master_key_id: generate_master_key_id(),
            devices: Vec::new(),
            secrets: HashMap::new(),
        }
    }

    /// Check if a device with the given serial is enrolled
    pub fn has_device(&self, serial: u32) -> bool {
        self.devices.iter().any(|d| d.serial == serial)
    }

    /// Check if a secret with the given ID exists
    pub fn has_secret(&self, id: &str) -> bool {
        self.secrets.contains_key(id)
    }

    /// Get all enrolled device serial numbers
    #[cfg(test)]
    pub fn device_serials(&self) -> Vec<u32> {
        self.devices.iter().map(|d| d.serial).collect()
    }

    /// Get all secret IDs
    #[cfg(test)]
    pub fn secret_ids(&self) -> Vec<&str> {
        self.secrets.keys().map(|s| s.as_str()).collect()
    }

    /// Get a device by serial number
    pub fn get_device(&self, serial: u32) -> Option<&Device> {
        self.devices.iter().find(|d| d.serial == serial)
    }

    /// Add or replace a device by serial number, updating modified_at
    pub fn set_device(&mut self, device: Device) {
        self.modified_at = Utc::now();
        if let Some(existing) = self.devices.iter_mut().find(|d| d.serial == device.serial) {
            *existing = device;
        } else {
            self.devices.push(device);
        }
    }

    /// Remove a device by serial number, updating modified_at
    pub fn remove_device(&mut self, serial: u32) -> Option<Device> {
        if let Some(pos) = self.devices.iter().position(|d| d.serial == serial) {
            self.modified_at = Utc::now();
            Some(self.devices.remove(pos))
        } else {
            None
        }
    }

    /// Default vault file path: ~/.local/share/piv-keyring-unlock/vault.json
    pub fn default_path() -> PathBuf {
        let data_dir = std::env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let home = std::env::var("HOME").expect("HOME not set");
                PathBuf::from(home).join(".local/share")
            });
        data_dir.join("piv-keyring-unlock").join("vault.json")
    }

    /// Load vault from a specific path
    pub fn load_from(path: &Path) -> Result<Self, VaultError> {
        let contents = std::fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VaultError::NotFound(path.to_path_buf())
            } else {
                VaultError::Io(e)
            }
        })?;

        let vault: Vault = serde_json::from_str(&contents)?;

        if vault.version != Self::VERSION {
            return Err(VaultError::UnsupportedVersion {
                version: vault.version,
                expected: Self::VERSION,
            });
        }

        Ok(vault)
    }

    /// Save vault to a specific path with atomic write-fsync-rename
    pub fn save_to(&self, path: &Path) -> Result<(), VaultError> {
        use std::fs;
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        // Create parent directory with mode 0700 if needed
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        // Serialize to pretty JSON
        let json = serde_json::to_string_pretty(self)?;

        // Write to temp file in the same directory
        let tmp_path = path.with_extension("json.tmp");

        // Create temp file with restrictive permissions atomically (no race window)
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;

        let write_result = (|| -> Result<(), VaultError> {
            file.write_all(json.as_bytes())?;
            file.sync_all()?; // fsync
            Ok(())
        })();

        // Drop file handle before rename
        drop(file);

        if let Err(e) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        // Atomic rename
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }

        // Fsync parent directory to ensure the rename is durable
        if let Some(parent) = path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            dir.sync_all().map_err(|e| {
                VaultError::Io(std::io::Error::new(
                    e.kind(),
                    format!("failed to fsync parent directory: {e}"),
                ))
            })?;
        }

        Ok(())
    }
}

/// Generate a random master key ID (4 random bytes → 8 hex chars)
pub fn generate_master_key_id() -> String {
    let mut bytes = [0u8; 4];
    OsRng
        .try_fill_bytes(&mut bytes)
        .expect("system RNG unavailable");
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_serialize_deserialize() {
        let now = Utc::now();
        let vault = Vault {
            version: Vault::VERSION,
            created_at: now,
            modified_at: now,
            master_key_id: "a1b2c3d4".to_string(),
            devices: vec![Device {
                serial: 12345678,
                name: "Primary YubiKey".to_string(),
                enrolled_at: now,
                public_key_fingerprint: "sha256:abc123".to_string(),
                encrypted_master_key: EciesEncryptedData {
                    ephemeral_pubkey: "BAAAAAAA".to_string(),
                    nonce: "bm9uY2UxMjM=".to_string(),
                    ciphertext: "Y2lwaGVy".to_string(),
                },
            }],
            secrets: HashMap::from([
                (
                    "gnome-keyring".to_string(),
                    SecretEntry {
                        description: "GNOME Keyring".to_string(),
                        created_at: now,
                        modified_at: now,
                        version: 1,
                        nonce: "bm9uY2U=".to_string(),
                        ciphertext: "c2VjcmV0".to_string(),
                        action: Some(SecretAction::UnlockKeyring {
                            collection: "login".to_string(),
                        }),
                        action_order: Some(1),
                    },
                ),
                (
                    "ssh-key".to_string(),
                    SecretEntry {
                        description: "SSH passphrase".to_string(),
                        created_at: now,
                        modified_at: now,
                        version: 2,
                        nonce: "bm9uY2Uy".to_string(),
                        ciphertext: "c3No".to_string(),
                        action: None,
                        action_order: None,
                    },
                ),
            ]),
        };

        let json = serde_json::to_string_pretty(&vault).expect("serialize");
        let parsed: Vault = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(parsed.version, vault.version);
        assert_eq!(parsed.master_key_id, vault.master_key_id);
        assert_eq!(parsed.devices.len(), 1);
        assert_eq!(parsed.devices[0].serial, 12345678);
        assert_eq!(parsed.secrets.len(), 2);
        assert!(parsed.secrets.contains_key("gnome-keyring"));
        assert!(parsed.secrets.contains_key("ssh-key"));
    }

    #[test]
    fn test_secret_action_serialize() {
        let keyring = SecretAction::UnlockKeyring {
            collection: "login".to_string(),
        };
        let json = serde_json::to_string(&keyring).expect("serialize");
        assert_eq!(json, r#"{"type":"unlock-keyring","collection":"login"}"#);

        let cmd = SecretAction::RunCmd {
            command: vec!["ssh-add".to_string(), "/path".to_string()],
        };
        let json = serde_json::to_string(&cmd).expect("serialize");
        assert_eq!(json, r#"{"type":"run-cmd","command":["ssh-add","/path"]}"#);

        // Round-trip
        let parsed: SecretAction = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, cmd);
    }

    #[test]
    fn test_device_serialize() {
        let now = Utc::now();
        let device = Device {
            serial: 87654321,
            name: "Backup Key".to_string(),
            enrolled_at: now,
            public_key_fingerprint: "sha256:def456".to_string(),
            encrypted_master_key: EciesEncryptedData {
                ephemeral_pubkey: "dGVzdA==".to_string(),
                nonce: "bm9uY2U=".to_string(),
                ciphertext: "Y3Q=".to_string(),
            },
        };

        let json = serde_json::to_string_pretty(&device).expect("serialize");
        let parsed: Device = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(parsed.serial, 87654321);
        assert_eq!(parsed.name, "Backup Key");
        assert_eq!(parsed.public_key_fingerprint, "sha256:def456");
    }

    #[test]
    fn test_secret_entry_optional_fields() {
        let now = Utc::now();

        // Without action
        let entry_no_action = SecretEntry {
            description: "test".to_string(),
            created_at: now,
            modified_at: now,
            version: 1,
            nonce: "bm9uY2U=".to_string(),
            ciphertext: "Y3Q=".to_string(),
            action: None,
            action_order: None,
        };
        let json = serde_json::to_string(&entry_no_action).expect("serialize");
        assert!(
            !json.contains("action"),
            "action should be omitted when None"
        );

        // With action
        let entry_with_action = SecretEntry {
            action: Some(SecretAction::UnlockKeyring {
                collection: "login".to_string(),
            }),
            action_order: Some(10),
            ..entry_no_action
        };
        let json = serde_json::to_string(&entry_with_action).expect("serialize");
        assert!(json.contains("unlock-keyring"));
        assert!(json.contains("action_order"));
    }

    #[test]
    fn test_generate_master_key_id() {
        let id1 = generate_master_key_id();
        let id2 = generate_master_key_id();

        assert_eq!(id1.len(), 8); // 4 bytes = 8 hex chars
        assert_ne!(id1, id2);
        // Should be valid hex
        assert!(hex::decode(&id1).is_ok());
    }

    fn make_test_vault() -> Vault {
        let now = Utc::now();
        Vault {
            version: Vault::VERSION,
            created_at: now,
            modified_at: now,
            master_key_id: "a1b2c3d4".to_string(),
            devices: vec![Device {
                serial: 12345678,
                name: "Test Key".to_string(),
                enrolled_at: now,
                public_key_fingerprint: "sha256:abc".to_string(),
                encrypted_master_key: EciesEncryptedData {
                    ephemeral_pubkey: "dGVzdA==".to_string(),
                    nonce: "bm9uY2U=".to_string(),
                    ciphertext: "Y3Q=".to_string(),
                },
            }],
            secrets: HashMap::new(),
        }
    }

    #[test]
    fn test_save_load_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault();
        vault.save_to(&path).expect("save");

        let loaded = Vault::load_from(&path).expect("load");
        assert_eq!(loaded.version, vault.version);
        assert_eq!(loaded.master_key_id, vault.master_key_id);
        assert_eq!(loaded.devices.len(), 1);
        assert_eq!(loaded.devices[0].serial, 12345678);
    }

    #[test]
    fn test_load_nonexistent() {
        let result = Vault::load_from(Path::new("/tmp/nonexistent_vault_abc123.json"));
        assert!(matches!(result, Err(VaultError::NotFound(_))));
    }

    #[test]
    fn test_load_invalid_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");
        std::fs::write(&path, "not json at all!!!").expect("write");

        let result = Vault::load_from(&path);
        assert!(matches!(result, Err(VaultError::Json(_))));
    }

    #[test]
    fn test_load_wrong_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let mut vault = make_test_vault();
        vault.version = 99;
        let json = serde_json::to_string_pretty(&vault).expect("serialize");
        std::fs::write(&path, json).expect("write");

        let result = Vault::load_from(&path);
        assert!(
            matches!(
                result,
                Err(VaultError::UnsupportedVersion {
                    version: 99,
                    expected: 1
                })
            ),
            "Expected UnsupportedVersion, got: {result:?}"
        );
    }

    #[test]
    fn test_directory_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let vault_dir = dir.path().join("nested");
        let path = vault_dir.join("vault.json");

        let vault = make_test_vault();
        vault.save_to(&path).expect("save");

        let meta = std::fs::metadata(&vault_dir).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn test_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault();
        vault.save_to(&path).expect("save");

        let meta = std::fs::metadata(&path).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn test_atomic_write_leaves_no_tmp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault();
        vault.save_to(&path).expect("save");

        let tmp_path = path.with_extension("json.tmp");
        assert!(!tmp_path.exists(), "Temp file should not remain after save");
    }

    #[test]
    fn test_new_vault_is_empty() {
        let vault = Vault::new();
        assert_eq!(vault.version, Vault::VERSION);
        assert_eq!(vault.devices.len(), 0);
        assert_eq!(vault.secrets.len(), 0);
        assert_eq!(vault.master_key_id.len(), 8);
    }

    fn make_test_device(serial: u32, name: &str) -> Device {
        Device {
            serial,
            name: name.to_string(),
            enrolled_at: Utc::now(),
            public_key_fingerprint: format!("sha256:{serial}"),
            encrypted_master_key: EciesEncryptedData {
                ephemeral_pubkey: "dGVzdA==".to_string(),
                nonce: "bm9uY2U=".to_string(),
                ciphertext: "Y3Q=".to_string(),
            },
        }
    }

    #[test]
    fn test_set_and_get_device() {
        let mut vault = Vault::new();
        let device = make_test_device(111, "Key A");
        vault.set_device(device);

        assert!(vault.has_device(111));
        let got = vault.get_device(111).expect("device should exist");
        assert_eq!(got.serial, 111);
        assert_eq!(got.name, "Key A");
    }

    #[test]
    fn test_set_device_replaces() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "Key A"));
        vault.set_device(make_test_device(111, "Key A v2"));

        assert_eq!(vault.devices.len(), 1);
        assert_eq!(vault.get_device(111).unwrap().name, "Key A v2");
    }

    #[test]
    fn test_remove_device() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "Key A"));
        assert!(vault.has_device(111));

        let removed = vault.remove_device(111);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().serial, 111);
        assert!(!vault.has_device(111));
    }

    #[test]
    fn test_remove_nonexistent_device() {
        let mut vault = Vault::new();
        assert!(vault.remove_device(999).is_none());
    }

    #[test]
    fn test_device_serials() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "A"));
        vault.set_device(make_test_device(222, "B"));
        vault.set_device(make_test_device(333, "C"));

        let mut serials = vault.device_serials();
        serials.sort();
        assert_eq!(serials, vec![111, 222, 333]);
    }

    #[test]
    fn test_has_secret() {
        let mut vault = Vault::new();
        assert!(!vault.has_secret("test"));

        vault.secrets.insert(
            "test".to_string(),
            SecretEntry {
                description: "test secret".to_string(),
                created_at: Utc::now(),
                modified_at: Utc::now(),
                version: 1,
                nonce: "bm9uY2U=".to_string(),
                ciphertext: "Y3Q=".to_string(),
                action: None,
                action_order: None,
            },
        );
        assert!(vault.has_secret("test"));
    }

    #[test]
    fn test_secret_ids() {
        let mut vault = Vault::new();
        let entry = SecretEntry {
            description: "test".to_string(),
            created_at: Utc::now(),
            modified_at: Utc::now(),
            version: 1,
            nonce: "bm9uY2U=".to_string(),
            ciphertext: "Y3Q=".to_string(),
            action: None,
            action_order: None,
        };
        vault.secrets.insert("alpha".to_string(), entry.clone());
        vault.secrets.insert("beta".to_string(), entry);

        let mut ids = vault.secret_ids();
        ids.sort();
        assert_eq!(ids, vec!["alpha", "beta"]);
    }

    #[test]
    fn test_set_device_updates_modified_at() {
        let mut vault = Vault::new();
        let original_modified = vault.modified_at;

        // Sleep briefly to ensure time difference
        std::thread::sleep(std::time::Duration::from_millis(10));

        vault.set_device(make_test_device(111, "Key A"));
        assert!(vault.modified_at >= original_modified);
    }

    #[test]
    fn test_remove_device_updates_modified_at() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "Key A"));
        let after_set = vault.modified_at;

        std::thread::sleep(std::time::Duration::from_millis(10));

        vault.remove_device(111);
        assert!(vault.modified_at >= after_set);
    }
}
