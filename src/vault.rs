use std::collections::HashMap;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto;
use crate::crypto::types::{EciesEncryptedData, EncryptedSecret, MasterKey, SecretValue};

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("Vault not found at {0}")]
    NotFound(PathBuf),

    #[error("Secret '{0}' not found in vault.")]
    SecretNotFound(String),

    #[error("Unsupported vault version: {version} (expected {expected})")]
    UnsupportedVersion { version: u32, expected: u32 },

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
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
    /// Optional action command to execute during unlock
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Vec<String>>,
    /// Optional ordering key for action execution (lower runs first)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_order: Option<u32>,
}

impl SecretEntry {
    /// The action command to run on unlock; an empty command counts as none.
    pub fn command(&self) -> Option<&[String]> {
        self.action.as_deref().filter(|cmd| !cmd.is_empty())
    }

    /// Decrypt the value of the secret stored under `id`.
    ///
    /// The ciphertext is bound to `id`, the entry's version, and its action.
    pub fn decrypt(&self, id: &str, master_key: &MasterKey) -> anyhow::Result<SecretValue> {
        let action_json = action_json(self.command())?;
        let encrypted = EncryptedSecret {
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        };
        Ok(crypto::decrypt_secret(
            master_key,
            id,
            self.version,
            action_json.as_deref(),
            &encrypted,
        )?)
    }

    /// Encrypt `value` into this entry as the secret stored under `id`,
    /// binding `id`, the entry's version, and its action.
    pub fn seal(&mut self, id: &str, master_key: &MasterKey, value: &[u8]) -> anyhow::Result<()> {
        let action_json = action_json(self.command())?;
        let EncryptedSecret { nonce, ciphertext } =
            crypto::encrypt_secret(master_key, id, self.version, action_json.as_deref(), value)?;
        self.nonce = nonce;
        self.ciphertext = ciphertext;
        Ok(())
    }
}

/// The JSON form of an action that a secret's ciphertext binds as AAD.
fn action_json(command: Option<&[String]>) -> anyhow::Result<Option<String>> {
    command
        .map(serde_json::to_string)
        .transpose()
        .context("Failed to serialize action for AAD")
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

    /// Add or replace a device by serial number, updating `modified_at`
    pub fn set_device(&mut self, device: Device) {
        self.modified_at = Utc::now();
        if let Some(existing) = self.devices.iter_mut().find(|d| d.serial == device.serial) {
            *existing = device;
        } else {
            self.devices.push(device);
        }
    }

    /// Remove a device by serial number, updating `modified_at`
    pub fn remove_device(&mut self, serial: u32) -> Option<Device> {
        let pos = self.devices.iter().position(|d| d.serial == serial)?;
        self.modified_at = Utc::now();
        Some(self.devices.remove(pos))
    }

    /// Look up a secret by ID
    pub fn secret(&self, id: &str) -> Result<&SecretEntry, VaultError> {
        self.secrets
            .get(id)
            .ok_or_else(|| VaultError::SecretNotFound(id.to_owned()))
    }

    /// Add or replace a secret, updating `modified_at`
    pub fn set_secret(&mut self, id: &str, entry: SecretEntry) {
        self.secrets.insert(id.to_owned(), entry);
        self.modified_at = Utc::now();
    }

    /// Remove a secret by ID, updating `modified_at`
    pub fn remove_secret(&mut self, id: &str) -> Option<SecretEntry> {
        let entry = self.secrets.remove(id)?;
        self.modified_at = Utc::now();
        Some(entry)
    }

    /// Default vault file path: ~/.local/share/piv-unlock/vault.json
    pub fn default_path() -> PathBuf {
        let data_dir = std::env::var("XDG_DATA_HOME").map_or_else(
            |_| {
                let home = std::env::var("HOME").expect("HOME not set");
                PathBuf::from(home).join(".local/share")
            },
            PathBuf::from,
        );
        data_dir.join("piv-unlock").join("vault.json")
    }

    /// Load vault from a specific path
    pub fn load_from(path: &Path) -> Result<Self, VaultError> {
        let contents = fs::read_to_string(path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                VaultError::NotFound(path.to_path_buf())
            } else {
                VaultError::Io(e)
            }
        })?;

        let vault: Self = serde_json::from_str(&contents)?;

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
        // Create parent directory with mode 0700 if needed
        if let Some(parent) = path.parent()
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        let json = serde_json::to_string_pretty(self)?;

        // Write to a temp file in the same directory, created with restrictive
        // permissions atomically (no race window)
        let tmp_path = path.with_extension("json.tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        let written = file
            .write_all(json.as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);

        // Atomically replace the vault, cleaning up the temp file on failure
        if let Err(e) = written.and_then(|()| fs::rename(&tmp_path, path)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }

        // Fsync parent directory to ensure the rename is durable
        if let Some(parent) = path.parent()
            && let Ok(dir) = fs::File::open(parent)
        {
            dir.sync_all().map_err(|e| {
                io::Error::new(e.kind(), format!("failed to fsync parent directory: {e}"))
            })?;
        }

        Ok(())
    }
}

/// Generate a random master key ID (4 random bytes → 8 hex chars)
pub fn generate_master_key_id() -> String {
    let mut bytes = [0u8; 4];
    crypto::util::fill_random(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_entry() -> SecretEntry {
        let now = Utc::now();
        SecretEntry {
            description: "test".to_string(),
            created_at: now,
            modified_at: now,
            version: 1,
            nonce: "bm9uY2U=".to_string(),
            ciphertext: "Y3Q=".to_string(),
            action: None,
            action_order: None,
        }
    }

    #[test]
    fn test_vault_serialize_deserialize() {
        let now = Utc::now();
        let vault = Vault {
            version: Vault::VERSION,
            created_at: now,
            modified_at: now,
            master_key_id: "a1b2c3d4".to_string(),
            devices: vec![Device {
                serial: 12_345_678,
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
                        action: Some(vec![
                            "gnome-keyring-daemon".to_string(),
                            "--unlock".to_string(),
                        ]),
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
        assert_eq!(parsed.devices[0].serial, 12_345_678);
        assert_eq!(parsed.secrets.len(), 2);
        assert!(parsed.secrets.contains_key("gnome-keyring"));
        assert!(parsed.secrets.contains_key("ssh-key"));
    }

    #[test]
    fn test_action_serialize() {
        let action: Vec<String> = vec!["ssh-add".to_string(), "/path".to_string()];
        let json = serde_json::to_string(&action).expect("serialize");
        assert_eq!(json, r#"["ssh-add","/path"]"#);

        // Round-trip
        let parsed: Vec<String> = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, action);
    }

    #[test]
    fn test_device_serialize() {
        let now = Utc::now();
        let device = Device {
            serial: 87_654_321,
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

        assert_eq!(parsed.serial, 87_654_321);
        assert_eq!(parsed.name, "Backup Key");
        assert_eq!(parsed.public_key_fingerprint, "sha256:def456");
    }

    #[test]
    fn test_secret_entry_optional_fields() {
        // Without action
        let entry_no_action = make_test_entry();
        let json = serde_json::to_string(&entry_no_action).expect("serialize");
        assert!(
            !json.contains("action"),
            "action should be omitted when None"
        );

        // With action
        let entry_with_action = SecretEntry {
            action: Some(vec![
                "gnome-keyring-daemon".to_string(),
                "--unlock".to_string(),
            ]),
            action_order: Some(10),
            ..entry_no_action
        };
        let json = serde_json::to_string(&entry_with_action).expect("serialize");
        assert!(json.contains("gnome-keyring-daemon"));
        assert!(json.contains("action_order"));
    }

    #[test]
    fn test_secret_entry_command() {
        let mut entry = make_test_entry();
        assert_eq!(entry.command(), None);

        entry.action = Some(vec![]);
        assert_eq!(entry.command(), None, "an empty action counts as none");

        entry.action = Some(vec!["true".to_string()]);
        assert_eq!(entry.command(), Some(&["true".to_string()][..]));
    }

    #[test]
    fn test_secret_entry_seal_decrypt_roundtrip() {
        let master_key = crypto::generate_master_key();
        let mut entry = SecretEntry {
            action: Some(vec!["true".to_string()]),
            ..make_test_entry()
        };

        entry.seal("s1", &master_key, b"value").expect("seal");
        let decrypted = entry.decrypt("s1", &master_key).expect("decrypt");
        assert_eq!(&decrypted[..], b"value");

        // The ciphertext is bound to the ID and the action
        assert!(entry.decrypt("s2", &master_key).is_err());
        entry.action = Some(vec!["false".to_string()]);
        assert!(entry.decrypt("s1", &master_key).is_err());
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
        let mut vault = Vault::new();
        vault.set_device(make_test_device(12_345_678, "Test Key"));
        vault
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
        assert_eq!(loaded.devices[0].serial, 12_345_678);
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
        fs::write(&path, "not json at all!!!").expect("write");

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
        fs::write(&path, json).expect("write");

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
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_dir = dir.path().join("nested");
        let path = vault_dir.join("vault.json");

        let vault = make_test_vault();
        vault.save_to(&path).expect("save");

        let meta = fs::metadata(&vault_dir).expect("metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn test_file_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let vault = make_test_vault();
        vault.save_to(&path).expect("save");

        let meta = fs::metadata(&path).expect("metadata");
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
        assert!(vault.devices.is_empty());
        assert!(vault.secrets.is_empty());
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
        vault.set_device(make_test_device(111, "Key A"));

        assert!(vault.has_device(111));
        assert_eq!(vault.devices.len(), 1);
        assert_eq!(vault.devices[0].serial, 111);
        assert_eq!(vault.devices[0].name, "Key A");
    }

    #[test]
    fn test_set_device_replaces() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "Key A"));
        vault.set_device(make_test_device(111, "Key A v2"));

        assert_eq!(vault.devices.len(), 1);
        assert_eq!(vault.devices[0].name, "Key A v2");
    }

    #[test]
    fn test_remove_device() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "Key A"));
        assert!(vault.has_device(111));

        let removed = vault.remove_device(111).expect("device should be removed");
        assert_eq!(removed.serial, 111);
        assert!(!vault.has_device(111));
    }

    #[test]
    fn test_remove_nonexistent_device() {
        let mut vault = Vault::new();
        assert!(vault.remove_device(999).is_none());
    }

    #[test]
    fn test_multiple_devices() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "A"));
        vault.set_device(make_test_device(222, "B"));
        vault.set_device(make_test_device(333, "C"));

        let mut serials: Vec<u32> = vault.devices.iter().map(|d| d.serial).collect();
        serials.sort_unstable();
        assert_eq!(serials, vec![111, 222, 333]);
    }

    #[test]
    fn test_secret_lookup() {
        let mut vault = Vault::new();
        assert!(matches!(
            vault.secret("test"),
            Err(VaultError::SecretNotFound(id)) if id == "test"
        ));

        vault.set_secret("test", make_test_entry());
        assert_eq!(vault.secret("test").expect("secret").description, "test");
    }

    #[test]
    fn test_secret_not_found_message() {
        let vault = Vault::new();
        let err = vault.secret("missing").expect_err("lookup should fail");
        assert_eq!(err.to_string(), "Secret 'missing' not found in vault.");
    }

    #[test]
    fn test_remove_secret() {
        let mut vault = Vault::new();
        vault.set_secret("alpha", make_test_entry());
        vault.set_secret("beta", make_test_entry());

        assert!(vault.remove_secret("alpha").is_some());
        assert!(vault.remove_secret("alpha").is_none());
        assert_eq!(vault.secrets.keys().collect::<Vec<_>>(), ["beta"]);
    }

    #[test]
    fn test_remove_secret_persists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.json");

        let mut vault = make_test_vault();
        vault.set_secret("to-remove", make_test_entry());
        vault.save_to(&path).expect("save");

        let mut vault = Vault::load_from(&path).expect("load");
        vault.remove_secret("to-remove");
        vault.save_to(&path).expect("save");

        let reloaded = Vault::load_from(&path).expect("reload");
        assert!(!reloaded.secrets.contains_key("to-remove"));
    }

    #[test]
    fn test_set_device_updates_modified_at() {
        let mut vault = Vault::new();
        let original_modified = vault.modified_at;

        // Sleep briefly to ensure time difference
        std::thread::sleep(std::time::Duration::from_millis(10));

        vault.set_device(make_test_device(111, "Key A"));
        assert!(vault.modified_at > original_modified);
    }

    #[test]
    fn test_remove_device_updates_modified_at() {
        let mut vault = Vault::new();
        vault.set_device(make_test_device(111, "Key A"));
        let after_set = vault.modified_at;

        std::thread::sleep(std::time::Duration::from_millis(10));

        vault.remove_device(111);
        assert!(vault.modified_at > after_set);
    }

    #[test]
    fn test_secret_changes_update_modified_at() {
        let mut vault = Vault::new();
        let created = vault.modified_at;

        std::thread::sleep(std::time::Duration::from_millis(10));
        vault.set_secret("s1", make_test_entry());
        let after_set = vault.modified_at;
        assert!(after_set > created);

        std::thread::sleep(std::time::Duration::from_millis(10));
        vault.remove_secret("s1");
        assert!(vault.modified_at > after_set);
    }
}
