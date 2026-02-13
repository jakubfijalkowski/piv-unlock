use crate::crypto::types::EciesEncryptedData;
use chrono::{DateTime, Utc};
use rand::rand_core::{OsRng, TryRngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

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
}
