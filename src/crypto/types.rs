use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// 32-byte AES-256 master key, automatically zeroized on drop
pub type MasterKey = Zeroizing<[u8; 32]>;

/// Decrypted secret value, automatically zeroized on drop
pub type SecretValue = Zeroizing<Vec<u8>>;

/// ECIES-encrypted data (used for master key encryption)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EciesEncryptedData {
    /// Ephemeral public key in uncompressed SEC1 format (65 bytes), base64-encoded
    pub ephemeral_pubkey: String,

    /// 12-byte AES-GCM nonce, base64-encoded
    pub nonce: String,

    /// Ciphertext with 16-byte authentication tag appended, base64-encoded
    pub ciphertext: String,
}

/// AES-256-GCM output: the secrets layer stores it, and the ECIES layer wraps it
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSecret {
    /// 12-byte AES-GCM nonce, base64-encoded
    pub nonce: String,

    /// Ciphertext with 16-byte authentication tag appended, base64-encoded
    pub ciphertext: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ecies_encrypted_data_roundtrip() {
        let data = EciesEncryptedData {
            ephemeral_pubkey: "BAAAAAAA".to_string(),
            nonce: "dGVzdG5vbmNl".to_string(),
            ciphertext: "Y2lwaGVydGV4dA==".to_string(),
        };

        let json = serde_json::to_string_pretty(&data).expect("serialize");
        let parsed: EciesEncryptedData = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(parsed.ephemeral_pubkey, data.ephemeral_pubkey);
        assert_eq!(parsed.nonce, data.nonce);
        assert_eq!(parsed.ciphertext, data.ciphertext);

        // Verify JSON structure has expected field names
        let value: serde_json::Value = serde_json::from_str(&json).expect("parse json");
        assert!(value.get("ephemeral_pubkey").is_some());
        assert!(value.get("nonce").is_some());
        assert!(value.get("ciphertext").is_some());
    }

    #[test]
    fn test_encrypted_secret_roundtrip() {
        let data = EncryptedSecret {
            nonce: "dGVzdG5vbmNl".to_string(),
            ciphertext: "Y2lwaGVydGV4dA==".to_string(),
        };

        let json = serde_json::to_string_pretty(&data).expect("serialize");
        let parsed: EncryptedSecret = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(parsed.nonce, data.nonce);
        assert_eq!(parsed.ciphertext, data.ciphertext);

        // Verify JSON structure
        let value: serde_json::Value = serde_json::from_str(&json).expect("parse json");
        assert!(value.get("nonce").is_some());
        assert!(value.get("ciphertext").is_some());
        assert!(value.get("ephemeral_pubkey").is_none()); // Not present in EncryptedSecret
    }
}
