/// Default YubiKey PIV PIN (factory default: "123456")
pub const PIN: &[u8] = b"123456";

/// Default YubiKey PIV PUK (factory default: "12345678")
#[allow(dead_code)]
pub const PUK: &[u8] = b"12345678";

/// Default management key bytes (used for both 3DES and AES-192)
#[allow(dead_code)]
pub const MGMT_KEY_BYTES: [u8; 24] = [
    1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8,
];
