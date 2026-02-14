use std::io::Write;
use std::process::{Command, Stdio};

/// Result of attempting to unlock a GNOME Keyring collection
#[allow(dead_code)]
#[derive(Debug)]
pub enum KeyringUnlockResult {
    Success,
    AlreadyUnlocked,
    WrongPassword,
    DaemonUnavailable,
    Error(String),
}

/// Unlock a GNOME Keyring collection by writing the password to gnome-keyring-daemon --unlock
pub fn unlock_keyring(password: &[u8], collection: &str) -> KeyringUnlockResult {
    if collection != "login" {
        log::warn!("Unlocking non-login collection '{collection}' — this may not work as expected");
    }

    // Check gnome-keyring-daemon is available
    if which::which("gnome-keyring-daemon").is_err() {
        return KeyringUnlockResult::DaemonUnavailable;
    }

    let mut child = match Command::new("gnome-keyring-daemon")
        .arg("--unlock")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null()) // Don't pipe stderr to avoid deadlock
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return KeyringUnlockResult::Error(format!("Failed to spawn daemon: {e}")),
    };

    // Write password to stdin
    if let Some(mut stdin) = child.stdin.take()
        && let Err(e) = stdin.write_all(password)
    {
        drop(stdin);
        let _ = child.wait(); // Reap child to avoid zombie
        return KeyringUnlockResult::Error(format!("Failed to write password: {e}"));
    }
    // stdin closed on drop

    match child.wait() {
        Ok(status) if status.success() => KeyringUnlockResult::Success,
        Ok(status) => {
            let code = status.code().unwrap_or(-1);
            if code == 1 {
                KeyringUnlockResult::WrongPassword
            } else {
                KeyringUnlockResult::Error(format!("Daemon exited with code {code}"))
            }
        }
        Err(e) => KeyringUnlockResult::Error(format!("Failed to wait for daemon: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unlock_keyring_daemon_not_found() {
        // Use a temp PATH that doesn't contain gnome-keyring-daemon
        let original_path = std::env::var("PATH").unwrap_or_default();
        // SAFETY: This test is single-threaded; we restore PATH immediately after.
        unsafe {
            std::env::set_var("PATH", "/nonexistent");
        }

        let result = unlock_keyring(b"password", "login");

        unsafe {
            std::env::set_var("PATH", original_path);
        }

        assert!(matches!(result, KeyringUnlockResult::DaemonUnavailable));
    }
}
