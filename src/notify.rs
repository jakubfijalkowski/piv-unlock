use std::process::Command;

/// Desktop notification for touch prompts.
/// Uses notify-send as a simple approach (no zbus dependency needed).
#[allow(dead_code)]
pub struct Notifier {
    available: bool,
}

#[allow(dead_code)]
impl Notifier {
    /// Create a new notifier. Checks if notify-send is available.
    pub fn new() -> Self {
        let available = which::which("notify-send").is_ok();
        if !available {
            log::info!("notify-send not found; touch notifications will be suppressed");
        }
        Self { available }
    }

    /// Show a notification that touch is required.
    /// Returns the process ID for potential cleanup (not tracked currently).
    pub fn notify_touch_required(&self, device_name: Option<&str>) -> Option<u32> {
        if !self.available {
            return None;
        }

        let summary = "YubiKey touch required";
        let body = match device_name {
            Some(name) => format!("Touch your YubiKey '{}' to continue.", name),
            None => "Touch your YubiKey to continue.".to_string(),
        };

        match Command::new("notify-send")
            .args([
                "--urgency=critical",
                "--icon=security-high",
                "--app-name=piv-keyring-unlock",
                summary,
                &body,
            ])
            .spawn()
        {
            Ok(child) => Some(child.id()),
            Err(e) => {
                log::warn!("Failed to send notification: {e}");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_notifier_graceful_degradation() {
        // Even in container without notify-send, new() should succeed
        let notifier = Notifier::new();
        // notify should return None if notify-send not available
        let result = notifier.notify_touch_required(None);
        // We can't guarantee notify-send is available, so just check it doesn't panic
        let _ = result;
    }
}
