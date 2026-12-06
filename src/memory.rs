/// Initialize process-level memory protection.
///
/// Prevents ptrace/core dumps by setting `PR_SET_DUMPABLE` to 0.
/// Logs a warning on failure; not fatal.
pub fn init_memory_protection() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes only integer arguments and touches no memory.
        let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if result == 0 {
            log::info!("Process memory protection enabled (PR_SET_DUMPABLE=0)");
        } else {
            log::warn!(
                "Failed to set PR_SET_DUMPABLE: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        log::info!("Memory protection not available on this platform");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn test_pr_set_dumpable() {
        init_memory_protection();
        // SAFETY: PR_GET_DUMPABLE takes only integer arguments and touches no memory.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        assert_eq!(dumpable, 0, "PR_SET_DUMPABLE should be 0 after init");
    }
}
