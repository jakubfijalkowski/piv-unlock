/// Initialize process-level memory protection.
///
/// Prevents ptrace/core dumps by setting PR_SET_DUMPABLE to 0.
/// Logs a warning on failure; not fatal.
pub fn init_memory_protection() {
    #[cfg(target_os = "linux")]
    {
        // PR_SET_DUMPABLE = 4, value 0 = not dumpable
        let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if result != 0 {
            log::warn!(
                "Failed to set PR_SET_DUMPABLE: {}",
                std::io::Error::last_os_error()
            );
        } else {
            log::info!("Process memory protection enabled (PR_SET_DUMPABLE=0)");
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        log::info!("Memory protection not available on this platform");
    }
}

/// Lock a memory region to prevent it from being swapped to disk.
/// Returns true on success. Logs a warning on failure.
#[allow(dead_code)]
pub fn mlock_buffer(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let result = unsafe { libc::mlock(ptr as *const libc::c_void, len) };
    if result != 0 {
        log::warn!(
            "mlock failed for {} bytes: {} (RLIMIT_MEMLOCK may be too low)",
            len,
            std::io::Error::last_os_error()
        );
        false
    } else {
        true
    }
}

/// Unlock a previously mlocked memory region.
#[allow(dead_code)]
pub fn munlock_buffer(ptr: *const u8, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let result = unsafe { libc::munlock(ptr as *const libc::c_void, len) };
    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn test_pr_set_dumpable() {
        init_memory_protection();
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        assert_eq!(dumpable, 0, "PR_SET_DUMPABLE should be 0 after init");
    }

    #[test]
    fn test_mlock_small_buffer() {
        let buf = [0u8; 64];
        // mlock may fail in restricted environments, that's OK
        let _result = mlock_buffer(buf.as_ptr(), buf.len());
        // If it succeeded, unlock it
        munlock_buffer(buf.as_ptr(), buf.len());
    }
}
