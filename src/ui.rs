/// Print a status message to stderr.
pub fn status(msg: &str) {
    eprintln!("{msg}");
}

/// Print a warning message to stderr with "WARNING: " prefix.
pub fn warn(msg: &str) {
    eprintln!("WARNING: {msg}");
}

/// Print a blank line to stderr.
pub fn blank_line() {
    eprintln!();
}

/// Initialize the logging backend.
pub fn init_logging(verbose: bool) {
    let env = env_logger::Env::default().default_filter_or(if verbose { "info" } else { "error" });
    env_logger::Builder::from_env(env)
        .format_timestamp(None)
        .init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_output_functions_do_not_panic() {
        status("test status");
        warn("test warning");
        blank_line();
    }
}
