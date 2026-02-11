# Divergences from Implementation Plan

## Task 1.5: Container image fixes

### Containerfile: shared Rust toolchain location

The spec's `RUN rustup default stable` installs the Rust toolchain into `/root/.rustup` and `/root/.cargo`, which are inaccessible when the container runs with `userns_mode: keep-id` (the process runs as the host user, not root).

**Fix:** Added `ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo` before the rustup command, created the directories with `mkdir -p`, and set permissions with `chmod -R a+rX`. Also added `ENV PATH="/opt/cargo/bin:${PATH}"` so cargo/rustc are on the path.

### compose.yaml: disabled pod creation

`podman-compose` creates a pod by default, which conflicts with `userns_mode: keep-id` (`--userns and --pod cannot be set together`).

**Fix:** Added `x-podman: in_pod: false` at the top of `dev/compose.yaml` to disable pod creation.
