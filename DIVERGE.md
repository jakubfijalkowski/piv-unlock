# Divergences from Implementation Plan

## Task 1.5: Container image fixes

### Containerfile: shared Rust toolchain location

The spec's `RUN rustup default stable` installs the Rust toolchain into `/root/.rustup` and `/root/.cargo`, which are inaccessible when the container runs with `userns_mode: keep-id` (the process runs as the host user, not root).

**Fix:** Added `ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo` before the rustup command, created the directories with `mkdir -p`, and set permissions with `chmod -R a+rX`. Also added `ENV PATH="/opt/cargo/bin:${PATH}"` so cargo/rustc are on the path.

### compose.yaml: disabled pod creation

`podman-compose` creates a pod by default, which conflicts with `userns_mode: keep-id` (`--userns and --pod cannot be set together`).

**Fix:** Added `x-podman: in_pod: false` at the top of `dev/compose.yaml` to disable pod creation.

## Task 1.6: Container runtime fixes

### compose.yaml: writable CARGO_HOME via named volume

The Containerfile sets `CARGO_HOME=/opt/cargo` with read-only permissions (`a+rX`). At runtime, cargo needs to write git checkouts and registry caches to `$CARGO_HOME`, causing "Permission denied" errors.

**Fix:** Added `CARGO_HOME=/workspace/.cargo` environment variable and a `cargo-cache` named volume mounted at `/workspace/.cargo` to provide a persistent, writable cargo cache. The toolchain binaries in `/opt/cargo/bin` remain accessible via PATH.

### Build failure: upstream dependency breakage (not a container issue)

`primefield v0.14.0-pre.6` (transitive dependency of `yubikey`) has type mismatches with current `crypto-bigint`/`ctutils`. The same failure occurs on the host. Not a container environment issue.
