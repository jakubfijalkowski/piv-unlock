# Implementation Plan

## [ ] Phase 1: Development Environment Infrastructure

Implements the podman-based development environment specified in `specs/dev-environment.md`. After this phase, a developer can run `just build-image` followed by `just dev` to get an interactive Claude Code session inside a fully-configured container with YubiKey access, git integration, and Rust toolchain.

### [x] Task 1.1: Create `dev/Containerfile`

**Description:** Create the `dev/` directory and the Containerfile that defines the development container image. The image is based on `archlinux:base-devel` and installs system packages (pcsclite, git, nodejs, npm, rustup, openssh), the stable Rust toolchain via rustup, and Claude Code via npm. The working directory is set to `/workspace`. No `USER` directive — user identity is managed at runtime via podman's `userns_mode: keep-id`.

**File to create:** `dev/Containerfile`

**Content** (from spec):
```dockerfile
FROM archlinux:base-devel

# System packages
RUN pacman -Syu --noconfirm \
        pcsclite \
        git \
        nodejs \
        npm \
        rustup \
        openssh \
    && pacman -Scc --noconfirm

# Rust toolchain
RUN rustup default stable

# Claude Code
RUN npm install -g @anthropic-ai/claude-code

WORKDIR /workspace
```

**Acceptance criteria:**
1. File exists at `dev/Containerfile`
2. `podman build -f dev/Containerfile .` parses without syntax errors (dry-run with `podman build --no-cache -f dev/Containerfile . 2>&1 | head -5` should show the build starting, not a parse error)
3. File content matches the spec exactly (byte-for-byte comparison against the content above)

---

### [x] Task 1.2: Create `dev/gitconfig`

**Description:** Create the static git configuration file that is bind-mounted into the container and used as `GIT_CONFIG_GLOBAL`. It includes the host's `~/.gitconfig` for user identity, configures the credential store helper to use the PAT tokens file at `~/.local/share/dev/piv-tokens`, and rewrites SSH GitHub URLs to HTTPS so no SSH agent forwarding is needed inside the container.

**File to create:** `dev/gitconfig`

**Content** (from spec):
```ini
[include]
    path = ~/.gitconfig

[credential]
    helper = store --file ~/.local/share/dev/piv-tokens

[url "https://github.com/"]
    insteadOf = git@github.com:
```

**Acceptance criteria:**
1. File exists at `dev/gitconfig`
2. File content matches the spec exactly
3. `git config --file dev/gitconfig --list` parses without errors and outputs the expected keys:
   - `include.path=~/.gitconfig`
   - `credential.helper=store --file ~/.local/share/dev/piv-tokens`
   - `url.https://github.com/.insteadof=git@github.com:`

---

### [ ] Task 1.3: Create `dev/compose.yaml`

**Description:** Create the podman-compose service definition. Defines a single `dev` service with: build context pointing at the repo root, the Containerfile path, the `piv-keyring-unlock-dev` image name, `userns_mode: keep-id` for UID mapping, `init: true` for signal handling, interactive TTY settings, environment variables (`TERM`, `GIT_CONFIG_GLOBAL`), and volume mounts for the workspace, host gitconfig, Claude Code config, PAT tokens, and the pcscd socket.

**File to create:** `dev/compose.yaml`

**Content** (from spec):
```yaml
services:
  dev:
    build:
      context: ..
      dockerfile: dev/Containerfile
    image: piv-keyring-unlock-dev
    userns_mode: keep-id
    init: true
    stdin_open: true
    tty: true
    working_dir: /workspace
    environment:
      - TERM=${TERM}
      - GIT_CONFIG_GLOBAL=/workspace/dev/gitconfig
    volumes:
      - ..:/workspace
      - ${HOME}/.gitconfig:${HOME}/.gitconfig:ro
      - ${HOME}/.claude:${HOME}/.claude
      - ${HOME}/.local/share/dev/piv-tokens:${HOME}/.local/share/dev/piv-tokens:ro
      - /run/pcscd/pcscd.comm:/run/pcscd/pcscd.comm:ro
```

**Acceptance criteria:**
1. File exists at `dev/compose.yaml`
2. File content matches the spec exactly
3. YAML is valid: `python3 -c "import yaml; yaml.safe_load(open('dev/compose.yaml'))"` succeeds without errors
4. `podman-compose -f dev/compose.yaml config` parses the compose file without errors and shows the interpolated service definition

---

### [ ] Task 1.4: Create `justfile`

**Description:** Create the justfile at the repository root as the developer-facing command interface. Defines six recipes: `build-image` (build the container image), `dev` (launch interactive Claude Code session with `--dangerously-skip-permissions`), `shell` (launch interactive bash shell), `build` (one-shot `cargo build` inside container), `test` (one-shot `cargo test` inside container), and `clean` (remove image and build artifacts).

**File to create:** `justfile`

**Content** (from spec):
```just
# Build the development container image
build-image:
    podman-compose -f dev/compose.yaml build

# Launch Claude Code in the development container
dev:
    podman-compose -f dev/compose.yaml run --rm dev claude --dangerously-skip-permissions

# Open a shell in the development container
shell:
    podman-compose -f dev/compose.yaml run --rm dev bash

# Build the project inside the container
build:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo build

# Run tests inside the container
test:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test

# Remove the dev image and build artifacts
clean:
    podman-compose -f dev/compose.yaml down --rmi all
    cargo clean
```

**Acceptance criteria:**
1. File exists at `justfile` in the repository root
2. File content matches the spec exactly
3. `just --list` shows all six recipes with their comments:
   - `build-image` — "Build the development container image"
   - `dev` — "Launch Claude Code in the development container"
   - `shell` — "Open a shell in the development container"
   - `build` — "Build the project inside the container"
   - `test` — "Run tests inside the container"
   - `clean` — "Remove the dev image and build artifacts"
4. `just --evaluate` succeeds (no syntax errors in the justfile)

---

### [ ] Task 1.5: Build and verify the container image

**Description:** Run `just build-image` to build the container image from the Containerfile. Verify the image was created successfully and contains the expected tools. This is a live verification task that requires podman and podman-compose installed on the host.

**Steps:**
1. Run `just build-image` and verify it completes successfully (exit code 0)
2. Verify the image exists: `podman images | grep piv-keyring-unlock-dev` shows the image
3. Verify the image contains expected tools by running one-off commands:
   - `podman-compose -f dev/compose.yaml run --rm -T dev rustc --version` → outputs a Rust version ≥ 1.85
   - `podman-compose -f dev/compose.yaml run --rm -T dev node --version` → outputs a Node.js version ≥ 18
   - `podman-compose -f dev/compose.yaml run --rm -T dev claude --version` → outputs a Claude Code version
   - `podman-compose -f dev/compose.yaml run --rm -T dev pkg-config --libs libpcsclite` → outputs `-lpcsclite` (verifies pcsclite client library is installed)

**Acceptance criteria:**
1. `just build-image` exits with code 0
2. `podman images` lists `piv-keyring-unlock-dev`
3. All four tool version checks succeed (non-zero exit codes are failures)
4. `pkg-config --libs libpcsclite` outputs a valid linker flag inside the container

---

### [ ] Task 1.6: Verify container functionality

**Description:** Verify that the container environment works end-to-end for the core development workflows: building the Rust project, running tests, and verifying git configuration.

**Steps:**
1. Run `just build` and verify `cargo build` succeeds inside the container (the current `src/main.rs` with "Hello, world!" should compile)
2. Run `just test` and verify `cargo test` succeeds inside the container
3. Verify git configuration inside the container:
   - `podman-compose -f dev/compose.yaml run --rm -T dev git config --global --list` should include the gitconfig entries (credential helper, URL rewrite)
   - `podman-compose -f dev/compose.yaml run --rm -T dev env | grep GIT_CONFIG_GLOBAL` should show `GIT_CONFIG_GLOBAL=/workspace/dev/gitconfig`
4. Verify workspace mount: `podman-compose -f dev/compose.yaml run --rm -T dev ls /workspace/Cargo.toml` should succeed
5. Verify user identity mapping: `podman-compose -f dev/compose.yaml run --rm -T dev id` should show the host user's UID/GID

**Acceptance criteria:**
1. `just build` exits with code 0 and produces a binary in `target/debug/piv-keyring-unlock`
2. `just test` exits with code 0
3. Git config inside container includes expected entries
4. `GIT_CONFIG_GLOBAL` environment variable is set correctly
5. `/workspace/Cargo.toml` is accessible inside the container
6. UID inside container matches host UID
