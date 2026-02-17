# Development Environment Specification

## Overview

A podman-based development environment that sandboxes the build process of `piv-keyring-unlock`, provides access to the host's YubiKey PIV subsystem via pcscd socket forwarding, and supports running multiple concurrent Claude Code instances against the same repository checkout.

All development infrastructure files live in the `dev/` directory within the repository. Container orchestration is handled by podman-compose, with a justfile at the repository root providing the developer-facing interface.

## File Layout

```
piv-keyring-unlock/
├── justfile                # Developer command interface (repository root)
└── dev/
    ├── Containerfile       # Podman image definition
    ├── compose.yaml        # podman-compose service definition
    └── gitconfig           # Container-local git config overrides
```

## Container Image

### Base Image

Arch Linux container from the official repository:

```
archlinux:base-devel
```

The `base-devel` variant is chosen because it includes `gcc`, `make`, `pkgconf`, and other build essentials required by Rust native crate compilation (e.g., `pcsclite` headers, linking against `libpcsclite.so`).

### Containerfile

The image is defined in `dev/Containerfile`.

#### System Packages

The following packages are installed via `pacman -Syu --noconfirm` (cache cleaned with `pacman -Scc --noconfirm`):

| Package             | Purpose                                                    |
|---------------------|------------------------------------------------------------|
| `pcsclite`          | Client library (`libpcsclite.so`) for PC/SC smartcard API  |
| `git`               | Version control (already in base-devel, listed explicitly)  |
| `rustup`            | Rust toolchain installer                                   |
| `openssh`           | SSH client (for general development use)                   |
| `yubikey-manager`   | `ykman` CLI for YubiKey management (PIV reset, inspection) |
| `yubico-piv-tool`   | Low-level PIV tool for YubiKey debugging                   |
| `neovim`            | Text editor (configured as default via `EDITOR=nvim`)      |
| `nodejs`            | JavaScript runtime (required for Codex CLI)                |
| `npm`               | Node package manager (used to install Codex CLI)           |

Note: The container does NOT run `pcscd` — it accesses the host's pcscd daemon via socket forwarding. Only the client library is needed.

#### Rust Toolchain

Installed via `rustup` as the `dev` user (after user creation):

```dockerfile
RUN rustup default stable
```

The `stable` toolchain is used. The project's `Cargo.toml` specifies `edition = "2024"`, which requires Rust 1.85+. The Arch `rustup` package provides the latest stable release, which satisfies this. Because the toolchain is installed as the `dev` user, it goes to the default locations (`~/.rustup` for toolchains, `~/.cargo/bin` for binaries) with no special `RUSTUP_HOME`/`CARGO_HOME` overrides needed.

#### Claude Code

Installed via the native installer as the `dev` user (after user creation):

```dockerfile
RUN curl -fsSL https://claude.ai/install.sh | bash
```

The native installer downloads a self-contained binary and places it at `~/.local/bin/claude` (i.e., `/home/dev/.local/bin/claude`). This path is included in `PATH` via the earlier `ENV PATH` directive. The native installation does not require Node.js or npm. It automatically updates in the background to keep Claude Code on the latest version.

#### Codex CLI

Installed via npm as the `dev` user (after Node.js/npm are installed):

```dockerfile
RUN npm config set prefix ~/.local && npm install -g @openai/codex
```

The `npm config set prefix ~/.local` redirects global npm installs to `~/.local/bin`, which is already on `PATH`. This installs the Codex CLI (`codex`) alongside Claude Code.

#### Working Directory

The default working directory is `/workspace`, which is where the repository bind mount lands:

```dockerfile
WORKDIR /workspace
```

#### Container User

The Containerfile creates a dedicated `dev` user with UID/GID 1000:

```dockerfile
RUN groupadd --gid 1000 dev \
    && useradd --uid 1000 --gid 1000 -m -s /bin/bash dev \
    && echo "dev ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers.d/dev \
    && chmod 0440 /etc/sudoers.d/dev
```

This creates a proper user entry in `/etc/passwd` with a real home directory at `/home/dev`, rather than relying solely on podman's `userns_mode: keep-id` to synthesize a passwd entry at runtime.

**UID/GID 1000**: Matches the conventional first non-root user on most Linux systems. When combined with `userns_mode: keep-id`, podman maps the host user's UID to 1000 inside the container, so the pre-created `dev` user is used directly.

**Passwordless sudo**: Grants the `dev` user unrestricted `sudo` access without a password. This is safe because the container is the sandbox boundary — the user is already effectively root from a container-escape perspective, and passwordless sudo avoids friction when installing packages or debugging during development.

**`USER dev` directive**: The Containerfile switches to the `dev` user before installing the Rust toolchain and Claude Code. All subsequent `RUN` instructions and the default `CMD` execute as this user.

**`HOME` and `USER` environment variables**: Set explicitly in the Containerfile so that tools (git, cargo, claude) resolve the home directory correctly regardless of how the container is launched.

**`EDITOR=nvim` environment variable**: Sets neovim as the default editor inside the container, used by git and other tools that invoke `$EDITOR`.

The `/workspace` directory is created and owned by `dev:dev` so the bind mount landing point has correct ownership.

### Full Containerfile

```dockerfile
FROM archlinux:base-devel

# System packages
RUN pacman -Syu --noconfirm \
        pcsclite \
        git \
        rustup \
        openssh \
        yubikey-manager \
        yubico-piv-tool \
        neovim \
        nodejs \
        npm \
    && pacman -Scc --noconfirm

# Container user (UID/GID 1000 for userns keep-id compatibility)
RUN groupadd --gid 1000 dev \
    && useradd --uid 1000 --gid 1000 -m -s /bin/bash dev \
    && echo "dev ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers.d/dev \
    && chmod 0440 /etc/sudoers.d/dev

RUN mkdir -p /workspace \
    && chown -R dev:dev /workspace

USER dev
WORKDIR /home/dev

ENV HOME=/home/dev
ENV USER=dev
ENV PATH="/home/dev/.cargo/bin:/home/dev/.local/bin:${PATH}"
ENV EDITOR=nvim

# Rust toolchain
RUN rustup default stable

# Claude Code (native installer, installs to ~/.local/bin/claude)
RUN curl -fsSL https://claude.ai/install.sh | bash

# Codex CLI (OpenAI)
RUN npm config set prefix ~/.local && npm install -g @openai/codex

WORKDIR /workspace
CMD ["bash"]
```

The image is intentionally minimal. No pcscd daemon, no D-Bus, no desktop notification support — these are either forwarded from the host or not needed during development.

## Git Configuration

### Static Gitconfig File

Instead of generating a gitconfig at runtime, a static `dev/gitconfig` file is checked into the repository. It is accessible inside the container via the workspace bind mount and used as the global git config via the `GIT_CONFIG_GLOBAL` environment variable.

### `dev/gitconfig`

```ini
[user]
    name = Jakub Fijałkowski
    email = kuba@codinginfinity.me

[core]
    pager = cat

[commit]
    gpgsign = false

[tag]
    gpgsign = false

[interactive]
    diffFilter =

[credential]
    helper = store --file ~/.local/share/dev/piv-tokens

[url "https://github.com/"]
    insteadOf = git@github.com:
```

### How It Works

**`[user]` section**: Provides the committer identity directly rather than including the host's `~/.gitconfig`. This avoids issues where host git settings (e.g., GPG signing, interactive diff filters referencing host-only binaries) break inside the container.

**`[core]` section**: Sets `pager = cat` to disable paging, which avoids issues with `less` or other pagers that may not be configured inside the container.

**`[commit]` and `[tag]` sections**: Explicitly disable GPG signing. The host may have GPG signing enabled, but the container does not have access to the host's GPG keyring.

**`[interactive]` section**: Clears `diffFilter` to prevent git from invoking a host-specific diff filter binary (e.g., `delta`) that is not installed in the container.

**`[credential]` section**: Points git's credential store helper at the PAT tokens file (`~/.local/share/dev/piv-tokens`), which is bind-mounted read-only from the host.

**`[url]` section**: Transparently rewrites all `git@github.com:` SSH URLs to `https://github.com/` HTTPS URLs. This means the repository's `.git/config` keeps its SSH remote on the host, but inside the container all pushes/fetches use HTTPS — no SSH agent forwarding needed.

**`GIT_CONFIG_GLOBAL` environment variable**: Set in `compose.yaml` to `/workspace/dev/gitconfig`. Since the entire repository is mounted at `/workspace`, the gitconfig is already available inside the container — no separate bind mount needed. Git reads this instead of `~/.gitconfig` as its global config, completely replacing the host's global git configuration with container-appropriate settings.

## Compose Configuration

### `dev/compose.yaml`

podman-compose manages the container lifecycle. The compose file defines a single service with all required mounts, environment variables, and runtime configuration.

```yaml
x-podman:
  in_pod: false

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
      - HOME=/home/dev
      - GIT_CONFIG_GLOBAL=/workspace/dev/gitconfig
    volumes:
      - ..:/workspace
      - ${HOME}/.claude:/home/dev/.claude
      - ${HOME}/.claude.json:/home/dev/.claude.json
      - ${HOME}/.codex:/home/dev/.codex
      - ${HOME}/.local/share/dev/piv-tokens:/home/dev/.local/share/dev/piv-tokens:ro
      - cargo-cache:/home/dev/.cargo
      - /run/pcscd/pcscd.comm:/run/pcscd/pcscd.comm:ro

volumes:
  cargo-cache:
```

### Key Configuration Details

**`x-podman: in_pod: false`**: Disables podman-compose's default behavior of creating a pod for the compose project. Pod creation conflicts with `userns_mode: keep-id` in some podman versions.

**`userns_mode: keep-id`**: The podman-compose equivalent of `podman run --userns=keep-id`. Maps the invoking user's UID:GID to UID/GID 1000 inside the container, matching the `dev` user created in the Containerfile. Files created on bind mounts have correct host ownership.

**`init: true`**: Runs a tiny init process (equivalent to `--init`) for proper signal handling and zombie process reaping.

**`stdin_open: true` + `tty: true`**: Equivalent to `podman run -it`. Required for Claude Code's interactive TUI and for the shell recipe.

**`HOME=/home/dev`**: Overrides the home directory to match the container's `dev` user. This ensures tools that resolve `$HOME` (git, cargo, claude) find the correct home directory regardless of how podman maps the host user.

**`GIT_CONFIG_GLOBAL=/workspace/dev/gitconfig`**: Since the entire repository is mounted at `/workspace`, the `dev/gitconfig` file is already available inside the container at `/workspace/dev/gitconfig`. No separate bind mount needed — it piggybacks on the workspace mount.

**No `CARGO_HOME` override**: The cargo home directory stays at its default location (`~/.cargo`, which resolves to `/home/dev/.cargo`). The named volume `cargo-cache` is mounted at `/home/dev/.cargo`, so cargo's registry index, downloaded crates, and git checkouts persist across container runs. The Rust toolchain binaries (`cargo`, `rustc`, etc.) are also installed by `rustup` to `~/.cargo/bin` and baked into the image — since the named volume shadows the image layer at `/home/dev/.cargo`, the toolchain binaries from the image are only available on first run (the volume is initialized from the image layer on first mount).

**`${HOME}` and `${TERM}` interpolation**: podman-compose interpolates environment variables from the host environment. `$HOME` on the left side of volume mounts expands to the host user's home directory, while `/home/dev` on the right side is the fixed container path.

**Volume details**:

| Host Path                        | Container Path                            | Mode | Purpose                                   |
|----------------------------------|-------------------------------------------|------|-------------------------------------------|
| `..` (project root)             | `/workspace`                              | rw   | Repository checkout (shared worktree)     |
| `~/.claude/`                    | `/home/dev/.claude`                       | rw   | Claude Code config, auth, and memory      |
| `~/.claude.json`                | `/home/dev/.claude.json`                  | rw   | Claude Code OAuth tokens                  |
| `~/.codex/`                     | `/home/dev/.codex`                        | rw   | Codex CLI config and auth                 |
| `~/.local/share/dev/piv-tokens` | `/home/dev/.local/share/dev/piv-tokens`   | ro   | GitHub PAT for HTTPS push                 |
| `cargo-cache` (named volume)    | `/home/dev/.cargo`                        | rw   | Persistent cargo registry and build cache |
| `/run/pcscd/pcscd.comm`         | `/run/pcscd/pcscd.comm`                   | ro   | Host pcscd socket for YubiKey access      |

Note on `~/.claude/` and `~/.claude.json`: Mounted read-write because Claude Code writes session data, preferences, and OAuth tokens during operation. All container instances share the same Claude Code identity and configuration.

Note on `~/.codex/`: Mounted read-write for Codex CLI configuration and authentication. All container instances share the same Codex CLI identity.

Note on `cargo-cache`: A named volume rather than a bind mount, mounted at `/home/dev/.cargo` (the default cargo home). This persists across container runs, avoiding repeated downloads of the crate registry and recompilation. The volume is managed by podman and survives `podman-compose down` (but not `down --rmi all` with volume pruning).

### Networking

The container uses podman's default networking (slirp4netns or pasta). This provides:

- Outbound internet access for `cargo fetch`, `git push`
- DNS resolution via host's resolver
- No inbound port exposure needed

## YubiKey Access via pcscd Socket

### Architecture

```
┌──────────────────────┐     ┌──────────────────────────────┐
│       Host           │     │        Container              │
│                      │     │                               │
│  YubiKey ──► pcscd ──┼─────┼──► /run/pcscd/pcscd.comm     │
│              daemon   │     │      (bind mount, ro)        │
│                      │     │                               │
│  /run/pcscd/         │     │  libpcsclite.so ──► socket    │
│    pcscd.comm        │     │  (client library)             │
└──────────────────────┘     └──────────────────────────────┘
```

The host runs `pcscd` (started via systemd: `systemctl start pcscd.socket`). The container bind-mounts the socket read-only. The `pcsclite` package inside the container provides `libpcsclite.so`, which the `yubikey` Rust crate links against. When the application calls into pcsclite, the library connects to the forwarded socket and communicates with the host's pcscd, which in turn talks to the physical YubiKey.

### Prerequisites on Host

The host must have:

1. `pcscd` running: `systemctl enable --now pcscd.socket`
2. The socket file present at `/run/pcscd/pcscd.comm`
3. The current user must have permission to access the socket (typically via the `scard` or `pcscd` group, or via systemd socket activation which grants access to logged-in users)

### Troubleshooting

If the application inside the container cannot communicate with the YubiKey:

1. Verify host pcscd is running: `systemctl status pcscd`
2. Verify socket exists: `ls -la /run/pcscd/pcscd.comm`
3. Verify from host: `pcsc_scan` (should list connected readers)
4. Verify inside container: the application should detect connected YubiKeys during `init` or `device add`

## Multiple Claude Code Instances

### Shared Worktree Model

All Claude Code instances operate on the same repository checkout at `/workspace`. This is the simplest model and works because:

1. Git's internal file-level locking prevents concurrent operations from corrupting the repository
2. Claude Code instances can edit different files concurrently without conflict
3. When two instances edit the same file, the last write wins — this is acceptable in a development workflow where the human operator coordinates which instances work on which tasks

### Launching Multiple Instances

Each `just dev` invocation calls `podman-compose run --rm dev claude`, which creates a new one-off container from the `dev` service definition. Multiple invocations in separate terminals create independent containers that all share the same `/workspace` bind mount.

```
┌─────────────────────────────────────────────────┐
│  Terminal 1: just dev                            │
│  ┌─────────────────────────────────────────────┐ │
│  │ podman-compose run --rm dev claude          │ │
│  │   → Claude Code TUI (instance 1)           │ │
│  └─────────────────────────────────────────────┘ │
├─────────────────────────────────────────────────┤
│  Terminal 2: just dev                            │
│  ┌─────────────────────────────────────────────┐ │
│  │ podman-compose run --rm dev claude          │ │
│  │   → Claude Code TUI (instance 2)           │ │
│  └─────────────────────────────────────────────┘ │
├─────────────────────────────────────────────────┤
│  Terminal 3: just dev                            │
│  ┌─────────────────────────────────────────────┐ │
│  │ podman-compose run --rm dev claude          │ │
│  │   → Claude Code TUI (instance 3)           │ │
│  └─────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────┘
           ▼           ▼           ▼
    ┌──────────────────────────────────────┐
    │  /workspace (shared bind mount)       │
    │  Same repository, same files          │
    └──────────────────────────────────────┘
```

### Instance Naming

Container instances are named by podman-compose's default scheme (service name + incremental suffix). No custom naming convention is imposed.

### Concurrency Controls

No explicit locking mechanism is introduced. The shared worktree model relies on:

- **Git**: Atomic operations via lockfiles (`index.lock`, `refs/` locks)
- **File system**: POSIX atomic rename guarantees on ext4/btrfs
- **Human coordination**: The operator decides which Claude Code instance works on which files/tasks

When a container exits (Claude Code session ends), the container is automatically removed (`--rm`).

## Helper Script: Justfile

The project uses a `justfile` at the repository root as the primary developer interface. All recipes invoke `podman-compose` with the compose file at `dev/compose.yaml`.

### Recipes

#### `just build-image`

Builds the container image from the Containerfile via podman-compose:

```just
build-image:
    podman-compose -f dev/compose.yaml build
```

Rebuilding is idempotent — podman layer caching makes subsequent builds fast. The compose `build` section specifies context (`..`, the repo root) and the dockerfile path (`dev/Containerfile`).

#### `just dev`

The primary recipe. Launches an interactive Claude Code session inside the container:

```just
dev *args:
    podman-compose -f dev/compose.yaml run --rm dev claude --dangerously-skip-permissions {{ args }}
```

`podman-compose run` creates a one-off container from the `dev` service definition. The `--rm` flag removes the container when the session ends. The `claude --dangerously-skip-permissions` command launches Claude Code with all tool permissions auto-approved — this is safe because the container itself is the sandbox boundary.

The `*args` parameter accepts arbitrary additional arguments that are forwarded to the `claude` invocation. For example: `just dev --model sonnet`, `just dev --resume`, or `just dev -p "fix the build"`. When called without arguments, `just dev` behaves identically to a plain `claude --dangerously-skip-permissions` invocation.

Each invocation in a separate terminal creates an independent container instance, all sharing the same workspace. This is how multiple Claude Code instances are launched concurrently.

#### `just shell`

Opens a plain bash shell inside the container instead of Claude Code, for manual development and debugging:

```just
shell:
    podman-compose -f dev/compose.yaml run --rm dev bash
```

Same as `just dev` but runs `bash` instead of `claude`.

#### `just build`

Compiles the project inside the container (one-shot, non-interactive):

```just
build:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo build
```

The `-T` flag disables pseudo-TTY allocation since this is a non-interactive batch command. Output goes directly to stdout.

#### `just test`

Runs the unit test suite inside the container (no YubiKey required):

```just
test:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test
```

#### `just test-integration`

Runs unit tests AND integration tests that require a real YubiKey with factory-default credentials:

```just
test-integration:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test --features integration
```

The pcscd socket is already configured in the compose service, so integration tests that interact with a real YubiKey work automatically. See `testing.md` for device requirements and test details.

#### `just install`

Builds a release binary and installs it to a local path (default: `~/.local/bin`):

```just
install prefix="~/.local/bin":
    cargo build --release
    install -Dm755 target/release/piv-keyring-unlock {{ prefix }}/piv-keyring-unlock
```

The `prefix` parameter defaults to `~/.local/bin` but can be overridden: `just install /usr/local/bin`. Note: this recipe runs `cargo build --release` directly (not inside the container), so it requires a Rust toolchain on the host.

#### `just clean`

Removes the container image and build artifacts:

```just
clean:
    podman-compose -f dev/compose.yaml down --rmi all
    cargo clean
```

`down --rmi all` stops any running containers from this compose project and removes the built image.

### Full Justfile

```just
# Build the development container image
build-image:
    podman-compose -f dev/compose.yaml build

# Launch Claude Code in the development container
dev *args:
    podman-compose -f dev/compose.yaml run --rm dev claude --dangerously-skip-permissions {{ args }}

# Open a shell in the development container
shell:
    podman-compose -f dev/compose.yaml run --rm dev bash

# Build the project inside the container
build:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo build

# Run unit tests inside the container (no YubiKey required)
test:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test

# Run integration tests inside the container (requires YubiKey with default credentials)
test-integration:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test --features integration

# Install the binary to a local path (default: ~/.local/bin)
install prefix="~/.local/bin":
    cargo build --release
    install -Dm755 target/release/piv-keyring-unlock {{ prefix }}/piv-keyring-unlock

# Remove the dev image and build artifacts
clean:
    podman-compose -f dev/compose.yaml down --rmi all
    cargo clean
```

## Token File Format

### `~/.local/share/dev/piv-tokens`

This file uses git's credential store format. Each line is a URL with embedded credentials:

```
https://<github-username>:<personal-access-token>@github.com
```

The PAT must have at least `repo` scope for push access. This file is:

- Created manually by the developer (one-time setup)
- Located outside the repository (never committed)
- Bind-mounted read-only into the container
- Used by git's `credential-store` helper, which reads it on every `git push`

### `~/.claude/`, `~/.claude.json`, and `~/.codex/`

Claude Code uses two host paths:

- **`~/.claude/`** — Configuration directory containing `settings.json` (user-level settings), `CLAUDE.md` (user memory), and session/cache data. Bind-mounted read-write to `/home/dev/.claude`.
- **`~/.claude.json`** — OAuth tokens and preferences. Bind-mounted read-write as a separate file to `/home/dev/.claude.json`.

Codex CLI uses one host path:

- **`~/.codex/`** — Configuration and authentication data. Bind-mounted read-write to `/home/dev/.codex`.

All are mounted read-write because these tools write session data, preferences, and OAuth tokens during operation. All container instances share the same identities and configuration.

## Security Considerations

### Container Isolation

- The container runs rootless via podman — no root privileges on host
- `userns_mode: keep-id` maps the host user's UID to the container's `dev` user (UID 1000)
- The `dev` user has passwordless sudo inside the container, but this grants no host privileges
- The container has no `privileged` flag, no `cap_add`, no elevated capabilities
- Network access is outbound-only via slirp4netns/pasta

### Sensitive Data

- GitHub PAT is in a host file, bind-mounted read-only — never copied into the image
- Claude Code tokens are in `~/.claude/` and `~/.claude.json`, bind-mounted — never copied into the image
- The host's `~/.gitconfig` is NOT mounted — the container uses its own `dev/gitconfig` via `GIT_CONFIG_GLOBAL`, isolating the container from host git settings
- The pcscd socket is read-only — the container can communicate with YubiKey but cannot interfere with the daemon

### YubiKey PIN Handling

PIN entry for YubiKey operations requires `pinentry` — the container does not include a pinentry binary by default. If pinentry is needed inside the container (e.g., for manual testing of interactive flows), add `pinentry` to the Containerfile's pacman install list.

Integration tests that interact with the YubiKey use the default PIN/PUK/management key directly (bypassing pinentry). See `testing.md` for the full testing strategy.

## Host Prerequisites

Before first use, the developer must:

1. **Install podman and podman-compose**: `pacman -S podman podman-compose`
2. **Install just**: `pacman -S just`
3. **Start pcscd**: `systemctl enable --now pcscd.socket`
4. **Create token file**: `mkdir -p ~/.local/share/dev && echo 'https://user:ghp_TOKEN@github.com' > ~/.local/share/dev/piv-tokens && chmod 600 ~/.local/share/dev/piv-tokens`
5. **Authenticate Claude Code**: Run `claude` on the host at least once to populate `~/.claude/`
6. **Build the image**: `just build-image`

After setup, `just dev` launches a ready-to-use development environment.
