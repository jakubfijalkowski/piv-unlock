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

The following packages are installed via `pacman -Syu --noconfirm`:

| Package     | Purpose                                                    |
|-------------|------------------------------------------------------------|
| `pcsclite`  | Client library (`libpcsclite.so`) for PC/SC smartcard API  |
| `git`       | Version control (already in base-devel, listed explicitly)  |
| `nodejs`    | Runtime for Claude Code                                    |
| `npm`       | Package manager for installing Claude Code                 |
| `rustup`    | Rust toolchain installer                                   |
| `openssh`   | SSH client (for general development use)                   |

Note: The container does NOT run `pcscd` — it accesses the host's pcscd daemon via socket forwarding. Only the client library is needed.

#### Rust Toolchain

Installed via `rustup` during image build:

```dockerfile
RUN rustup default stable
```

The `stable` toolchain is used. The project's `Cargo.toml` specifies `edition = "2024"`, which requires Rust 1.85+. The Arch `rustup` package provides the latest stable release, which satisfies this.

#### Claude Code

Installed globally via npm:

```dockerfile
RUN npm install -g @anthropic-ai/claude-code
```

This requires Node.js 18+, satisfied by Arch's `nodejs` package which tracks the current release.

#### Working Directory

The default working directory is `/workspace`, which is where the repository bind mount lands:

```dockerfile
WORKDIR /workspace
```

#### No USER Directive

The Containerfile does NOT contain a `USER` directive. User identity is managed entirely at runtime via podman's `userns_mode: keep-id`, which:

1. Maps the host user's UID:GID to the same values inside the container
2. Automatically creates an `/etc/passwd` entry for that user
3. Ensures bind-mounted files appear with correct ownership

### Full Containerfile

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

The image is intentionally minimal. No pcscd daemon, no D-Bus, no desktop notification support — these are either forwarded from the host or not needed during development.

## Git Configuration

### Static Gitconfig File

Instead of generating a gitconfig at runtime, a static `dev/gitconfig` file is checked into the repository. It is bind-mounted into the container and used as the global git config via the `GIT_CONFIG_GLOBAL` environment variable.

### `dev/gitconfig`

```ini
[include]
    path = ~/.gitconfig

[credential]
    helper = store --file ~/.local/share/dev/piv-tokens

[url "https://github.com/"]
    insteadOf = git@github.com:
```

### How It Works

**`[include]` directive**: Includes the host's `~/.gitconfig`, which is bind-mounted read-only into the container at the same path. This pulls in the developer's `user.name`, `user.email`, aliases, and other personal preferences.

**`[credential]` section**: Points git's credential store helper at the PAT tokens file (`~/.local/share/dev/piv-tokens`), which is also bind-mounted read-only from the host.

**`[url]` section**: Transparently rewrites all `git@github.com:` SSH URLs to `https://github.com/` HTTPS URLs. This means the repository's `.git/config` keeps its SSH remote on the host, but inside the container all pushes/fetches use HTTPS — no SSH agent forwarding needed.

**`GIT_CONFIG_GLOBAL` environment variable**: Set in `compose.yaml` to point at the bind-mounted `dev/gitconfig` inside the container. Git reads this instead of `~/.gitconfig` as its global config. Since `dev/gitconfig` includes `~/.gitconfig` via the `[include]` directive, the host config is still honored — with container-local overrides layered on top.

## Compose Configuration

### `dev/compose.yaml`

podman-compose manages the container lifecycle. The compose file defines a single service with all required mounts, environment variables, and runtime configuration.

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

### Key Configuration Details

**`userns_mode: keep-id`**: The podman-compose equivalent of `podman run --userns=keep-id`. Maps the invoking user's UID:GID to the same values inside the container, so files created on bind mounts have correct host ownership.

**`init: true`**: Runs a tiny init process (equivalent to `--init`) for proper signal handling and zombie process reaping.

**`stdin_open: true` + `tty: true`**: Equivalent to `podman run -it`. Required for Claude Code's interactive TUI and for the shell recipe.

**`GIT_CONFIG_GLOBAL=/workspace/dev/gitconfig`**: Since the entire repository is mounted at `/workspace`, the `dev/gitconfig` file is already available inside the container at `/workspace/dev/gitconfig`. No separate bind mount needed — it piggybacks on the workspace mount.

**`${HOME}` and `${TERM}` interpolation**: podman-compose interpolates environment variables from the host environment. `$HOME` expands to the current user's home directory, ensuring mounts land at the correct paths.

**Volume details**:

| Host Path                            | Container Path                        | Mode | Purpose                                    |
|--------------------------------------|---------------------------------------|------|--------------------------------------------|
| `..` (project root)                  | `/workspace`                          | rw   | Repository checkout (shared worktree)      |
| `~/.gitconfig`                       | `~/.gitconfig`                        | ro   | Host git configuration (for include)       |
| `~/.claude/`                         | `~/.claude/`                          | rw   | Claude Code config, auth, and memory       |
| `~/.local/share/dev/piv-tokens`     | `~/.local/share/dev/piv-tokens`       | ro   | GitHub PAT for HTTPS push                  |
| `/run/pcscd/pcscd.comm`            | `/run/pcscd/pcscd.comm`              | ro   | Host pcscd socket for YubiKey access       |

Note on `~/.claude/`: Mounted read-write because Claude Code writes session data, preferences, and memory during operation. All instances share this directory — Claude Code handles its own file-level coordination.

### Networking

The container uses podman's default networking (slirp4netns or pasta). This provides:

- Outbound internet access for `cargo fetch`, `npm install`, `git push`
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
4. Verify inside container: the application's `piv status` command should detect connected YubiKeys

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
dev:
    podman-compose -f dev/compose.yaml run --rm dev claude --dangerously-skip-permissions
```

`podman-compose run` creates a one-off container from the `dev` service definition. The `--rm` flag removes the container when the session ends. The `claude --dangerously-skip-permissions` command launches Claude Code with all tool permissions auto-approved — this is safe because the container itself is the sandbox boundary.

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

Runs the test suite inside the container:

```just
test:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test
```

The pcscd socket is already configured in the compose service, so integration tests that interact with a real YubiKey work automatically.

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

### `~/.claude/`

Claude Code's configuration directory containing:

- `.claude.json` — OAuth tokens, preferences, MCP server config
- `settings.json` — User-level settings
- `CLAUDE.md` — User memory
- Session and cache data

This directory is bind-mounted read-write. All container instances share the same Claude Code identity and configuration.

## Security Considerations

### Container Isolation

- The container runs rootless via podman — no root privileges on host
- `userns_mode: keep-id` means processes inside run as the host user's UID, not root
- The container has no `privileged` flag, no `cap_add`, no elevated capabilities
- Network access is outbound-only via slirp4netns/pasta

### Sensitive Data

- GitHub PAT is in a host file, bind-mounted read-only — never copied into the image
- Claude Code tokens are in `~/.claude/`, bind-mounted — never copied into the image
- The host's `~/.gitconfig` is read-only — the container cannot modify host git config
- The pcscd socket is read-only — the container can communicate with YubiKey but cannot interfere with the daemon

### YubiKey PIN Handling

PIN entry for YubiKey operations requires `pinentry` — the container does not include a pinentry binary because:

1. Development builds and tests use mocked PIV interactions
2. Real YubiKey testing is done on the host or via a dedicated test recipe that mounts the necessary binaries

If pinentry is needed inside the container, add `pinentry` to the Containerfile's pacman install list.

## Host Prerequisites

Before first use, the developer must:

1. **Install podman and podman-compose**: `pacman -S podman podman-compose`
2. **Install just**: `pacman -S just`
3. **Start pcscd**: `systemctl enable --now pcscd.socket`
4. **Create token file**: `mkdir -p ~/.local/share/dev && echo 'https://user:ghp_TOKEN@github.com' > ~/.local/share/dev/piv-tokens && chmod 600 ~/.local/share/dev/piv-tokens`
5. **Authenticate Claude Code**: Run `claude` on the host at least once to populate `~/.claude/`
6. **Build the image**: `just build-image`

After setup, `just dev` launches a ready-to-use development environment.
