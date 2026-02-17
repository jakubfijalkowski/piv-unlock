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
