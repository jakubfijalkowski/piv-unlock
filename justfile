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

# Run tests inside the container
test:
    podman-compose -f dev/compose.yaml run --rm -T dev cargo test

# Remove the dev image and build artifacts
clean:
    podman-compose -f dev/compose.yaml down --rmi all
    cargo clean
