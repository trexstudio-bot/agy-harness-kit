# Docker, Isolated VM & gVisor Zero-Trust Sandboxes

## Host vs. Linux Container `node_modules` Binary Mismatch
- Native binaries compiled on Apple Silicon macOS or Windows (`esbuild`, `swc`, `sharp`, SQLite native bindings) cannot be shared with Linux containers.
- Mount an isolated named volume (e.g., `app_node_modules:/app/node_modules`) inside `docker-compose.yml` and `docker-compose.sandbox.yml` to shadow host `node_modules`.

## Preventing Stop Hooks from Auto-Launching Docker Desktop / OrbStack
- Calling `docker info` or `docker compose ps` directly on macOS can trigger Docker CLI auto-start of Docker Desktop or OrbStack on plain chat turns.
- Probe `~/.orbstack/run/docker.sock` / `~/.docker/run/docker.sock` directly via Python `socket.AF_UNIX` (0.5s timeout) first, and invoke `docker compose` only when the daemon is genuinely running.

## Kernel-Level Isolation with `gVisor` (`runsc`)
- For untrusted scripts or security analysis, pair Docker with `gVisor` (`runsc`) using `--network=none` by default (`internal: true` compose network) and explicit non-root `user`, `cap_drop: [ALL]`, `no-new-privileges:true`, and memory/CPU/PID limits.
- When running inside a nested Linux VM container environment, configure `runsc --ignore-cgroups` if host cgroup delegation is restricted.

## Isolating Credentials During Dependency Vulnerability Scans (OSV-Scanner)
- When mounting a workspace into a read-only dependency scanner container (`osv-scanner`), mask any credential subdirectories with empty anonymous volumes and keep scanning on an isolated network so test sandboxes remain `internal: true`.
