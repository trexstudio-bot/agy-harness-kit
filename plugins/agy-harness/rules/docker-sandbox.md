---
trigger: model_decision
description: Host vs. Docker container isolation rules, hardened non-root sandbox security baselines, and container command conventions. Load when working with Dockerfile, docker-compose*.yml, package installation, test runners, untrusted scripts, or local dev servers.
---

# Docker Sandbox Isolation Rules (Host Orchestrates Containers)

## 1. Host vs. Container Responsibility Boundary
- **Host (macOS / Linux / Windows) orchestrates only**: The agent edits code, runs Git operations, reads rules/docs, and verifies UI visually in the browser on the host.
- **Containers execute untrusted & heavy work**: Prefer running untrusted scripts, package installs (`npm install` / `pip install`), test suites, builds, databases, and backend services inside containers instead of polluting the host environment.

## 2. Hardened Sandbox Security Baseline
Any verification/test sandbox (`docker-compose.sandbox.yml`) should enforce:
1. **Non-root execution**: Set an explicit non-root `user` (e.g., `"1000:1000"`).
2. **Least privilege**: `cap_drop: [ALL]` paired with `security_opt: [no-new-privileges:true]`.
3. **Resource quotas**: Set `mem_limit`, `cpus`, and `pids_limit`.
4. **Minimal mounts**: Mount only the active project workspace and isolated named volumes. Never mount `/`, `~`, `$HOME`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/etc`, or `/var/run/docker.sock`.
5. **Offline by default**: Use an `internal: true` Docker network for untrusted test sandboxes unless network access is explicitly required.

## 3. Kernel-Level Isolation (`gVisor` / Remote Sandbox)
- When inspecting untrusted third-party scripts or untrusted samples, prefer a `gVisor` (`runsc`) or isolated Linux VM runtime with `--network=none` by default, enabling outbound networking only when explicitly installing dependencies.

## 4. Hard-Blocked Docker Escape Flags
The `PreToolUse` hook deterministically denies:
- `--privileged`
- `/var/run/docker.sock` or Windows `//./pipe/docker_engine` socket mounts
- `--pid=host`, `--network=host`, `--ipc=host`, `--uts=host`
- `--cap-add=ALL`, `--cap-add=SYS_ADMIN`, `--security-opt seccomp=unconfined`
- Mounting host `/`, `~`, `$HOME`, or credential directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.gemini`)
