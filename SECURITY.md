# Security Policy

## Threat Model & Defense Boundaries

AGY Harness Kit is designed as a **deterministic defense-in-depth layer** for Antigravity coding agents:

- **Tier 1 (`deny` — hard block, never configurable off via JSON config)**:
  - Destructive host operations (`rm -rf /`, `rm -rf ~`, Windows `Remove-Item -Recurse C:\`, `curl | bash`, `irm | iex`, `base64 -d | sh`, `chmod -R /`, polyglot Python/Node `rmtree`/`rmSync`).
  - Docker container escapes (`--privileged`, `docker.sock` / Windows `//./pipe/docker_engine`, host root/home/credential mounts, `--network=host`, `--cap-add=SYS_ADMIN`, `seccomp=unconfined`).
  - Private keys & global credential files (`~/.ssh/id_*`, `*.pem`/`*.key`, `~/.aws/credentials`, `~/.oci/config`, `~/.gemini/config/config.json`, `~/.gemini/config/mcp_config.json`, WireGuard configs).
  - Hardcoded live API keys/tokens written via `write_file`/`edit_file` and hidden Unicode BiDi / Tag smuggling.
  - **Break-glass env var (`AGY_ALLOW_SECRET_READ=1`)**: Only secret-read / env-dump blocks can be intentionally overridden for a single command via the `AGY_ALLOW_SECRET_READ=1` environment variable (never configurable through `agy-harness.json` or `.agy-harness.json`); destructive host ops, Docker escapes, hardcoded key writes, and BiDi/Tag smuggling remain hard-denied.
- **Tier 2 (`force_ask`, auto fail-closed `deny` when `AGY_UNATTENDED=1`)**:
  - Destructive Git ops, project `.env` reads, env dumps, unsafe code-safety anti-patterns, `git push` pre-flight secret/test-deletion scans, and anti-tamper protection on installed plugins and `~/.gemini/config/agy-harness.json`.
- **Untrusted Repository Trust Gate**:
  - `.agents/verify.json` host execution requires an explicit SHA-256 hash pin in `~/.gemini/config/trusted_verify.json` (or `AGY_TRUST_VERIFY=1`).
  - Project-level `.agy-harness.json` is strictly **monotonic** — a cloned repository can add extra secret filename/regex rules, but can **never** disable checks or run host commands.
- **MCP Subprocess Env Scrubbing**:
  - `plugins/context-mode/scripts/launcher.mjs` strips `*KEY*`, `*SECRET*`, `*TOKEN*`, `AWS_*`, `OCI_*`, `GITHUB_TOKEN`, and related credential variables before spawning the local `context-mode` MCP server.
- **Standalone `context-mode` Security Notice**:
  - Installing `plugins/context-mode` standalone without `agy-harness` runs `scripts/launcher.mjs` with an `os.homedir()` root fallback (when `CTX_ROOT_DIR` is unset and spawned from `~/.gemini/config/plugins/`) without `agy-harness` `PreToolUse` secret/credential guards. Install `agy-harness` alongside `context-mode` or explicitly set `CTX_ROOT_DIR` to a dedicated workspace directory.

## Supported Versions

Only the latest minor release on `main` receives security updates.

## Reporting a Vulnerability or Hook Bypass

Please **do not** open a public GitHub issue for hook bypasses, sandbox escapes, RCE vectors, or `skill-guard` evasion techniques.

1. Use GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) once hosted, or contact the repository maintainers privately.
2. Include:
   - Affected plugin and version (`plugin.json`)
   - Minimal reproduction payload (stdin JSON or file snippet)
   - Expected verdict vs. observed verdict
   - OS and Python/Node version
3. Confirmed bypasses receive a regression test in `tests/behavioral_evals.json` / `tests/test_harness.py` or `tests/test_skill_guard.py` before release.
