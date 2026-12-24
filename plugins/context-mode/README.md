# Context Mode (Antigravity Plugin Wrapper v2.4.1)

Self-contained Antigravity plugin wrapping the open-source [`mksglu/context-mode`](https://github.com/mksglu/context-mode) MCP server alongside an Antigravity-native `PreToolUse` output-throttling hook (`scripts/context_mode_hook.py`) and an env-scrubbing launcher (`scripts/launcher.mjs`).

## Key Capabilities
- **Scrubbed-Env MCP Sandbox (`scripts/launcher.mjs`)**: Strips sensitive host variables (`*KEY*`, `*SECRET*`, `*TOKEN*`, `AWS_*`, `OCI_*`, `GITHUB_TOKEN`, etc.) before spawning the local MCP server while preserving legitimate `PATH` and runtime binaries.
- **Native Output Throttling (`scripts/context_mode_hook.py`)**:
  - Auto-rewrites single unbounded `git log`, `docker logs` (non-`-f`), and `tree` commands with safe bounds (`overwrite`, zero retry loop).
  - Blocks unbounded recursive scans (`find` without `-maxdepth`, unbounded `rg`/`grep -r`, `cat >32KB`, un-ranged `read_file >64KB`) while permitting bounded pipes, PowerShell `Get-Content -TotalCount/-Tail`, heredocs, and windowed media/document reads.
  - Supports explicit `CTX_HOOK_BYPASS=1` prefix when raw full output is intentionally required.
- **Zero Global npm Pollution**: Dependencies install inside the plugin directory (`npm install --no-audit --no-fund`) so Antigravity launches cleanly offline.

## Security Notice (Standalone Installation)
Installing `context-mode` standalone **without `agy-harness`** runs `scripts/launcher.mjs` with an `os.homedir()` root fallback whenever `CTX_ROOT_DIR` is unset and Antigravity launches the server from `~/.gemini/config/plugins/`, without `agy-harness` `PreToolUse` secret/credential file guards on `ctx_index` and `ctx_execute`.

For safe operation, either install `agy-harness` alongside `context-mode` (the default in `install.sh` / `install.ps1`) or explicitly pin `CTX_ROOT_DIR` to a single workspace directory.

## Updating the Upstream `context-mode` Dependency
1. Update `"context-mode"` version in `package.json`.
2. Run `npm install --no-audit --no-fund` inside the installed plugin directory (or re-run `./install.sh --upgrade`).
3. Restart Antigravity and verify with `ctx_doctor`.

## Running Tests
```bash
python3 tests/test_context_mode_hook.py
```
