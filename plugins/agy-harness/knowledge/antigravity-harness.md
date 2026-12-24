# Antigravity Harness Engineering Lessons & Best Practices

## Hook Working Directory & Quoted Paths with Spaces
- Antigravity runs `hooks.json` commands with CWD set to the plugin root (where `hooks.json` lives), not the user's project workspace.
- Always invoke hook scripts via relative paths (`python3 scripts/<name>.py`) and resolve the active workspace from stdin JSON (`cwd` / `workspacePaths`). Always double-quote shell paths that may contain spaces.

## Strict `PreInvocation` & `Stop` Protojson Schemas & Loop Bounds
- Antigravity parses hook stdout with strict protojson; any unknown top-level key fails open and invalidates the hook output.
- `PreInvocation` fires before every model invocation (not once per user turn). Gate on `invocationNum == 0` for turn-level telemetry/context metering, keep `invocationNum > 0` silent (`{}`), and deduplicate via a state file under `artifactDirectoryPath/scratch/`.
- `Stop` hooks must always allow `USER_CANCELED`, `MAX_INVOCATIONS`, `ERROR`, and `continuationActive` retries beyond `MAX_CONTINUATION_RETRIES` so the user is never trapped in an infinite loop.

## Separating Heavy MCP Servers from Always-On Skills
- Workspace `.agents/skills.json` filters custom skill mounts but does not disable globally enabled plugins or global MCP servers.
- Package heavy or specialized MCP servers as separate plugins with `"disabled": true` by default so idle sessions pay zero tool-schema token tax.

## Parsing Nested Quotes & Polyglot Secret Reads
- A single `['"]([^'"]+)['"]` regex truncates `python3 -c "open('path/.env')"` at the first inner quote. Scan single-quoted and double-quoted literals independently and normalize concatenation / `bytes.fromhex` indirection.
- Destructive Node guards must match both `fs.rmSync` and `require('fs').rmSync` / `require('node:fs').rmSync`.

## Protecting Installed Plugins While Allowing Local Source Development
- `pre_tool_guard.py` locks `~/.gemini/config/plugins/agy-harness` and `~/.gemini/config/agy-harness.json` against silent agent tampering, while permitting normal editing and testing inside a checked-out source directory (`plugins/agy-harness/` or `global-plugin/agy-harness/`).
- After source changes, upgrade via `install.sh --upgrade` (or `install.ps1 -Upgrade`) and verify parity with `harness_doctor.py`.

## Sandbox Permission Denials & `context-mode` Routing
- Under a strict terminal sandbox, `run_command` reads/writes to `~/.gemini/config/` fail with `Operation not permitted`. Retry at most once before asking the user for host execution.
- Route high-output CLI commands and >64 KB files through `ctx_execute` / `ctx_index` + `ctx_search` to prevent L1 context rot.
