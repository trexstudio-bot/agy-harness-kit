---
trigger: model_decision
description: Load when running commands or tests that produce large output, analyzing large logs/data files, fetching and querying long technical docs, or conserving L1 context tokens using context-mode MCP tools alongside agy-harness security boundaries.
---

# Context Mode Routing & Security Boundary Rules (v2.5)

## 1. Memory Layering (L1.5 vs. L2)
- **`context-mode` (L1.5 Ephemeral Buffer)**: Local MCP sandbox + SQLite FTS5 indexing + Antigravity-native `PreToolUse` output throttling (intercepts unbounded `git log` / `git diff` / `docker logs` / `find` / `grep -r` / `rg` / `cat >32KB` and un-ranged `read_file >64KB` while allowing bounded queries cleanly).
- **`agy-harness` (L2 Disk Memory)**: Architectural decisions, pitfalls, handoff status, and acceptance benchmarks remain on disk (`docs/PROJECT_WIKI.md`, `progress.md`, `task_plan.md`, `features.json`) and can be queried via `ctx_index` + `ctx_search` without loading full files into L1.

## 2. When to Prefer `ctx_*` Tools
- **Verbose tests / builds / logs**: Wrap verbose container or search commands in `ctx_execute` (or `ctx_batch`) so only the filtered summary enters context. For short CLI commands caught by the gate, add `--stat` / `--tail 50` / `| head -n 50` (or prefix `CTX_HOOK_BYPASS=1` when full raw output is truly required).
- **Large files & docs (>64 KB)**: Use `ctx_index(path=...)` + `ctx_search`, `ctx_execute(file=...)`, or bounded `read_file` with `StartLine`/`EndLine`.
- **Long web documentation**: Index via `ctx_index(url=...)` and query with `ctx_search`; inspect token savings with `ctx_stats`.

## 3. Security Boundaries (Aligned with `agy-harness`)
- `ctx_execute` and `ctx_batch` run in a scrubbed local subprocess (`launcher.mjs` strips `*KEY*`/`*SECRET*`/`*TOKEN*`/`AWS_*`/`OCI_*`/`GITHUB_TOKEN`) and are audited in real time by `agy-harness` `PreToolUse`.
- **Use only for**: Read-only analysis, log/output filtering, indexing/search, or summarizing `docker compose exec` runs.
- **Never use `ctx_execute` / `ctx_batch` to**: Install host packages (`npm install`/`pip install`), pass Docker escape flags, read/write `.env` or protected harness files, or replace `edit_file`/`write_file` for editing source code.
