# Skill Guard (v3.0.0)

Zero-dependency (Python 3.9+ stdlib) 5-layer security gate for third-party AI skills, uploaded archives (`.zip`, `.tar.gz`, `.whl`, `.skill`, nested archives), and live MCP servers across macOS, Linux, and Windows.

## 5 Defense Layers
1. **Python AST Dataflow Taint Analysis** (`sg_ast.py`): Tracks aliases, dynamic imports, `os.environ` / file reads flowing into network sinks, and obfuscated `exec`/`eval` chains.
2. **JS/TS Dataflow Taint Analysis** (`sg_js.py`): Detects dynamic `child_process`, credential reads, `fetch`/`http` exfiltration, and prototype/hook abuse in bundled scripts.
3. **Multi-View De-obfuscation, Prompt Injection & LOLBins** (`sg_rules.py`): Catches multilingual prompt injections, `<IMPORTANT>` MCP tool poisoning, BiDi/Unicode Tag smuggling, multi-layer Base64/Hex/Octal/ROT13 payloads, `DYLD_INSERT_LIBRARIES`/`LD_PRELOAD`/`NODE_OPTIONS`, credential-DB reads, Windows LOLBins, dangerous config files (`.envrc`, `.vscode/tasks.json`, `.github/workflows`), and polyglot PDF/PNG/SVG payloads while printing a full **Capabilities** summary.
4. **Live MCP Tool-Pinning & Anti-Rug-Pull** (`sg_mcp.py`): Inspects remote HTTPS or local stdio MCP tool schemas, pins deterministic SHA-256 digests (`mcp-pin`), and fails closed (`exit 2`) if tools mutate silently (`mcp-check`).
5. **Opt-In Threat Intel & Monotonic Semantic Judge** (`sg_intel.py`, `sg_judge.py`): Optional `--osv` (OSV.dev malware/CVE lookup), `--vt` (VirusTotal hash-only lookup — never uploads files), `--judge-bundle` (nonce-fenced 24 KB dossier for read-only subagent review), and zero-TOCTOU `--stage` + `verify --sha256`.

## Usage
```bash
P="$HOME/.gemini/config/plugins/skill-guard/scripts/skill_guard.py"

# Scan + quarantine stage (fail-closed on BLOCK)
python3 "$P" scan "https://github.com/<owner>/<repo>" --stage /tmp/sg-stage --judge-bundle /tmp/sg-judge.txt

# Verify staged tree SHA-256 right before copying/installing
python3 "$P" verify /tmp/sg-stage --sha256 "<tree_sha256>"

# Pin and re-verify a live MCP server
python3 "$P" mcp-pin --name "my-mcp" --url "https://mcp.example.com/mcp"
python3 "$P" mcp-check --name "my-mcp" --url "https://mcp.example.com/mcp"
```

## Running Tests
```bash
python3 tests/test_skill_guard.py
```
