#!/usr/bin/env python3
"""Global workspace-aware Stop & PostToolUse verification gate for agy-harness (v3.8).

Python 3 standard library only (zero third-party dependencies).
Designed for global plugin use:
- Zero false positives on plain/non-harness folders (only validates harness files
  that actually exist in the active workspace).
- Multi-worktree scoped `.agy_harness_dirty.<hash>` & `.agy_session_base_sha.<hash>` isolation +
  empty-repo / root-commit / `git commit --amend` safe diffing + `dirty_marker OR (current_HEAD != session_base_sha)`.
- Catches Neon multi-file drift bugs deterministically on Stop:
  * Cross-file typecheck priority strictly under Trust Gate (`tsc --noEmit`, `pyright`, `cargo check`, `go vet`)
  * Python syntax + AST duplicate method/class/function & duplicate dict-key checks
  * Pure read-only `node --check` strictly on `.mjs`/`.cjs` (zero `.js` JSX/ESM false positives)
  * Anti-reward-hacking diff gate (including deleted test files `+++ /dev/null`, 0-commit & root-commit repos)
  * `>= 4` changed source files blind-review nudge (`workflow-review-fix`)
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

from harness_config import HarnessConfig, load_config, tr

SKIP_TERMINATION_REASONS = {
    "USER_CANCELED",
    "MAX_INVOCATIONS",
    "MAX_FORCED_INVOCATIONS",
    "MAX_TOKEN_BUDGET_EXCEEDED",
    "TERMINAL_CUSTOM_HOOK",
    "ERROR",
}

MAX_AGENTS_MD_LINES = 150
MAX_CONTINUATION_RETRIES = 3
# Stop hook timeout is 60s in hooks.json; keep the whole project suite well inside it.
SUITE_TIME_BUDGET_SECONDS = 48
DIRTY_MARKER_NAME = ".agy_harness_dirty"
SESSION_BASE_SHA_NAME = ".agy_session_base_sha"
EMPTY_GIT_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
SOURCE_CODE_EXTS = (
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".rs", ".dart", ".java", ".kt", ".swift",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php",
    ".vue", ".svelte", ".css", ".scss", ".html", ".sh", ".sql",
)
BLIND_REVIEW_FILE_THRESHOLD = 4

# Files whose syntax the PostToolUse gate validates.
HARNESS_FILE_MARKERS = (
    "hooks.json",
    "verify.json",
    "skills.json",
    "features.json",
    "plugin.json",
    "mcp_config.json",
    "agy_hooks",
    "agy-harness",
    "context-mode",
    "skill-guard",
)
TRUSTED_VERIFY_REGISTRY = Path.home() / ".gemini" / "config" / "trusted_verify.json"
PLUGINS_DIR = (Path.home() / ".gemini" / "config" / "plugins").resolve()
PROJECT_MARKERS = (
    ".git",
    "AGENTS.md",
    "progress.md",
    "features.json",
    "task_plan.md",
    "docs/PROJECT_WIKI.md",
    "package.json",
    "pyproject.toml",
    "pubspec.yaml",
    "go.mod",
    "Cargo.toml",
)
PRIMARY_PROJECT_MARKERS = (".git", "AGENTS.md", "progress.md", "docs/PROJECT_WIKI.md", "features.json")
FILE_WRITE_TOOLS = {
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
}
MUTATING_COMMAND_RE = re.compile(
    r"(?:(?:^|[^0-9])>{1,2}\s*[^\s&]|\btee\b|\bsed\s+[^\n]*-i\b|\bperl\s+[^\n]*-i\b|\brm\b|\bmv\b|\bcp\b|\brsync\b|\btouch\b|\bmkdir\b"
    r"|\b(?:Set-Content|Add-Content|Clear-Content|Out-File|Remove-Item|Copy-Item|Move-Item|New-Item)\b"
    r"|\bpatch\b|\bgit\s+(?:apply|am|checkout|switch|merge|rebase|pull|reset|restore|stash|cherry-pick)\b"
    r"|\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|ci|add|remove|update|run\s+(?:format|fix|build))\b"
    r"|\bnpx\b|\bflutter\s+(?:pub|create)\b|\bcargo\s+(?:add|fmt)\b|\bgo\s+(?:get|mod)\b)",
    re.IGNORECASE,
)
INLINE_SCRIPT_RE = re.compile(
    r"\b(?:python3?|node)\s+(?:-[cep]|--eval|-(?:\s|$)|<<)",
    re.IGNORECASE,
)
INLINE_WRITE_RE = re.compile(
    r"(?:write_text|write_bytes|writeFile|appendFile|copyFile|renameSync|unlink|rmtree|shutil\.|os\.remove|os\.rename|os\.replace|os\.system|os\.popen|subprocess\.|child_process|execSync|spawnSync|execFile|mkdir\(|open\([^)]*['\"][wax+]|fs\.write|fs\.rm|fs\.mkdir)",
    re.IGNORECASE,
)
SCRIPT_EXEC_RE = re.compile(r"\b(?:python3?|node|uv\s+run|uvx)\b", re.IGNORECASE)
HEREDOC_START_RE = re.compile(r"(?:^|[\s;|&(])<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1(?=\s*(?:$|[;&|)#><]|2>))")
CAP_ADD_DANGEROUS_RE = re.compile(
    r"\bcap_add\s*:\s*(?:\[[^\]]*\b(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE)\b"
    r"|(?:[ \t]*\n[ \t]*-\s*[\"']?[A-Z0-9_]+[\"']?)*[ \t]*\n[ \t]*-\s*[\"']?(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE)\b)",
    re.IGNORECASE,
)


def _strip_heredoc_and_quotes(cmd: str) -> str:
    """Remove heredoc bodies and quoted literals while preserving trailing shell redirs (`cat <<'EOF' > out`)."""
    lines = cmd.splitlines()
    kept: list[str] = []
    delim: str | None = None
    for line in lines:
        if delim is not None:
            if line.strip() == delim:
                delim = None
            continue
        m = HEREDOC_START_RE.search(line)
        if m:
            prefix_raw = line[: m.start()]
            in_sq = prefix_raw.count("'") % 2 == 1
            in_dq = prefix_raw.count('"') % 2 == 1
            if not in_sq and not in_dq:
                before = prefix_raw.strip()
                if not before or not re.search(r"[0-9A-Za-z_]\s*$", before) or re.match(r"^(?:cat|tee|sh|bash|zsh|python3?|node)\b", before):
                    delim = m.group(2)
                    kept.append(prefix_raw + line[m.end() :])
                    continue
        kept.append(line)
    shell_only = "\n".join(kept)
    shell_only = re.sub(r"'[^']*'", "''", shell_only)
    shell_only = re.sub(r'"(?:\\.|[^"\\])*"', '""', shell_only)
    return shell_only


def is_mutating_command(cmd: str) -> bool:
    shell_surface = _strip_heredoc_and_quotes(cmd)
    if MUTATING_COMMAND_RE.search(shell_surface):
        return True
    if SCRIPT_EXEC_RE.search(shell_surface):
        if INLINE_SCRIPT_RE.search(cmd) and not INLINE_WRITE_RE.search(cmd):
            return False
        return True
    return False


def read_stdin_json() -> dict[str, Any]:
    if sys.stdin.isatty():
        return {}
    try:
        raw = sys.stdin.read().strip()
    except Exception:
        return {}
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def _plugins_dir() -> Path:
    override = os.environ.get("AGY_PLUGINS_DIR", "").strip()
    return (Path(override).expanduser() if override else (Path.home() / ".gemini" / "config" / "plugins")).resolve()


def _trusted_verify_registry() -> Path:
    override = os.environ.get("AGY_TRUSTED_VERIFY_REGISTRY", "").strip()
    return Path(override).expanduser() if override else (Path.home() / ".gemini" / "config" / "trusted_verify.json")


def _is_inside_plugins_dir(path: Path) -> bool:
    try:
        path.resolve().relative_to(_plugins_dir())
        return True
    except Exception:
        return False


def _workspace_score(path: Path) -> int:
    score = 0
    for marker in PROJECT_MARKERS:
        if (path / marker).exists():
            score += 2 if marker in PRIMARY_PROJECT_MARKERS else 1
    return score


def resolve_target_root(payload: dict[str, Any], cli_cwd: str | None = None) -> Path | None:
    """Resolve active workspace strictly from payload/CLI (never fall back to plugin dir)."""
    if cli_cwd and Path(cli_cwd).is_dir():
        return Path(cli_cwd).resolve()

    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(raw: Any) -> None:
        if not isinstance(raw, str) or not raw.strip():
            return
        p = Path(raw).expanduser()
        if not p.is_dir():
            return
        resolved = p.resolve()
        if resolved not in seen and not _is_inside_plugins_dir(resolved):
            seen.add(resolved)
            candidates.append(resolved)

    _add(payload.get("cwd"))
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for entry in ws_paths:
            _add(entry)

    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    return max(candidates, key=_workspace_score)


def _base_sha_scope_id(payload: dict[str, Any], repo_root: Path | None) -> str:
    """Stable per-(session, worktree) scope hash so parallel /swarm or worktree workers never collide."""
    import hashlib

    conv = str(payload.get("conversationId") or payload.get("sessionId") or "").strip()
    wt = str(repo_root.resolve()) if repo_root is not None else ""
    return hashlib.sha256(f"{conv}|{wt}".encode("utf-8")).hexdigest()[:12]


def dirty_marker_path(payload: dict[str, Any], repo_root: Path | None = None) -> Path | None:
    art = payload.get("artifactDirectoryPath")
    if isinstance(art, str) and art.strip():
        scope = _base_sha_scope_id(payload, repo_root)
        return Path(art) / "scratch" / f"{DIRTY_MARKER_NAME}.{scope}"
    return None


def session_base_sha_path(payload: dict[str, Any], repo_root: Path | None = None) -> Path | None:
    art = payload.get("artifactDirectoryPath")
    if isinstance(art, str) and art.strip():
        scope = _base_sha_scope_id(payload, repo_root)
        return Path(art) / "scratch" / f"{SESSION_BASE_SHA_NAME}.{scope}"
    return None


def _fast_read_head_sha(repo_root: Path) -> str | None:
    """Pure-Python 0.1ms HEAD resolver (supports normal repos & git worktrees; zero subprocess)."""
    dot_git = repo_root / ".git"
    if not dot_git.exists():
        return None
    try:
        if dot_git.is_file():
            raw = dot_git.read_text(encoding="utf-8", errors="ignore").strip()
            if not raw.lower().startswith("gitdir:"):
                return None
            gd_raw = raw.split(":", 1)[1].strip()
            git_dir = Path(gd_raw)
            if not git_dir.is_absolute():
                git_dir = (repo_root / git_dir).resolve()
            cd_file = git_dir / "commondir"
            if cd_file.is_file():
                cd_raw = cd_file.read_text(encoding="utf-8", errors="ignore").strip()
                common_dir = Path(cd_raw)
                if not common_dir.is_absolute():
                    common_dir = (git_dir / common_dir).resolve()
            else:
                common_dir = git_dir
        else:
            git_dir = dot_git
            common_dir = dot_git

        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return None
        head_txt = head_file.read_text(encoding="utf-8", errors="ignore").strip()
        if re.fullmatch(r"[0-9a-f]{40}", head_txt):
            return head_txt
        if head_txt.startswith("ref:"):
            ref = head_txt.split(":", 1)[1].strip()
            for base_dir in (git_dir, common_dir):
                ref_file = base_dir / ref
                if ref_file.is_file():
                    sha = ref_file.read_text(encoding="utf-8", errors="ignore").strip()
                    if re.fullmatch(r"[0-9a-f]{40}", sha):
                        return sha
            packed = common_dir / "packed-refs"
            if packed.is_file():
                suffix = f" {ref}"
                for line in packed.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("#") or line.startswith("^"):
                        continue
                    if line.endswith(suffix):
                        sha = line.split(" ", 1)[0].strip()
                        if re.fullmatch(r"[0-9a-f]{40}", sha):
                            return sha
    except OSError:
        return None
    return None


def _resolve_git_root(repo_root: Path | None) -> Path | None:
    """Resolve git toplevel: 0ms fast path for repo root, `git rev-parse --show-toplevel` for monorepo subdirs."""
    import shutil
    import subprocess

    if repo_root is None or not repo_root.is_dir():
        return None
    if (repo_root / ".git").exists():
        return repo_root
    if not shutil.which("git"):
        return None
    try:
        p = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2,
        )
        if p.returncode == 0 and p.stdout.strip():
            top = Path(p.stdout.strip())
            if top.is_dir():
                return top.resolve()
    except Exception:
        pass
    return None


def _current_head_sha(repo_root: Path | None) -> str | None:
    git_root = _resolve_git_root(repo_root)
    if git_root is None:
        return None
    fast = _fast_read_head_sha(git_root)
    if fast:
        return fast
    import shutil
    import subprocess

    if not shutil.which("git"):
        return None
    try:
        p = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=str(git_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2,
        )
        return p.stdout.strip() if p.returncode == 0 and p.stdout.strip() else None
    except Exception:
        return None


def _ensure_session_base_sha(payload: dict[str, Any], repo_root: Path | None) -> None:
    sp = session_base_sha_path(payload, repo_root)
    if sp is None or sp.is_file():
        return
    sha = _current_head_sha(repo_root)
    if sha:
        try:
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(sha + "\n", encoding="utf-8")
        except OSError:
            pass


def _update_session_base_sha(payload: dict[str, Any], repo_root: Path | None) -> None:
    sp = session_base_sha_path(payload, repo_root)
    if sp is None:
        return
    sha = _current_head_sha(repo_root)
    if sha:
        try:
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(sha + "\n", encoding="utf-8")
        except OSError:
            pass


def _read_session_base_sha(payload: dict[str, Any], repo_root: Path | None = None) -> str | None:
    sp = session_base_sha_path(payload, repo_root)
    if sp is None or not sp.is_file():
        return None
    try:
        val = sp.read_text(encoding="utf-8", errors="replace").strip()
        return val if re.fullmatch(r"[0-9a-f]{7,40}", val) else None
    except OSError:
        return None


def mark_dirty(payload: dict[str, Any], repo_root: Path | None = None) -> None:
    _ensure_session_base_sha(payload, repo_root)
    marker = dirty_marker_path(payload, repo_root)
    if marker is None:
        return
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("1\n", encoding="utf-8")
    except OSError:
        pass


def clear_dirty(payload: dict[str, Any], repo_root: Path | None = None) -> None:
    marker = dirty_marker_path(payload, repo_root)
    if marker is None:
        return
    try:
        marker.unlink()
    except OSError:
        pass


def workspace_changed(payload: dict[str, Any], repo_root: Path | None = None) -> bool:
    """True if a file-changing tool ran since the last clean Stop (or if we cannot tell)."""
    marker = dirty_marker_path(payload, repo_root)
    if marker is None:
        return True
    return marker.is_file()


def tool_info(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    tool_call = payload.get("toolCall") or {}
    if not isinstance(tool_call, dict):
        tool_call = {}
    name = str(tool_call.get("name") or "").strip().lower()
    args = tool_call.get("args") or {}
    return name, args if isinstance(args, dict) else {}


def tool_text(args: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("CommandLine", "commandLine", "command", "Path", "path", "TargetFile", "targetFile", "file_path"):
        val = args.get(key)
        if isinstance(val, str):
            parts.append(val)
    return "\n".join(parts)


def check_json_files(repo_root: Path) -> list[str]:
    failures: list[str] = []
    targets = [
        repo_root / ".agents" / "hooks.json",
        repo_root / ".agents" / "verify.json",
        repo_root / ".agents" / "skills.json",
        repo_root / "features.json",
    ]
    base = repo_root / "plugins"
    if base.is_dir():
        targets.extend([
            base / "agy-harness" / "hooks.json",
            base / "agy-harness" / "plugin.json",
            base / "context-mode" / "hooks.json",
            base / "context-mode" / "plugin.json",
            base / "context-mode" / "mcp_config.json",
            base / "skill-guard" / "plugin.json",
        ])
    for path in targets:
        if not path.is_file():
            continue
        try:
            json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            rel = path.relative_to(repo_root).as_posix()
            failures.append(f"JSON syntax error ({rel}): {exc}")
    return failures


def check_hook_scripts(repo_root: Path) -> list[str]:
    import py_compile

    failures: list[str] = []
    script_dirs = [repo_root / "scripts" / "agy_hooks"]
    base = repo_root / "plugins"
    if base.is_dir():
        script_dirs.extend([
            base / "agy-harness" / "scripts",
            base / "context-mode" / "scripts",
            base / "skill-guard" / "scripts",
        ])
    for hooks_dir in script_dirs:
        if not hooks_dir.is_dir():
            continue
        for py_file in sorted(hooks_dir.glob("*.py")):
            try:
                py_compile.compile(str(py_file), doraise=True)
            except py_compile.PyCompileError as exc:
                rel = py_file.relative_to(repo_root).as_posix()
                failures.append(f"Python syntax error ({rel}): {exc.msg}")
    if base.is_dir():
        skill_root = base / "agy-harness" / "skills"
        if skill_root.is_dir():
            for py_file in sorted(skill_root.glob("*/scripts/*.py")):
                try:
                    py_compile.compile(str(py_file), doraise=True)
                except py_compile.PyCompileError as exc:
                    rel = py_file.relative_to(repo_root).as_posix()
                    failures.append(f"Python syntax error ({rel}): {exc.msg}")
    return failures


def _changed_workspace_files_split(repo_root: Path) -> tuple[list[str], list[str]]:
    """Return (all_changed_files, untracked_files) from a single `git status --porcelain -z` call."""
    import shutil
    import subprocess

    git_root = _resolve_git_root(repo_root)
    if git_root is None or not shutil.which("git"):
        return [], []
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "status", "--porcelain", "-z", "-uall", "--", "."],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if proc.returncode != 0:
            return [], []
    except Exception:
        return [], []

    skip_parts = {".venv", "venv", "node_modules", "__pycache__", ".git", "dist", "build", ".next"}
    changed: list[str] = []
    untracked: list[str] = []
    repo_res = repo_root.resolve()
    git_res = git_root.resolve()
    is_subdir = git_res != repo_res

    entries = proc.stdout.split("\0")
    idx = 0
    while idx < len(entries):
        rec = entries[idx]
        idx += 1
        if len(rec) < 4:
            continue
        status = rec[:2]
        raw_path = rec[3:]
        if "R" in status or "C" in status:
            idx += 1  # consume source path in NUL-delimited rename/copy pair
        if "D" in status:
            continue
        if is_subdir:
            try:
                raw_rel = (git_res / raw_path).resolve().relative_to(repo_res).as_posix()
            except Exception:
                continue
        else:
            raw_rel = raw_path
        p = repo_root / raw_rel
        if not p.is_file() or any(part in skip_parts for part in Path(raw_rel).parts):
            continue
        changed.append(raw_rel)
        if status == "??":
            untracked.append(raw_rel)
    return changed, untracked


def _changed_workspace_files(repo_root: Path) -> list[str]:
    changed, _ = _changed_workspace_files_split(repo_root)
    return changed


def _is_legit_redef_decorator(dec: Any) -> bool:
    import ast

    if isinstance(dec, ast.Name) and dec.id in ("overload", "singledispatch", "singledispatchmethod"):
        return True
    if isinstance(dec, ast.Attribute) and dec.attr in ("overload", "setter", "deleter", "getter", "register", "singledispatch", "singledispatchmethod"):
        return True
    if isinstance(dec, ast.Call):
        return _is_legit_redef_decorator(dec.func)
    return False


def _scan_py_ast_structural_bugs(tree: Any, raw_rel: str) -> list[str]:
    """Zero-FP AST detector for Neon edit-drift bugs: duplicate defs in same scope & duplicate literal dict keys."""
    import ast

    bugs: list[str] = []

    def _check_block(stmts: list[Any], scope: str) -> None:
        seen_defs: dict[str, int] = {}
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                decs = getattr(stmt, "decorator_list", [])
                if any(_is_legit_redef_decorator(d) for d in decs):
                    continue
                if stmt.name in seen_defs and not stmt.name.startswith("_test_"):
                    bugs.append(
                        f"結構錯誤 ({raw_rel}:{stmt.lineno})：{scope} 重複定義 `{stmt.name}`"
                        f"（已於第 {seen_defs[stmt.name]} 行定義，疑似編輯漂移覆蓋）"
                    )
                else:
                    seen_defs[stmt.name] = stmt.lineno
                if isinstance(stmt, ast.ClassDef):
                    _check_block(stmt.body, f"class {stmt.name}")

    _check_block(tree.body, "模組層")

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            seen_keys: dict[tuple[type, Any], int] = {}
            for k in node.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, (str, int, bytes)):
                    sig = (type(k.value), k.value)
                    if sig in seen_keys:
                        bugs.append(
                            f"結構錯誤 ({raw_rel}:{k.lineno})：dict 重複鍵 `{k.value!r}`"
                            f"（已於第 {seen_keys[sig]} 行出現，後值將靜默覆蓋前值）"
                        )
                        if len(bugs) >= 4:
                            return bugs
                    else:
                        seen_keys[sig] = k.lineno
    return bugs


def check_changed_python_files(repo_root: Path, changed_files: list[str] | None = None) -> list[str]:
    """Static syntax + zero-FP AST structural bug check on changed workspace .py files (zero execution)."""
    import ast

    files = _changed_workspace_files(repo_root) if changed_files is None else changed_files
    failures: list[str] = []
    for raw_rel in files:
        if not raw_rel.endswith(".py"):
            continue
        p = repo_root / raw_rel
        if not p.is_file():
            continue
        try:
            src = p.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=raw_rel)
            compile(tree, raw_rel, "exec")
        except SyntaxError as exc:
            failures.append(f"Python 語法錯誤 ({raw_rel}:{exc.lineno or '?'}): {exc.msg}")
            continue
        except Exception as exc:
            failures.append(f"Python 解析錯誤 ({raw_rel}): {exc}")
            continue
        if os.environ.get("AGY_SKIP_AST_STRUCT") != "1":
            failures.extend(_scan_py_ast_structural_bugs(tree, raw_rel))
    return failures


def check_changed_js_syntax(repo_root: Path, changed_files: list[str] | None = None) -> list[str]:
    """Pure read-only `node --check` syntax validation strictly on `.mjs`/`.cjs` (skips `.js` to eliminate JSX/ESM FPs)."""
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    if not node_bin:
        return []
    files = _changed_workspace_files(repo_root) if changed_files is None else changed_files
    js_files = [f for f in files if f.lower().endswith((".mjs", ".cjs"))][:10]
    if not js_files:
        return []
    failures: list[str] = []
    for raw_rel in js_files:
        p = repo_root / raw_rel
        if not p.is_file():
            continue
        try:
            proc = subprocess.run(
                [node_bin, "--check", str(p)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if proc.returncode != 0:
                raw_err = (proc.stderr or proc.stdout).strip()
                err_tail = raw_err.splitlines()[:6]
                failures.append(f"JS 語法錯誤 ({raw_rel}): {' | '.join(err_tail)}")
        except Exception:
            continue
    return failures


ANTI_CHEAT_CODE_EXTS = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".dart", ".go", ".rs")
ANTI_CHEAT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"@ts-(?:ignore|nocheck)\b"), "TS 壓制註解（@ts-ignore/@ts-nocheck）"),
    (re.compile(r"\beslint-disable(?:-next-line|-line)?\b"), "ESLint 壓制註解（eslint-disable）"),
    (re.compile(r"\b(?:pytest|unittest)\.mark\.skip\b|@unittest\.skip\b"), "跳過 Python 測試（mark.skip）"),
    (re.compile(r"\b(?:it|test|describe)\.skip\s*\(|\b(?:xit|xtest|xdescribe)\s*\("), "跳過 JS/TS 測試（.skip / xtest）"),
    (re.compile(r"#\s*noqa\s*$"), "裸 Python Linter 壓制（# noqa）"),
]


ASSERT_LINE_RE = re.compile(r"\b(?:assert\b|expect\s*\(|self\.assert\w+\s*\()")
TEST_FILE_RE = re.compile(r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.(?:py|go|dart)|[^/]+\.(?:test|spec)\.(?:ts|tsx|js|jsx))$")


def _resolve_anti_cheat_diff_base(repo_root: Path, base_sha: str | None) -> str:
    """Choose diff base:
    - Non-git folder: return HEAD immediately (never touch a parent repo's .git).
    - Empty repo (0 commits / unborn HEAD): return EMPTY_GIT_TREE so staged files are scanned.
    - Pinned base_sha: ancestor or valid pre-amend commit object, else HEAD~1 or EMPTY_GIT_TREE (root commit).
    - No base_sha: if HEAD is a recent (<120s) unpushed commit, return HEAD~1 or EMPTY_GIT_TREE (root commit), else HEAD.
    """
    import shutil
    import subprocess
    import time

    if _resolve_git_root(repo_root) is None or not shutil.which("git"):
        return "HEAD"

    if _current_head_sha(repo_root) is None:
        return EMPTY_GIT_TREE

    if base_sha:
        try:
            p = subprocess.run(
                ["git", "merge-base", "--is-ancestor", base_sha, "HEAD"],
                cwd=str(repo_root),
                capture_output=True,
                timeout=2,
            )
            if p.returncode == 0:
                return base_sha
            # Non-ancestor (e.g. `git commit --amend` or rebase): if original base_sha commit
            # still exists in local odb, diffing directly against it yields the exact net session diff!
            p_obj = subprocess.run(
                ["git", "cat-file", "-e", f"{base_sha}^{{commit}}"],
                cwd=str(repo_root),
                capture_output=True,
                timeout=2,
            )
            if p_obj.returncode == 0:
                return base_sha
            # Fallback if base_sha was pruned: HEAD~1 if present, else EMPTY_GIT_TREE (root commit)
            p_par = subprocess.run(
                ["git", "rev-parse", "--verify", "HEAD~1"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2,
            )
            if p_par.returncode == 0 and p_par.stdout.strip():
                return p_par.stdout.strip()
            return EMPTY_GIT_TREE
        except Exception:
            pass
    else:
        # Fallback when no session base SHA is present: if HEAD is an unpushed commit authored in the last 120s,
        # diff against HEAD~1 (or EMPTY_GIT_TREE for a root commit) so committing right before Stop cannot hide cheats.
        try:
            p_unp = subprocess.run(
                ["git", "rev-list", "--max-count=1", "HEAD", "--not", "--remotes"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2,
            )
            if p_unp.returncode == 0 and p_unp.stdout.strip():
                p_ts = subprocess.run(
                    ["git", "show", "-s", "--format=%ct", "HEAD"],
                    cwd=str(repo_root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=2,
                )
                commit_ts = int((p_ts.stdout or "0").strip() or "0")
                if commit_ts > 0 and (time.time() - commit_ts) <= 120:
                    p_par = subprocess.run(
                        ["git", "rev-parse", "--verify", "HEAD~1"],
                        cwd=str(repo_root),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=2,
                    )
                    if p_par.returncode == 0 and p_par.stdout.strip():
                        return p_par.stdout.strip()
                    return EMPTY_GIT_TREE
        except Exception:
            pass
    return "HEAD"


def _session_diff_files(repo_root: Path, diff_base: str) -> list[str]:
    """Return existing non-ignored files changed between diff_base and working tree (captures committed/amended edits)."""
    import shutil
    import subprocess

    if _resolve_git_root(repo_root) is None or not shutil.which("git"):
        return []
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotepath=false", "diff", "--name-only", "--diff-filter=ACMR", "-z", "--relative", diff_base, "--", "."],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
        )
        if proc.returncode != 0:
            return []
    except Exception:
        return []
    skip_parts = {".venv", "venv", "node_modules", "__pycache__", ".git", "dist", "build", ".next"}
    out: list[str] = []
    for rel in proc.stdout.split("\0"):
        if not rel:
            continue
        p = repo_root / rel
        if p.is_file() and not any(part in skip_parts for part in Path(rel).parts):
            out.append(rel)
    return out


def _count_changed_source_files(changed_files: list[str]) -> int:
    """Count distinct modified/added source files (for >=4-file blind review nudge)."""
    return len({rel.replace("\\", "/") for rel in changed_files if rel.lower().endswith(SOURCE_CODE_EXTS)})


def _is_harness_internal_file(raw_rel: str) -> bool:
    norm = raw_rel.replace("\\", "/").lstrip("./").lower()
    if norm == "plugins/agy-harness/tests/test_harness.py":
        return True
    return Path(norm).name in {"stop_verify.py", "pre_tool_guard.py", "harness_audit.py", "redline_evals.py"}


def _parse_diff_header_path(line: str, prefix: str) -> str | None:
    if line.startswith(prefix):
        return line[len(prefix) :]
    if line.startswith(f'"{prefix}') and line.endswith('"') and len(line) > len(prefix) + 2:
        inner = line[1 + len(prefix) : -1]
        # Decode common git C-escapes (\t, \n, \", \\)
        return (
            inner.replace('\\"', '"')
            .replace("\\\\", "\\")
            .replace("\\t", "\t")
            .replace("\\n", "\n")
        )
    return None


def check_anti_reward_hacking_diff(
    repo_root: Path,
    untracked_files: list[str] | None = None,
    base_sha: str | None = None,
    diff_base: str | None = None,
) -> list[str]:
    """Read-only scan of git diff (including session commits) + untracked code files for test skips, suppressions, deleted test files, or dropped assertions."""
    import shutil
    import subprocess

    if os.environ.get("AGY_ALLOW_SUPPRESS") == "1":
        return []
    if _resolve_git_root(repo_root) is None or not shutil.which("git"):
        return []

    hits: list[str] = []
    resolved_base = diff_base if diff_base is not None else _resolve_anti_cheat_diff_base(repo_root, base_sha)
    max_file_diff_bytes = 128_000
    max_untracked_files = 200
    max_untracked_total_bytes = 2_000_000

    # When diffing a root commit against EMPTY_GIT_TREE, also scan `HEAD` so working-tree
    # test deletions / removed assertions against the root commit are never masked by the empty tree.
    diff_bases = [resolved_base]
    if resolved_base == EMPTY_GIT_TREE and _current_head_sha(repo_root) is not None:
        diff_bases = ["HEAD", EMPTY_GIT_TREE]

    for cur_base in diff_bases:
        if len(hits) >= 4:
            break
        try:
            proc = subprocess.run(
                ["git", "-c", "core.quotepath=false", "diff", "-U0", "--no-color", "--relative", cur_base, "--", "."],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
            )
        except Exception:
            proc = None

        if proc is None or proc.returncode != 0 or not proc.stdout:
            continue
        current_file = ""
        prev_a_file = ""
        cur_file_bytes = 0
        skip_cur_file = False
        removed_asserts: dict[str, int] = {}
        added_asserts: dict[str, int] = {}
        test_like_files: set[str] = set()
        deleted_test_files: set[str] = set()
        for line in proc.stdout.splitlines():
            if line.startswith("diff --git "):
                current_file = ""
                prev_a_file = ""
                cur_file_bytes = 0
                skip_cur_file = False
                continue
            a_path = _parse_diff_header_path(line, "--- a/")
            if a_path is not None:
                prev_a_file = a_path
                continue
            b_path = _parse_diff_header_path(line, "+++ b/")
            if b_path is not None:
                current_file = b_path
                cur_file_bytes = 0
                skip_cur_file = (
                    not current_file.endswith(ANTI_CHEAT_CODE_EXTS)
                    or _is_harness_internal_file(current_file)
                )
                continue
            if line.startswith("+++ /dev/null"):
                current_file = prev_a_file
                if TEST_FILE_RE.search(current_file.replace("\\", "/")) and not _is_harness_internal_file(current_file):
                    deleted_test_files.add(current_file)
                continue
            if line.startswith("--- ") or line.startswith("+++"):
                continue
            if skip_cur_file:
                continue
            cur_file_bytes += len(line) + 1
            if cur_file_bytes > max_file_diff_bytes:
                skip_cur_file = True
                continue
            if line.startswith("@@ "):
                if re.search(r"\b(?:def\s+test_|it\s*\(|test\s*\()", line):
                    test_like_files.add(current_file)
                continue
            if not current_file.endswith(ANTI_CHEAT_CODE_EXTS):
                continue
            if _is_harness_internal_file(current_file):
                continue
            if line.startswith("+"):
                added = line[1:]
                if re.search(r"\b(?:def\s+test_|it\s*\(|test\s*\()", added):
                    test_like_files.add(current_file)
                if ASSERT_LINE_RE.search(added):
                    added_asserts[current_file] = added_asserts.get(current_file, 0) + 1
                for pat, label in ANTI_CHEAT_PATTERNS:
                    if pat.search(added):
                        msg = f"反作弊閘道：{current_file} 新增 `{label}`（確屬合理可設 `AGY_ALLOW_SUPPRESS=1` 放行）"
                        if msg not in hits:
                            hits.append(msg)
                        break
            elif line.startswith("-"):
                rem_txt = line[1:]
                if re.search(r"\b(?:def\s+test_|it\s*\(|test\s*\()", rem_txt):
                    test_like_files.add(current_file)
                if ASSERT_LINE_RE.search(rem_txt):
                    removed_asserts[current_file] = removed_asserts.get(current_file, 0) + 1
            if len(hits) >= 4:
                break

        for dpath in sorted(deleted_test_files):
            if len(hits) >= 4:
                break
            msg = f"反作弊閘道：刪除成個測試檔 `{dpath}`（禁止透過刪測試避開失敗；確屬合理可設 `AGY_ALLOW_SUPPRESS=1` 放行）"
            if msg not in hits:
                hits.append(msg)

        for fpath, rem in removed_asserts.items():
            if fpath in deleted_test_files:
                continue
            add = added_asserts.get(fpath, 0)
            if rem > add and (
                fpath in test_like_files
                or TEST_FILE_RE.search(fpath.replace("\\", "/"))
                or "assert" in fpath.lower()
            ):
                msg = f"反作弊閘道：{fpath} 減少咗測試斷言（移除 {rem} 條 vs 新增 {add} 條，確屬合理可設 `AGY_ALLOW_SUPPRESS=1` 放行）"
                if msg not in hits:
                    hits.append(msg)
                if len(hits) >= 4:
                    break

    if len(hits) < 4:
        if untracked_files is not None:
            untracked = untracked_files[:max_untracked_files]
        else:
            try:
                uproc = subprocess.run(
                    ["git", "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard", "-z", "--", "."],
                    cwd=str(repo_root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3,
                )
                untracked = [ln for ln in uproc.stdout.split("\0") if ln][:max_untracked_files] if uproc.returncode == 0 else []
            except Exception:
                untracked = []
        scanned_bytes = 0
        for rel in untracked:
            if not rel.endswith(ANTI_CHEAT_CODE_EXTS):
                continue
            if _is_harness_internal_file(rel):
                continue
            fpath = repo_root / rel
            if not fpath.is_file():
                continue
            try:
                fsize = fpath.stat().st_size
                if fsize > 65_536:
                    continue
                if scanned_bytes + fsize > max_untracked_total_bytes:
                    break
                scanned_bytes += fsize
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for pat, label in ANTI_CHEAT_PATTERNS:
                if pat.search(content):
                    hits.append(f"反作弊閘道：未追蹤新檔 {rel} 含 `{label}`（確屬合理可設 `AGY_ALLOW_SUPPRESS=1` 放行）")
                    break
            if len(hits) >= 4:
                break

    return hits


def check_changed_json_files(repo_root: Path, changed_files: list[str] | None = None) -> list[str]:
    """Static json.loads on modified/untracked workspace .json files (skips JSONC tsconfig/vscode)."""
    files = _changed_workspace_files(repo_root) if changed_files is None else changed_files
    failures: list[str] = []
    for raw_rel in files:
        if not raw_rel.endswith(".json"):
            continue
        p = repo_root / raw_rel
        name = p.name.lower()
        if name.startswith("tsconfig") or name == "jsconfig.json" or ".vscode" in Path(raw_rel).parts:
            continue
        if not p.is_file():
            continue
        try:
            json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            failures.append(f"JSON 語法錯誤 ({raw_rel}): {exc}")
    return failures


def check_agents_md_budget_if_present(repo_root: Path, max_lines: int = MAX_AGENTS_MD_LINES) -> list[str]:
    """Only enforce line cap when the workspace actually has a root AGENTS.md."""
    agents_md = repo_root / "AGENTS.md"
    if not agents_md.is_file():
        return []
    line_count = len(agents_md.read_text(encoding="utf-8", errors="replace").splitlines())
    if line_count >= max_lines:
        return [
            f"Workspace AGENTS.md exceeds line budget ({line_count} lines, must be strictly < {max_lines} lines); "
            "move contextual rules into .agents/rules/."
        ]
    return []


def _strip_yaml_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def check_frontmatter_and_sandbox_if_present(repo_root: Path) -> list[str]:
    failures: list[str] = []

    rules_dir = repo_root / ".agents" / "rules"
    if rules_dir.is_dir():
        for rule_file in sorted(rules_dir.glob("*.md")):
            text = rule_file.read_text(encoding="utf-8", errors="replace")
            match = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
            rel = rule_file.relative_to(repo_root).as_posix()
            if not match:
                failures.append(f"規則檔缺少 YAML frontmatter ({rel})。")
                continue
            fm = match.group(1)
            if "trigger:" not in fm or "description:" not in fm:
                failures.append(f"規則檔 frontmatter 必須包含 trigger 與 description ({rel})。")

    skills_dir = repo_root / ".agents" / "skills"
    if skills_dir.is_dir():
        for skill_md in sorted(skills_dir.glob("*/SKILL.md")):
            text = skill_md.read_text(encoding="utf-8", errors="replace")
            match = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
            rel = skill_md.relative_to(repo_root).as_posix()
            if not match:
                failures.append(f"技能檔缺少 YAML frontmatter ({rel})。")
                continue
            fm = match.group(1)
            if "name:" not in fm or "description:" not in fm:
                failures.append(f"技能檔 frontmatter 必須包含 name 與 description ({rel})。")

    sandbox_yml = repo_root / "docker-compose.sandbox.yml"
    if sandbox_yml.is_file():
        active_lines = [
            stripped
            for line in sandbox_yml.read_text(encoding="utf-8", errors="replace").splitlines()
            for stripped in (_strip_yaml_comment(line),)
            if stripped.strip()
        ]
        content = "\n".join(active_lines)
        for required_token in ("cap_drop:", "no-new-privileges:true", "user:"):
            if required_token not in content:
                failures.append(f"docker-compose.sandbox.yml 缺少安全加固項目 `{required_token}`。")
        has_deploy_limits = bool(re.search(r"\bdeploy\s*:", content) and re.search(r"\blimits\s*:", content))
        if "mem_limit:" not in content and not (has_deploy_limits and re.search(r"\bmemory\s*:", content)):
            failures.append("docker-compose.sandbox.yml 缺少安全加固項目 `mem_limit:`。")
        if "cpus:" not in content:
            failures.append("docker-compose.sandbox.yml 缺少安全加固項目 `cpus:`。")
        if re.search(r"^\s*user\s*:\s*[\"']?(?:0(?::0)?|root(?::root)?)[\"']?\s*$", content, re.MULTILINE | re.IGNORECASE):
            failures.append("docker-compose.sandbox.yml 禁止以 root（0 / 0:0 / root）身份執行。")
        if re.search(r"\bprivileged\s*:\s*[\"']?true[\"']?", content, re.IGNORECASE):
            failures.append("docker-compose.sandbox.yml 禁止 `privileged: true`。")
        if re.search(r"\b(?:network_mode|pid|ipc|uts)\s*:\s*[\"']?host[\"']?", content, re.IGNORECASE):
            failures.append("docker-compose.sandbox.yml 禁止共享主機 Namespace（host）。")
        if CAP_ADD_DANGEROUS_RE.search(content):
            failures.append("docker-compose.sandbox.yml 禁止危險 Linux Capabilities（cap_add）。")
        if re.search(r"(?:/var/run/docker\.sock|//\./pipe/docker|~/.ssh|~/.aws|(?:^|[\s\"'-])(?:/|/(?:etc(?!/localtime:[^\s\"']*:ro(?:\b|[\"']))|var/run|run)|~|\$HOME):[^\s\"']+)", content, re.IGNORECASE):
            failures.append("docker-compose.sandbox.yml 含禁止嘅危險主機掛載或 Docker Socket。")

    return failures


def docker_socket_candidates() -> list[Path]:
    paths: list[Path] = []
    host = os.environ.get("DOCKER_HOST", "")
    if host.startswith("unix://"):
        paths.append(Path(host[len("unix://"):]))
    home = Path.home()
    paths += [
        home / ".orbstack" / "run" / "docker.sock",
        home / ".docker" / "run" / "docker.sock",
        home / ".colima" / "default" / "docker.sock",
        Path("/var/run/docker.sock"),
    ]
    return paths


def docker_daemon_running() -> bool:
    """Probe Docker Named Pipe (Windows) or Unix socket (macOS/Linux) without auto-launching the daemon."""
    import socket

    if os.name == "nt":
        try:
            pipes = {name.lower() for name in os.listdir(r"\\.\pipe\\")}
            return "dockerdesktoplinuxengine" in pipes or "docker_engine" in pipes
        except OSError:
            return False
    af_unix = getattr(socket, "AF_UNIX", None)
    if af_unix is None:
        return False
    for sock_path in docker_socket_candidates():
        try:
            if not sock_path.exists():
                continue
            with socket.socket(af_unix, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                s.connect(str(sock_path))
                return True
        except OSError:
            continue
    return False


def has_project_suite(repo_root: Path) -> bool:
    tests_dir = repo_root / "tests"
    return any(
        (
            (repo_root / ".agents" / "verify.json").is_file(),
            (repo_root / "scripts" / "verify.sh").is_file(),
            (repo_root / "package.json").is_file(),
            (repo_root / "tsconfig.json").is_file(),
            (repo_root / "pyrightconfig.json").is_file(),
            (repo_root / "pytest.ini").is_file(),
            (repo_root / "pyproject.toml").is_file(),
            tests_dir.is_dir() and any(tests_dir.glob("test_*.py")),
            (repo_root / "pubspec.yaml").is_file(),
            (repo_root / "go.mod").is_file(),
            (repo_root / "Cargo.toml").is_file(),
        )
    )


def detect_running_container(repo_root: Path) -> tuple[str, list[str]] | None:
    import shutil
    import subprocess

    if not shutil.which("docker") or not docker_daemon_running():
        return None

    compose_candidates = [
        ("sandbox", "docker-compose.sandbox.yml", "sandbox"),
        ("app", "docker-compose.yml", "app"),
    ]
    for label, compose_file, service_name in compose_candidates:
        if not (repo_root / compose_file).is_file():
            continue
        try:
            proc = subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    compose_file,
                    "ps",
                    "--status",
                    "running",
                    "--services",
                ],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            running = {ln.strip() for ln in proc.stdout.splitlines() if ln.strip()}
            if proc.returncode == 0 and service_name in running:
                return (
                    label,
                    ["docker", "compose", "-f", compose_file, "exec", "-T", service_name],
                )
        except Exception:
            continue
    return None


def run_cmd(cmd: list[str], cwd: Path, timeout: int = 45) -> tuple[bool, str]:
    import shutil
    import subprocess

    if timeout < 5:
        return True, ""
    resolved_cmd = list(cmd)
    if resolved_cmd and "/" not in resolved_cmd[0] and "\\" not in resolved_cmd[0]:
        exe = shutil.which(resolved_cmd[0])
        if exe:
            resolved_cmd[0] = exe
    try:
        proc = subprocess.run(
            resolved_cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, f"指令逾時（>{timeout}s）：{' '.join(cmd)}"
    except Exception as exc:
        return False, f"執行失敗（{' '.join(cmd)}）：{exc}"

    if proc.returncode == 0:
        return True, ""

    combined = (proc.stdout + "\n" + proc.stderr).strip()
    all_lines = [ln for ln in combined.splitlines() if ln.strip()]
    signal_lines = [ln for ln in all_lines if not ln.strip().lstrip("\\").startswith(("npm notice", "npm error"))]
    lines = signal_lines or all_lines
    snippet = "\n".join(lines[-20:]) if lines else f"exit status {proc.returncode}"
    return False, f"指令失敗（{' '.join(cmd)}，exit {proc.returncode}）：\n{snippet}"


NODE_PKG_MANAGERS = {"npm", "npx", "pnpm", "yarn", "bun"}


def _can_run_host_cmd(cmd: list[str], repo_root: Path, require_local_nm: bool) -> bool:
    import shutil

    exe = cmd[0]
    if "/" in exe or "\\" in exe:
        p = Path(exe)
        if not p.is_absolute():
            p = repo_root / p
        return p.is_file() and (os.name == "nt" or os.access(p, os.X_OK))
    if not shutil.which(exe):
        return False
    if exe.lower() in NODE_PKG_MANAGERS and require_local_nm:
        if (repo_root / "package.json").is_file() and not (repo_root / "node_modules" / ".bin").is_dir():
            return False
    return True


def _is_verify_json_trusted(vpath: Path, raw_bytes: bytes) -> tuple[bool, str]:
    """Trust Gate: host/direct execution requires SHA-256 recorded outside repo in trusted_verify.json."""
    import hashlib

    digest = hashlib.sha256(raw_bytes).hexdigest()
    if os.environ.get("AGY_TRUST_VERIFY") == "1":
        return True, digest
    reg_path = _trusted_verify_registry()
    if not reg_path.is_file():
        return False, digest
    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(reg, dict) and reg.get(str(vpath.resolve())) == digest:
            return True, digest
    except Exception:
        return False, digest
    return False, digest


def _is_repo_host_trusted(repo_root: Path) -> bool:
    """Trust Gate for executing repo-owned build/test code (Cargo build.rs, Go tests, Flutter tests) on the host."""
    if os.environ.get("AGY_TRUST_VERIFY") == "1" or os.environ.get("AGY_HOST_VERIFY") == "1":
        return True
    reg_path = _trusted_verify_registry()
    if not reg_path.is_file():
        return False
    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(reg, dict):
            trusted_repos = reg.get("trustedRepos")
            if isinstance(trusted_repos, list):
                resolved = str(repo_root.resolve())
                return any(str(Path(r).expanduser().resolve()) == resolved for r in trusted_repos if isinstance(r, str))
    except Exception:
        return False
    return False


def run_verify_contract(
    repo_root: Path,
    container: tuple[str, list[str]] | None,
    changed_files: list[str] | None,
    run_budgeted: Any,
) -> tuple[bool, list[str]]:
    """Run declarative `.agents/verify.json` (container-only unless SHA-256 trusted for host execution)."""
    import shutil

    vpath = repo_root / ".agents" / "verify.json"
    if not vpath.is_file():
        return False, []
    try:
        raw_bytes = vpath.read_bytes()
        cfg = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except Exception as exc:
        return True, [f".agents/verify.json JSON 解析失敗：{exc}"]
    if not isinstance(cfg, dict):
        return True, [".agents/verify.json 必須為 JSON 物件。"]
    if cfg.get("enabled") is False:
        return True, []

    raw_cmds = cfg.get("commands")
    if not isinstance(raw_cmds, list) or not raw_cmds:
        return True, [".agents/verify.json 必須包含非空陣列 `commands`（每項為 argv 字串陣列）。"]

    cmds: list[list[str]] = []
    ws_str = str(repo_root)
    for idx, entry in enumerate(raw_cmds):
        if not isinstance(entry, list) or not entry or not all(isinstance(t, str) and t for t in entry):
            return True, [f".agents/verify.json commands[{idx}] 必須為非空字串陣列（避免 shell 注入）。"]
        cmds.append([t.replace("${WORKSPACE}", ws_str) for t in entry])

    only_exts = cfg.get("onlyOnExtensions")
    if isinstance(only_exts, list) and only_exts:
        exts = tuple(str(e).lower() for e in only_exts if isinstance(e, str) and e)
        files = _changed_workspace_files(repo_root) if changed_files is None else changed_files
        if exts and files and not any(f.lower().endswith(exts) for f in files):
            return True, []

    mode = str(cfg.get("mode") or "auto").strip().lower()
    if mode not in ("auto", "container", "host", "direct"):
        return True, [f".agents/verify.json 不支援嘅 mode：`{mode}`（可用：auto / container / host / direct）。"]

    allow_host = bool(cfg.get("allowHostFallback")) or os.environ.get("AGY_HOST_VERIFY") == "1"
    needs_host_trust = mode in ("host", "direct") or (mode == "auto" and container is None and allow_host)
    if needs_host_trust:
        trusted, digest = _is_verify_json_trusted(vpath, raw_bytes)
        if not trusted:
            return True, [
                f"[agy-harness Trust Gate] 已阻截未受信任嘅 `.agents/verify.json`（mode={mode}，sha256={digest[:12]}…）於主機執行。"
                f"如確認安全，請將 `\"{vpath.resolve()}\": \"{digest}\"` 寫入 `{_trusted_verify_registry()}` 或設 `AGY_TRUST_VERIFY=1`（或改喺容器內運行）。"
            ]

    require_local_nm = cfg.get("requireLocalNodeModules", True) is not False
    raw_cap = cfg.get("timeoutSeconds")
    cap = int(raw_cap) if isinstance(raw_cap, int) and raw_cap > 0 else SUITE_TIME_BUDGET_SECONDS
    cap = min(cap, SUITE_TIME_BUDGET_SECONDS)

    failures: list[str] = []
    for cmd in cmds:
        if mode == "direct":
            if cmd[0].lower() in ("docker", "docker-compose") and (not shutil.which(cmd[0]) or not docker_daemon_running()):
                continue
            if not _can_run_host_cmd(cmd, repo_root, require_local_nm=False):
                continue
            ok, err = run_budgeted(cmd, cap=cap)
        elif mode == "container":
            if container is None:
                continue
            ok, err = run_budgeted(container[1] + cmd, cap=cap)
        elif mode == "host":
            if not _can_run_host_cmd(cmd, repo_root, require_local_nm=require_local_nm):
                continue
            ok, err = run_budgeted(cmd, cap=cap)
        else:
            if container is not None:
                ok, err = run_budgeted(container[1] + cmd, cap=cap)
            elif allow_host and _can_run_host_cmd(cmd, repo_root, require_local_nm=require_local_nm):
                ok, err = run_budgeted(cmd, cap=cap)
            else:
                continue
        if not ok:
            failures.append(err)
            break
    return True, failures


def _find_host_pyright(repo_root: Path) -> str | None:
    import shutil

    candidates = [
        repo_root / ".venv" / ("Scripts" if os.name == "nt" else "bin") / ("pyright.exe" if os.name == "nt" else "pyright"),
        repo_root / "venv" / ("Scripts" if os.name == "nt" else "bin") / ("pyright.exe" if os.name == "nt" else "pyright"),
        repo_root / "node_modules" / ".bin" / ("pyright.cmd" if os.name == "nt" else "pyright"),
    ]
    for cand in candidates:
        if cand.is_file() and (os.name == "nt" or os.access(cand, os.X_OK)):
            return str(cand)
    return shutil.which("pyright")


def _run_priority_typecheckers(
    repo_root: Path,
    container: tuple[str, list[str]] | None,
    host_trusted: bool,
    files: list[str],
    run_budgeted: Any,
) -> tuple[list[str], set[str]]:
    """Run fast cross-file typecheckers first under Trust Gate when matching source files changed."""
    import shutil

    failures: list[str] = []
    ran_langs: set[str] = set()
    if not files:
        return failures, ran_langs

    ts_changed = any(f.lower().endswith((".ts", ".tsx", ".mts", ".cts")) for f in files)
    py_changed = any(f.lower().endswith(".py") for f in files)
    rs_changed = any(f.lower().endswith(".rs") for f in files)
    go_changed = any(f.lower().endswith(".go") for f in files)

    # 1. TypeScript cross-file typecheck (`tsc --noEmit`) strictly under Trust Gate
    if ts_changed and (repo_root / "tsconfig.json").is_file():
        if container is not None:
            _, exec_prefix = container
            ok, err = run_budgeted(exec_prefix + ["npx", "--no-install", "tsc", "--noEmit"], cap=25)
            ran_langs.add("ts")
            if not ok:
                failures.append(err)
        elif host_trusted and os.environ.get("AGY_DISABLE_HOST_TSC") != "1":
            local_tsc = repo_root / "node_modules" / ".bin" / ("tsc.cmd" if os.name == "nt" else "tsc")
            tsc_bin = str(local_tsc) if local_tsc.is_file() else shutil.which("tsc")
            if tsc_bin:
                ok, err = run_budgeted([tsc_bin, "--noEmit"], cap=25)
                ran_langs.add("ts")
                if not ok:
                    failures.append(err)

    # 2. Python cross-file typecheck (`pyright`) under Trust Gate
    has_pyright_cfg = (repo_root / "pyrightconfig.json").is_file() or (
        (repo_root / "pyproject.toml").is_file()
        and "[tool.pyright]" in (repo_root / "pyproject.toml").read_text(encoding="utf-8", errors="replace")
    )
    if py_changed and (has_pyright_cfg or (repo_root / "pyproject.toml").is_file() or (repo_root / "pytest.ini").is_file()):
        if container is not None and has_pyright_cfg:
            _, exec_prefix = container
            ok, err = run_budgeted(exec_prefix + ["pyright"], cap=25)
            ran_langs.add("py")
            if not ok:
                failures.append(err)
        elif container is None and host_trusted and os.environ.get("AGY_DISABLE_HOST_PYRIGHT") != "1":
            pyright_bin = _find_host_pyright(repo_root)
            if pyright_bin:
                ok, err = run_budgeted([pyright_bin], cap=25)
                ran_langs.add("py")
                if not ok:
                    failures.append(err)

    # 3. Rust cross-file check (`cargo check`) under Trust Gate
    if rs_changed and (repo_root / "Cargo.toml").is_file():
        if container is not None:
            _, exec_prefix = container
            ok, err = run_budgeted(exec_prefix + ["cargo", "check"], cap=25)
            ran_langs.add("rs")
            if not ok:
                failures.append(err)
        elif container is None and host_trusted and shutil.which("cargo"):
            ok, err = run_budgeted(["cargo", "check"], cap=25)
            ran_langs.add("rs")
            if not ok:
                failures.append(err)

    # 4. Go cross-file vet (`go vet ./...`) under Trust Gate
    if go_changed and (repo_root / "go.mod").is_file():
        if container is not None:
            _, exec_prefix = container
            ok, err = run_budgeted(exec_prefix + ["go", "vet", "./..."], cap=25)
            ran_langs.add("go")
            if not ok:
                failures.append(err)
        elif container is None and host_trusted and shutil.which("go"):
            ok, err = run_budgeted(["go", "vet", "./..."], cap=25)
            ran_langs.add("go")
            if not ok:
                failures.append(err)

    return failures, ran_langs


def run_project_suite_if_present(
    repo_root: Path,
    changed_files: list[str] | None = None,
    cfg: HarnessConfig | None = None,
) -> list[str]:
    import shutil
    import time

    failures: list[str] = []
    deadline = time.monotonic() + SUITE_TIME_BUDGET_SECONDS

    def remaining() -> int:
        return int(deadline - time.monotonic())

    def run_budgeted(cmd: list[str], cap: int = 45) -> tuple[bool, str]:
        return run_cmd(cmd, cwd=repo_root, timeout=min(cap, remaining()))

    if not has_project_suite(repo_root):
        return failures

    container = detect_running_container(repo_root)

    handled, contract_failures = run_verify_contract(repo_root, container, changed_files, run_budgeted)
    if handled:
        return contract_failures

    verify_sh = repo_root / "scripts" / "verify.sh"
    if verify_sh.is_file() and container is not None:
        _, exec_prefix = container
        ok, err = run_budgeted(exec_prefix + ["sh", "scripts/verify.sh"])
        if not ok:
            failures.append(err)
        return failures

    files = _changed_workspace_files(repo_root) if changed_files is None else changed_files
    host_trusted = (
        _is_repo_host_trusted(repo_root)
        if container is None and not (cfg is not None and cfg.is_disabled("host_typecheck"))
        else False
    )

    # Priority: fast cross-file typecheckers first (fail-fast against multi-file contract drift)
    tc_failures, ran_langs = _run_priority_typecheckers(repo_root, container, host_trusted, files, run_budgeted)
    if tc_failures:
        return tc_failures

    pkg_json = repo_root / "package.json"
    if pkg_json.is_file():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            return [f"package.json JSON 解析失敗：{exc}"]

        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        node_cmds: list[list[str]] = []
        if isinstance(scripts.get("verify"), str) and scripts["verify"].strip():
            node_cmds.append(["npm", "run", "verify"])
        else:
            if "ts" not in ran_langs and isinstance(scripts.get("typecheck"), str) and scripts["typecheck"].strip():
                node_cmds.append(["npm", "run", "typecheck"])
            if isinstance(scripts.get("lint"), str) and scripts["lint"].strip():
                node_cmds.append(["npm", "run", "lint"])
            test_script = scripts.get("test")
            if (
                isinstance(test_script, str)
                and test_script.strip()
                and "no test specified" not in test_script.lower()
            ):
                node_cmds.append(["npm", "test"])

        if node_cmds and container is not None:
            _, exec_prefix = container
            for subcmd in node_cmds:
                ok, err = run_budgeted(exec_prefix + subcmd)
                if not ok:
                    failures.append(err)

    has_python_tests = (
        (repo_root / "pytest.ini").is_file()
        or (repo_root / "pyproject.toml").is_file()
        or (
            (repo_root / "tests").is_dir()
            and any((repo_root / "tests").glob("test_*.py"))
        )
    )
    if has_python_tests and container is not None:
        _, exec_prefix = container
        ok, err = run_budgeted(exec_prefix + ["pytest", "-q"])
        if not ok:
            failures.append(err)

    if (repo_root / "pubspec.yaml").is_file():
        flutter_cmds = [["flutter", "analyze"], ["flutter", "test"]]
        if container is not None:
            _, exec_prefix = container
            for subcmd in flutter_cmds:
                ok, err = run_budgeted(exec_prefix + subcmd)
                if not ok:
                    failures.append(err)
        elif host_trusted and shutil.which("flutter"):
            for subcmd in flutter_cmds:
                ok, err = run_budgeted(subcmd)
                if not ok:
                    failures.append(err)

    if (repo_root / "go.mod").is_file():
        go_cmds = ([["go", "vet", "./..."]] if "go" not in ran_langs else []) + [["go", "test", "./..."]]
        if container is not None:
            _, exec_prefix = container
            for subcmd in go_cmds:
                ok, err = run_budgeted(exec_prefix + subcmd)
                if not ok:
                    failures.append(err)
        elif host_trusted and shutil.which("go"):
            for subcmd in go_cmds:
                ok, err = run_budgeted(subcmd)
                if not ok:
                    failures.append(err)

    if (repo_root / "Cargo.toml").is_file() and "rs" not in ran_langs:
        if container is not None:
            _, exec_prefix = container
            ok, err = run_budgeted(exec_prefix + ["cargo", "check"])
            if not ok:
                failures.append(err)
        elif host_trusted and shutil.which("cargo"):
            ok, err = run_budgeted(["cargo", "check"])
            if not ok:
                failures.append(err)

    return failures


def _extract_touched_file(name: str, args: dict[str, Any], repo_root: Path) -> Path | None:
    if name not in FILE_WRITE_TOOLS:
        return None
    for key in ("Path", "path", "TargetFile", "targetFile", "file_path", "AbsolutePath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            p = Path(val.strip()).expanduser()
            return (p if p.is_absolute() else (repo_root / p)).resolve()
    return None


def _validate_single_touched_file(touched: Path, repo_root: Path) -> list[str] | None:
    """Validate only the touched .json or .py file when identifiable; return None to fall back to full scan."""
    import py_compile

    if not touched.is_file():
        return []
    low = touched.name.lower()
    try:
        rel = touched.resolve().relative_to(repo_root.resolve()).as_posix()
    except Exception:
        rel = touched.name
    if low.endswith(".json"):
        if low.startswith("tsconfig") or low == "jsconfig.json":
            return []
        try:
            json.loads(touched.read_text(encoding="utf-8", errors="replace"))
            return []
        except Exception as exc:
            return [f"JSON syntax error ({rel}): {exc}"]
    if low.endswith(".py"):
        try:
            py_compile.compile(str(touched), doraise=True)
            return []
        except py_compile.PyCompileError as exc:
            return [f"Python syntax error ({rel}): {exc.msg}"]
    return None


def run_post_tool_mode(payload: dict[str, Any], repo_root: Path | None) -> int:
    name, args = tool_info(payload)
    text = tool_text(args)

    if name in FILE_WRITE_TOOLS or (name == "run_command" and is_mutating_command(text)):
        mark_dirty(payload, repo_root)

    touched_harness = any(marker in text for marker in HARNESS_FILE_MARKERS)
    if repo_root is None or not touched_harness:
        sys.stdout.write("{}\n")
        return 0
    touched_path = _extract_touched_file(name, args, repo_root)
    single_res = _validate_single_touched_file(touched_path, repo_root) if touched_path is not None else None
    failures = single_res if single_res is not None else (check_json_files(repo_root) + check_hook_scripts(repo_root))
    if not failures:
        sys.stdout.write("{}\n")
        return 0

    summary = "\n".join(f"- {item}" for item in failures)
    sys.stdout.write(
        json.dumps(
            {
                "overwriteResult": (
                    "⚠️ [agy-harness PostToolUse 語法閘道] 偵測到工作區 Harness 設定或腳本語法錯誤，請立即修正：\n"
                    + summary
                    + "\n（本次工具原本嘅輸出已被此警告取代；修正後可重新執行查看。）"
                )
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    return 0


def _record_stop_telemetry(rule_ids: list[str], verdict: str = "continue") -> None:
    if not rule_ids:
        return
    try:
        from harness_stats import record_hit

        for rid in dict.fromkeys(rule_ids):
            record_hit("stop_verify", rid, verdict)
    except Exception:
        pass


def _main_impl() -> int:
    argv = sys.argv[1:]
    post_tool = "--post-tool" in argv
    strict_exit = "--strict-exit" in argv
    cli_cwd: str | None = None
    if "--cwd" in argv:
        idx = argv.index("--cwd")
        if idx + 1 < len(argv):
            cli_cwd = argv[idx + 1]

    payload = read_stdin_json()
    repo_root = resolve_target_root(payload, cli_cwd=cli_cwd)

    if post_tool:
        return run_post_tool_mode(payload, repo_root)

    term_reason = str(payload.get("terminationReason") or "").strip()
    if term_reason in SKIP_TERMINATION_REASONS:
        sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
        return 0

    continuation_active = bool(payload.get("continuationActive"))
    try:
        execution_num = int(payload.get("executionNum") or 0)
    except (TypeError, ValueError):
        execution_num = 0
    if continuation_active and execution_num >= MAX_CONTINUATION_RETRIES:
        sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
        return 0

    if repo_root is None:
        sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
        return 0

    dirty = workspace_changed(payload, repo_root)
    base_sha = _read_session_base_sha(payload, repo_root)
    current_head = _current_head_sha(repo_root) if base_sha else None
    head_drifted = bool(base_sha and current_head and current_head != base_sha)
    if not dirty and not head_drifted:
        sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
        return 0

    diff_base = _resolve_anti_cheat_diff_base(repo_root, base_sha)
    changed_files, untracked_files = _changed_workspace_files_split(repo_root)
    if diff_base != "HEAD":
        seen_cf = set(changed_files)
        for rel in _session_diff_files(repo_root, diff_base):
            if rel not in seen_cf:
                changed_files.append(rel)
                seen_cf.add(rel)

    cfg = load_config(repo_root)
    lang = cfg.language
    failures: list[str] = []
    failed_rules: list[str] = []

    def _collect(rule_id: str, items: list[str]) -> None:
        if items:
            failures.extend(items)
            failed_rules.append(rule_id)

    _collect("stop_json_syntax", check_json_files(repo_root))
    _collect("stop_hook_syntax", check_hook_scripts(repo_root))
    if not cfg.is_disabled("agents_md_budget"):
        _collect("stop_agents_md_budget", check_agents_md_budget_if_present(repo_root, max_lines=cfg.max_agents_md_lines))
    if not cfg.is_disabled("docker_sandbox_check"):
        _collect("stop_sandbox_policy", check_frontmatter_and_sandbox_if_present(repo_root))
    _collect("stop_py_syntax_ast", check_changed_python_files(repo_root, changed_files))
    _collect("stop_js_syntax", check_changed_js_syntax(repo_root, changed_files))
    _collect("stop_json_syntax", check_changed_json_files(repo_root, changed_files))
    _collect("stop_anti_cheat", check_anti_reward_hacking_diff(repo_root, untracked_files, base_sha=base_sha, diff_base=diff_base))
    _collect("stop_project_suite", run_project_suite_if_present(repo_root, changed_files, cfg=cfg))

    changed_src_cnt = _count_changed_source_files(changed_files)
    blind_thr = cfg.blind_review_threshold
    if cfg.is_disabled("blind_review") or changed_src_cnt < blind_thr:
        blind_note = ""
    else:
        blind_note = tr(
            lang,
            "stop_blind_note",
            "[agy-harness] {count} source files changed (>={thr}); consider running a fresh-context blind review via `workflow-review-fix`.",
            count=changed_src_cnt,
            thr=blind_thr,
        )

    if failures:
        _record_stop_telemetry(failed_rules, "continue")
        header = tr(
            lang,
            "stop_header",
            "[agy-harness] Deterministic Stop verification failed; please fix before finishing:\n",
        )
        reason = header + "\n".join(f"- {item}" for item in failures)
        if blind_note:
            reason += "\n" + blind_note
        sys.stdout.write(
            json.dumps({"decision": "continue", "reason": reason}, ensure_ascii=False) + "\n"
        )
        return 1 if strict_exit else 0

    out_ok: dict[str, Any] = {"decision": "allow"}
    if blind_note:
        out_ok["reason"] = blind_note
    sys.stdout.write(json.dumps(out_ok, ensure_ascii=False) + "\n")
    clear_dirty(payload, repo_root)
    _update_session_base_sha(payload, repo_root)
    return 0


def main() -> int:
    post_tool = "--post-tool" in sys.argv[1:]
    try:
        return _main_impl()
    except Exception as exc:
        try:
            from harness_stats import record_crash

            record_crash("stop_verify", exc)
        except Exception:
            pass
        try:
            sys.stdout.write("{}\n" if post_tool else json.dumps({"decision": "allow"}) + "\n")
            sys.stdout.flush()
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
