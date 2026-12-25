#!/usr/bin/env python3
"""Unified health & integrity watchdog for agy-harness v3.8.0.

Checks in one fast deterministic pass:
1. Deploy parity between workspace plugins/<name>/ and ~/.gemini/config/plugins/<name>/
2. JSON & Python syntax validity across agy-harness scripts & manifests
3. Full regression test suite (`tests/test_harness.py`)
4. Cross-project FTS5 knowledge base readiness (`kb_search.py stats`)
5. Enabled MCP server runtime integrity (`mcp_config.json`, binaries & `${PLUGIN_ROOT}` entrypoints)
6. L1/L2 hygiene budgets (`AGENTS.md` < 150 lines, `progress.md` <= 120 lines)
7. Optional `--with-osv` dependency CVE scan via docker-compose.sandbox.yml (`osv-scan`)

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import filecmp
import json
import os
import py_compile
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
PLUGINS_DIR = Path.home() / ".gemini" / "config" / "plugins"


def resolve_plugins_dir(explicit: str | None = None) -> Path:
    if explicit and explicit.strip():
        return Path(explicit).expanduser().resolve()
    env_dir = os.environ.get("AGY_PLUGINS_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".gemini" / "config" / "plugins").resolve()
PARITY_PLUGINS = (
    "agy-harness",
    "context-mode",
    "skill-guard",
)
CORE_MCP_PLUGINS = (
    "context-mode",
)
IGNORE_NAMES = {
    ".DS_Store",
    "__pycache__",
    "node_modules",
    ".venv",
    "dist",
    ".git",
}
SAFE_RUNTIME_DOTFILES = {".DS_Store", ".git", ".venv", ".pytest_cache", ".ruff_cache"}


def compare_trees(src: Path, dst: Path, root_ignore: set[str] | None = None) -> list[str]:
    diffs: list[str] = []
    base_ignore = list(IGNORE_NAMES)
    top_ignore = list(IGNORE_NAMES | (root_ignore or set()))

    def _walk(a: Path, b: Path, rel: str = "") -> None:
        if not a.is_dir() or not b.is_dir():
            diffs.append(f"missing dir: {rel or a.name}")
            return
        dcmp = filecmp.dircmp(a, b, ignore=top_ignore if rel == "" else base_ignore)
        for name in dcmp.left_only:
            diffs.append(f"only in source: {rel}{name}")
        for name in dcmp.right_only:
            if name in SAFE_RUNTIME_DOTFILES:
                continue
            diffs.append(f"only in installed: {rel}{name}")
        for name in dcmp.diff_files:
            diffs.append(f"modified: {rel}{name}")
        for name in dcmp.same_files:
            try:
                if not filecmp.cmp(a / name, b / name, shallow=False):
                    diffs.append(f"modified(content): {rel}{name}")
            except OSError:
                diffs.append(f"unreadable: {rel}{name}")
        for name in dcmp.common_funny:
            diffs.append(f"type-mismatch: {rel}{name}")
        for name in dcmp.funny_files:
            diffs.append(f"uncomparable: {rel}{name}")
        for sub in dcmp.common_dirs:
            _walk(a / sub, b / sub, f"{rel}{sub}/")

    _walk(src, dst)
    return diffs


def _find_plugin_source_dir(workspace: Path) -> Path | None:
    cand = workspace / "plugins"
    return cand if cand.is_dir() else None


def discover_parity_plugins(workspace: Path) -> list[str]:
    gp = _find_plugin_source_dir(workspace)
    if gp is None:
        return list(PARITY_PLUGINS)
    found = sorted(
        d.name for d in gp.iterdir()
        if d.is_dir() and (d / "plugin.json").is_file()
    )
    return found or list(PARITY_PLUGINS)


def _load_plugins_enabled_map(target_plugins_dir: Path) -> dict[str, Any] | None:
    cfg_file = target_plugins_dir.parent / "config.json"
    try:
        cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
        raw_map = cfg_data.get("plugins") if isinstance(cfg_data, dict) else None
        return raw_map if isinstance(raw_map, dict) else None
    except (PermissionError, OSError, json.JSONDecodeError):
        return None


def _is_delegated_ctx_hooks_diff(src_dir: Path, dst_dir: Path, target_plugins_dir: Path) -> bool:
    """Allow installed context-mode/hooks.json to differ solely by enabled=false when delegating agy-harness is active."""
    harness_dir = target_plugins_dir / "agy-harness"
    ptg = harness_dir / "scripts" / "pre_tool_guard.py"
    if not (harness_dir / "plugin.json").is_file() or not ptg.is_file():
        return False
    if not _is_plugin_enabled(harness_dir, _load_plugins_enabled_map(target_plugins_dir)):
        return False
    try:
        if "_check_sibling_context_mode" not in ptg.read_text(encoding="utf-8", errors="ignore"):
            return False
        src_obj = json.loads((src_dir / "hooks.json").read_text(encoding="utf-8"))
        dst_obj = json.loads((dst_dir / "hooks.json").read_text(encoding="utf-8"))
        if not isinstance(src_obj, dict) or not isinstance(dst_obj, dict):
            return False
        s_guard = src_obj.get("context-mode-antigravity-guard")
        d_guard = dst_obj.get("context-mode-antigravity-guard")
        if not isinstance(s_guard, dict) or not isinstance(d_guard, dict):
            return False
        if d_guard.get("enabled") is not False:
            return False
        norm_dst = json.loads(json.dumps(dst_obj))
        norm_dst["context-mode-antigravity-guard"]["enabled"] = s_guard.get("enabled", True)
        return norm_dst == src_obj
    except Exception:
        return False


def check_parity(workspace: Path, plugins_dir: Path | None = None) -> tuple[bool, str]:
    target_plugins_dir = plugins_dir if plugins_dir is not None else resolve_plugins_dir()
    gp = _find_plugin_source_dir(workspace)
    if gp is None:
        return True, "skip (workspace has no plugins/)"
    issues: list[str] = []
    checked = 0
    delegated_note = ""
    for name in discover_parity_plugins(workspace):
        src = gp / name
        dst = target_plugins_dir / name
        if not src.is_dir():
            continue
        checked += 1
        if not dst.is_dir():
            issues.append(f"{name}: not installed in {dst}")
            continue
        diffs = compare_trees(src, dst)
        if name == "context-mode" and diffs == ["modified: hooks.json"] and _is_delegated_ctx_hooks_diff(src, dst, target_plugins_dir):
            diffs = []
            delegated_note = " (context-mode hook delegated)"
        if diffs:
            issues.append(f"{name}: {', '.join(diffs[:4])}" + (f" (+{len(diffs)-4})" if len(diffs) > 4 else ""))
    if issues:
        return False, "; ".join(issues) + " | fix: run ./install.sh --upgrade (or install.ps1 -Upgrade)"
    return True, f"{checked}/{checked} plugins byte-identical{delegated_note}"


def check_syntax(plugins_dir: Path | None = None) -> tuple[bool, str]:
    target_plugins_dir = plugins_dir if plugins_dir is not None else resolve_plugins_dir()
    errors: list[str] = []
    checked_roots = [PLUGIN_ROOT]
    for sibling in ("context-mode", "skill-guard"):
        for base in (PLUGIN_ROOT.parent, target_plugins_dir):
            cand = base / sibling
            if cand.is_dir() and cand.resolve() not in {r.resolve() for r in checked_roots}:
                checked_roots.append(cand)
                break

    for root in checked_roots:
        for rel in ("plugin.json", "hooks.json", "mcp_config.json"):
            jf = root / rel
            if jf.is_file():
                try:
                    json.loads(jf.read_text(encoding="utf-8"))
                except Exception as exc:
                    errors.append(f"{root.name}/{rel}: {exc}")
        scripts_dir = root / "scripts"
        if scripts_dir.is_dir():
            for pyf in sorted(scripts_dir.glob("*.py")):
                try:
                    py_compile.compile(str(pyf), doraise=True)
                except py_compile.PyCompileError as exc:
                    errors.append(f"{root.name}/{pyf.name}: {exc.msg}")
        for extra_skill_dir in (root / "skills", root / "skill-library"):
            if extra_skill_dir.is_dir():
                for pyf in sorted(extra_skill_dir.glob("*/scripts/*.py")):
                    try:
                        py_compile.compile(str(pyf), doraise=True)
                    except py_compile.PyCompileError as exc:
                        errors.append(f"{root.name}/{pyf.relative_to(root).as_posix()}: {exc.msg}")
    if errors:
        return False, "; ".join(errors[:4]) + (f" (+{len(errors)-4})" if len(errors) > 4 else "")
    names = ", ".join(r.name for r in checked_roots)
    return True, f"manifests & scripts/*.py valid ({names})"


def check_regression(plugins_dir: Path | None = None) -> tuple[bool, str]:
    target_plugins_dir = plugins_dir if plugins_dir is not None else resolve_plugins_dir()
    test_script = PLUGIN_ROOT / "tests" / "test_harness.py"
    if not test_script.is_file():
        return False, f"missing {test_script}"
    proc = subprocess.run(
        [sys.executable, str(test_script), str(PLUGIN_ROOT / "scripts")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    tail = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    summary = tail[-1] if tail else f"exit {proc.returncode}"
    ok = proc.returncode == 0

    parts = [f"harness({summary})"]
    for sibling, test_rel in (
        ("context-mode", "tests/test_context_mode_hook.py"),
        ("skill-guard", "tests/test_skill_guard.py"),
    ):
        sib_test = None
        for base in (PLUGIN_ROOT.parent, target_plugins_dir):
            cand = base / sibling / test_rel
            if cand.is_file():
                sib_test = cand
                break
        if sib_test is not None:
            cproc = subprocess.run(
                [sys.executable, str(sib_test)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            ctail = [ln.strip() for ln in (cproc.stdout + "\n" + cproc.stderr).splitlines() if ln.strip()]
            csum = ctail[-1] if ctail else f"exit {cproc.returncode}"
            ok = ok and (cproc.returncode == 0)
            parts.append(f"{sibling}({csum})")

    return ok, " + ".join(parts)


def check_redline_evals() -> tuple[bool, str]:
    eval_script = PLUGIN_ROOT / "tests" / "redline_evals.py"
    if not eval_script.is_file():
        return False, f"missing {eval_script}"
    proc = subprocess.run(
        [sys.executable, str(eval_script)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    tail = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return proc.returncode == 0, tail[-1] if tail else f"exit {proc.returncode}"


def check_unhobbling_audit(workspace: Path) -> tuple[bool, str]:
    audit_script = PLUGIN_ROOT / "scripts" / "harness_audit.py"
    if not audit_script.is_file():
        return False, f"missing {audit_script}"
    proc = subprocess.run(
        [sys.executable, str(audit_script), "--workspace", str(workspace), "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    try:
        data = json.loads(proc.stdout)
        score = data.get("score", 0)
        b = data.get("always_on_bytes", 0)
        tok = data.get("estimated_always_on_tokens", 0)
        return bool(data.get("healthy")), f"score={score}/100 | always_on={b:,}B (~{tok:,} tok/turn)"
    except Exception:
        return False, (proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}")


def check_kb() -> tuple[bool, str]:
    kb_script = PLUGIN_ROOT / "scripts" / "kb_search.py"
    if not kb_script.is_file():
        return False, "kb_search.py missing"
    proc = subprocess.run(
        [sys.executable, str(kb_script), "stats"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    out = proc.stdout.strip() or proc.stderr.strip()
    return proc.returncode == 0, out


def _expand_plugin_vars(value: str, plugin_dir: Path) -> str:
    expanded = value.replace("${PLUGIN_ROOT}", str(plugin_dir)).replace("${CLAUDE_PLUGIN_ROOT}", str(plugin_dir))
    return os.path.expanduser(expanded)


def _which_command(cmd: str) -> str | None:
    found = shutil.which(cmd)
    if found or os.name == "nt":
        return found
    extra = os.pathsep.join(["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")])
    return shutil.which(cmd, path=extra)


def _is_plugin_enabled(pdir: Path, plugins_map: dict[str, Any] | None) -> bool:
    """Resolve Antigravity plugin enablement: config.json `enabled` overrides plugin.json `disabled` (default enabled)."""
    name = pdir.name
    if isinstance(plugins_map, dict):
        meta = plugins_map.get(name)
        if isinstance(meta, dict) and "enabled" in meta:
            return bool(meta.get("enabled"))
    pjson = pdir / "plugin.json"
    if pjson.is_file():
        try:
            pdata = json.loads(pjson.read_text(encoding="utf-8"))
            if isinstance(pdata, dict) and pdata.get("disabled") is True:
                return False
        except Exception:
            pass
    return True


def check_mcp_runtime(
    plugins_dir: Path | None = None,
    config_path: Path | None = None,
) -> tuple[bool, str]:
    """Verify enabled MCP plugins have valid mcp_config.json, runnable binaries & existing entrypoints."""
    target_plugins_dir = plugins_dir if plugins_dir is not None else resolve_plugins_dir()
    if not target_plugins_dir.is_dir():
        return True, f"skip (no plugins dir: {target_plugins_dir})"

    cfg_file = config_path if config_path is not None else (target_plugins_dir.parent / "config.json")
    plugins_map: dict[str, Any] | None = None
    mode = "all-enabled"
    try:
        cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
        raw_map = cfg_data.get("plugins") if isinstance(cfg_data, dict) else None
        if isinstance(raw_map, dict):
            plugins_map = raw_map
        else:
            mode = "core-only"
    except (PermissionError, OSError, json.JSONDecodeError):
        mode = "core-only"

    if mode == "all-enabled":
        candidate_dirs = [
            p for p in sorted(target_plugins_dir.iterdir(), key=lambda x: x.name.lower())
            if p.is_dir() and _is_plugin_enabled(p, plugins_map)
        ]
    else:
        candidate_dirs = [
            target_plugins_dir / core
            for core in CORE_MCP_PLUGINS
            if (target_plugins_dir / core).is_dir() and _is_plugin_enabled(target_plugins_dir / core, None)
        ]

    issues: list[str] = []
    checked_servers = 0
    checked_plugins: list[str] = []

    for pdir in candidate_dirs:
        name = pdir.name
        mcp_file = pdir / "mcp_config.json"
        if not mcp_file.is_file():
            continue
        checked_plugins.append(name)
        try:
            mcp_data = json.loads(mcp_file.read_text(encoding="utf-8"))
        except Exception as exc:
            issues.append(f"{name}: invalid mcp_config.json ({exc})")
            continue
        servers = mcp_data.get("mcpServers") if isinstance(mcp_data, dict) else None
        if not isinstance(servers, dict):
            issues.append(f"{name}: mcp_config.json missing mcpServers")
            continue

        for srv_name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            checked_servers += 1
            if spec.get("url") or spec.get("serverUrl"):
                continue  # Remote HTTP/SSE MCP server
            raw_cmd = str(spec.get("command") or "").strip()
            if not raw_cmd:
                issues.append(f"{name}/{srv_name}: missing command")
                continue
            cmd = _expand_plugin_vars(raw_cmd, pdir)
            if "/" in cmd or "\\" in cmd:
                cmd_path = Path(cmd)
                if not cmd_path.is_file():
                    issues.append(f"{name}/{srv_name}: missing binary {cmd}")
                elif os.name != "nt" and not os.access(cmd_path, os.X_OK):
                    issues.append(f"{name}/{srv_name}: not executable {cmd}")
            elif not _which_command(cmd):
                issues.append(f"{name}/{srv_name}: command not found in PATH ({cmd})")

            args_list = spec.get("args")
            if isinstance(args_list, list):
                for raw_arg in args_list:
                    if isinstance(raw_arg, str) and ("${PLUGIN_ROOT}" in raw_arg or "${CLAUDE_PLUGIN_ROOT}" in raw_arg):
                        arg_path = Path(_expand_plugin_vars(raw_arg, pdir))
                        if not arg_path.exists():
                            issues.append(f"{name}/{srv_name}: missing entrypoint {arg_path.name}")

    if issues:
        return False, "; ".join(issues[:4]) + (f" (+{len(issues) - 4})" if len(issues) > 4 else "")
    if checked_servers == 0:
        return True, f"0 enabled MCP servers ({mode})"
    return True, f"{checked_servers}/{checked_servers} MCP servers ready ({mode}: {', '.join(checked_plugins)})"


def check_hygiene(workspace: Path) -> tuple[bool, str]:
    notes: list[str] = []
    ok = True
    agents = workspace / "AGENTS.md"
    if agents.is_file():
        cnt = len(agents.read_text(encoding="utf-8").splitlines())
        notes.append(f"AGENTS.md={cnt}L")
        if cnt >= 150:
            ok = False
    prog = workspace / "progress.md"
    if prog.is_file():
        cnt = len(prog.read_text(encoding="utf-8").splitlines())
        notes.append(f"progress.md={cnt}L")
        if cnt > 120:
            ok = False
            notes.append("(needs l2-dreaming-consolidate)")
    return ok, ", ".join(notes) if notes else "no L1/L2 files in workspace"


def check_osv(workspace: Path) -> tuple[bool, str]:
    compose = workspace / "docker-compose.sandbox.yml"
    if not compose.is_file() or not shutil.which("docker"):
        return True, "skip (no docker-compose.sandbox.yml or docker)"
    proc = subprocess.run(
        ["docker", "compose", "-f", "docker-compose.sandbox.yml", "--profile", "sec", "run", "--rm", "osv-scan"],
        cwd=str(workspace),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    lines = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
    tail = lines[-1] if lines else f"exit {proc.returncode}"
    return proc.returncode == 0, tail


def check_version_drift() -> tuple[bool, str]:
    pjson = PLUGIN_ROOT / "plugin.json"
    readme = PLUGIN_ROOT / "README.md"
    if not pjson.is_file() or not readme.is_file():
        return True, "skip"
    ver = str(json.loads(pjson.read_text(encoding="utf-8")).get("version") or "").strip()
    header = readme.read_text(encoding="utf-8").splitlines()[0] if readme.read_text(encoding="utf-8").splitlines() else ""
    if ver and ver not in header:
        return False, f"version drift: plugin.json={ver} vs README='{header}'"
    return True, f"v{ver} aligned"


MANAGED_FIX_PLUGINS = ("agy-harness", "context-mode", "skill-guard")


def apply_fixes(workspace: Path, plugins_dir: Path) -> list[dict[str, Any]]:
    """Self-healing actions for `--fix` (strictly scoped to managed plugins under `plugins_dir`):
    1. Rebuild/verify FTS5 KB index (and clear any stale .sqlite/.db index artifacts).
    2. Run `npm ci` for installed `context-mode` when `node_modules` is missing.
    3. Repair missing executable permissions on managed plugin scripts (POSIX).
    """
    actions: list[dict[str, Any]] = []

    # 1. Rebuild FTS5 KB index (prefer installed plugins_dir; fall back to PLUGIN_ROOT only if absent)
    kb_script = PLUGIN_ROOT / "scripts" / "kb_search.py"
    installed_kb = plugins_dir / "agy-harness" / "knowledge"
    kb_dir = installed_kb if installed_kb.is_dir() else (PLUGIN_ROOT / "knowledge")
    if kb_script.is_file() and kb_dir.is_dir():
        removed_stale = 0
        for stale_ext in ("*.sqlite", "*.sqlite3", "*.db"):
            for stale in kb_dir.glob(stale_ext):
                try:
                    stale.unlink()
                    removed_stale += 1
                except OSError:
                    pass
        try:
            proc = subprocess.run(
                [sys.executable, str(kb_script), "--kb-dir", str(kb_dir), "stats", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
            if proc.returncode == 0:
                info = json.loads(proc.stdout)
                sec_cnt = info.get("sections_count", 0)
                extra = f", cleared {removed_stale} stale db" if removed_stale else ""
                actions.append({"name": "kb_fts5_rebuild", "ok": True, "detail": f"{kb_dir.parent.name}/knowledge ({sec_cnt} sections{extra})"})
            else:
                actions.append({"name": "kb_fts5_rebuild", "ok": False, "detail": (proc.stderr or proc.stdout).strip()[:120] or f"exit {proc.returncode}"})
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            actions.append({"name": "kb_fts5_rebuild", "ok": False, "detail": f"kb rebuild error: {exc}"})
    else:
        actions.append({"name": "kb_fts5_rebuild", "ok": False, "detail": "kb_search.py or knowledge/ missing"})

    # 2. Run `npm ci` for context-mode when node_modules is missing
    ctx_dir = plugins_dir / "context-mode"
    if ctx_dir.is_dir() and (ctx_dir / "package.json").is_file():
        if (ctx_dir / "node_modules").is_dir():
            actions.append({"name": "context_mode_npm_ci", "ok": True, "detail": "already present (node_modules exists)"})
        elif not (ctx_dir / "package-lock.json").is_file():
            actions.append({"name": "context_mode_npm_ci", "ok": False, "detail": "package-lock.json missing (required for npm ci)"})
        else:
            npm_bin = _which_command("npm")
            if not npm_bin:
                actions.append({"name": "context_mode_npm_ci", "ok": False, "detail": "npm not found in PATH"})
            else:
                try:
                    proc = subprocess.run(
                        [npm_bin, "ci", "--no-audit", "--no-fund", "--loglevel=error"],
                        cwd=str(ctx_dir),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=120,
                    )
                    if proc.returncode == 0:
                        actions.append({"name": "context_mode_npm_ci", "ok": True, "detail": f"ran `npm ci` in {ctx_dir.name}"})
                    else:
                        err = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or [f"exit {proc.returncode}"]
                        actions.append({"name": "context_mode_npm_ci", "ok": False, "detail": f"npm ci failed: {err[0][:140]}"})
                except (OSError, subprocess.TimeoutExpired) as exc:
                    actions.append({"name": "context_mode_npm_ci", "ok": False, "detail": f"npm ci error: {exc}"})
    else:
        actions.append({"name": "context_mode_npm_ci", "ok": True, "detail": "skip (context-mode not installed under plugins dir)"})

    # 3. Repair script executable permissions strictly on managed kit plugins inside plugins_dir (POSIX only)
    if os.name == "nt":
        actions.append({"name": "script_permissions", "ok": True, "detail": "skip (Windows NTFS)"})
    else:
        scan_roots = [
            plugins_dir / name
            for name in MANAGED_FIX_PLUGINS
            if (plugins_dir / name).is_dir() and (plugins_dir / name / "plugin.json").is_file()
        ]

        fixed_count = 0
        perm_errors: list[str] = []
        patterns = (
            "scripts/*.py",
            "scripts/*.sh",
            "scripts/*.mjs",
            "skills/*/scripts/*.py",
            "skills/*/scripts/*.sh",
            "skill-library/*/scripts/*.py",
            "skill-library/*/scripts/*.sh",
        )
        for root in scan_roots:
            for glob_pat in patterns:
                for fpath in sorted(root.glob(glob_pat)):
                    if not fpath.is_file() or fpath.is_symlink():
                        continue
                    try:
                        if not os.access(fpath, os.X_OK):
                            mode = fpath.stat().st_mode
                            # Grant execute strictly to roles that already have read access.
                            new_mode = mode | ((mode & 0o444) >> 2)
                            os.chmod(fpath, new_mode)
                            fixed_count += 1
                    except OSError as exc:
                        perm_errors.append(f"{fpath.name}: {exc}")
        if perm_errors:
            actions.append({"name": "script_permissions", "ok": False, "detail": "; ".join(perm_errors[:4])})
        elif fixed_count > 0:
            actions.append({"name": "script_permissions", "ok": True, "detail": f"repaired +x on {fixed_count} script(s)"})
        else:
            actions.append({"name": "script_permissions", "ok": True, "detail": "all managed scripts already executable"})

    return actions


def main() -> int:
    parser = argparse.ArgumentParser(description="AGY Harness v3.8.0 full health doctor.")
    parser.add_argument("--workspace", default=os.getcwd(), help="Target workspace root.")
    parser.add_argument("--plugins-dir", default="", help="Override installed plugins directory.")
    parser.add_argument("--fix", action="store_true", help="Self-heal FTS5 KB, missing context-mode node_modules, and script permissions.")
    parser.add_argument("--with-osv", action="store_true", help="Also run osv-scan dependency CVE check.")
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    args = parser.parse_args()

    workspace = Path(args.workspace).resolve()
    plugins_dir = resolve_plugins_dir(args.plugins_dir or None)
    fixes = apply_fixes(workspace, plugins_dir) if args.fix else []

    checks: list[tuple[str, bool, str]] = [
        ("syntax", *check_syntax(plugins_dir)),
        ("regression", *check_regression(plugins_dir)),
        ("redline_evals", *check_redline_evals()),
        ("unhobbling_audit", *check_unhobbling_audit(workspace)),
        ("knowledge_fts5", *check_kb()),
        ("deploy_parity", *check_parity(workspace, plugins_dir)),
        ("mcp_runtime", *check_mcp_runtime(plugins_dir)),
        ("l1_l2_hygiene", *check_hygiene(workspace)),
        ("version_drift", *check_version_drift()),
    ]
    if args.with_osv:
        checks.append(("osv_cve_scan", *check_osv(workspace)))

    all_ok = all(ok for _, ok, _ in checks) and all(bool(f.get("ok")) for f in fixes)
    if args.json:
        payload: dict[str, Any] = {
            "healthy": all_ok,
            "workspace": str(workspace),
            "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
        }
        if args.fix:
            payload["fixes"] = fixes
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        if fixes:
            print("=== AGY Harness Doctor Self-Healing (--fix) ===")
            for f in fixes:
                print(f"[{'OK' if f['ok'] else 'FAIL'}] {f['name']:20s}: {f['detail']}")
        status = "HEALTHY" if all_ok else "ISSUES_FOUND"
        print(f"=== AGY Harness Doctor: {status} ===")
        for name, ok, detail in checks:
            print(f"[{'OK' if ok else 'FAIL'}] {name:15s}: {detail}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
