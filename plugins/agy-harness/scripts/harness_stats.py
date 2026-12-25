#!/usr/bin/env python3
"""Local-only subtractive telemetry & silent-crash counter for agy-harness (v3.8.0).

Privacy & zero-bloat invariants:
- Pure Python 3.9+ standard library only; zero network calls.
- Telemetry JSONL (`~/.gemini/config/agy-harness-stats.jsonl`, or `AGY_HARNESS_STATS_FILE`)
  records ONLY `{ts, hook, rule_id, verdict}` — NEVER file paths, commands, code, or secrets.
- Auto-rotates by file size (`DEFAULT_MAX_STATS_BYTES = 512 KiB`, keeps at most 1 rotated
  backup `.1`) so disk usage stays strictly bounded (<1 MiB).
- Crash counter (`~/.gemini/config/agy-harness-crashes.json`, or `AGY_HARNESS_CRASH_FILE`)
  records ONLY `{total, hooks, last_ts, last_error}` (exception class name only, never
  exception messages, paths, or stack traces) so `SessionStart` can surface a brief one-line alert.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if isinstance(_stream, io.TextIOWrapper):
        _stream.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_MAX_STATS_BYTES = 512 * 1024
ALLOWED_VERDICTS = frozenset({"deny", "force_ask", "continue"})
_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_SAFE_ERR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

# Known static rule IDs used to surface zero-hit candidates for subtractive pruning.
KNOWN_RULE_IDS: tuple[str, ...] = (
    "hidden_unicode_cmd",
    "hidden_unicode_write",
    "destructive_host",
    "polyglot_destructive",
    "docker_escape",
    "destructive_git",
    "git_push_secret",
    "git_push_unicode",
    "git_push_anti_cheat",
    "secret_read_deny",
    "secret_read_ask",
    "env_dump",
    "secret_write_cmd",
    "secret_write_file",
    "anti_tamper_shell",
    "anti_tamper_mcp",
    "anti_tamper_file",
    "mcp_malformed_args",
    "mcp_ctx_upgrade",
    "code_safety_compose",
    "code_safety_gha",
    "code_safety_js",
    "code_safety_py",
    "indirect_prompt_injection",
    "powershell_hidden_bypass",
    "supply_unscanned_skill_install",
    "context_mode_throttle",
    "hook_internal_error",
    "stop_json_syntax",
    "stop_hook_syntax",
    "stop_agents_md_budget",
    "stop_sandbox_policy",
    "stop_py_syntax_ast",
    "stop_js_syntax",
    "stop_anti_cheat",
    "stop_project_suite",
)


def stats_file_path() -> Path:
    override = os.environ.get("AGY_HARNESS_STATS_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".gemini" / "config" / "agy-harness-stats.jsonl"


def crash_file_path() -> Path:
    override = os.environ.get("AGY_HARNESS_CRASH_FILE", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".gemini" / "config" / "agy-harness-crashes.json"


def _max_stats_bytes() -> int:
    raw = os.environ.get("AGY_HARNESS_STATS_MAX_BYTES", "").strip()
    if raw.isdigit():
        val = int(raw)
        if val >= 256:
            return val
    return DEFAULT_MAX_STATS_BYTES


def _sanitize_id(raw: str, fallback: str = "unknown") -> str:
    cleaned = str(raw or "").strip().lower()
    if _SAFE_ID_RE.fullmatch(cleaned):
        return cleaned
    return fallback


def _sanitize_error_name(exc: BaseException | str) -> str:
    name = exc if isinstance(exc, str) else type(exc).__name__
    if _SAFE_ERR_RE.fullmatch(name):
        return name
    return "Exception"


def _rotated_path(path: Path) -> Path:
    return path.with_name(path.name + ".1")


@contextmanager
def _advisory_lock(lock_path: Path) -> Iterator[None]:
    """Best-effort cross-process lock (fcntl.flock on POSIX, graceful fallback on Windows)."""
    if os.name == "nt":
        yield
        return
    fh = None
    try:
        import fcntl

        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = lock_path.open("a+b")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
    except OSError:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
            fh = None
    try:
        yield
    finally:
        if fh is not None:
            try:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


def record_hit(
    hook: str,
    rule_id: str,
    verdict: str,
    *,
    path: Path | None = None,
    max_bytes: int | None = None,
    now_ts: int | None = None,
) -> bool:
    """Append one strict 4-key JSONL telemetry hit (`ts`, `hook`, `rule_id`, `verdict`)."""
    if os.environ.get("AGY_HARNESS_DISABLE_STATS") == "1":
        return False
    clean_verdict = str(verdict or "").strip().lower()
    if clean_verdict not in ALLOWED_VERDICTS:
        return False
    clean_hook = _sanitize_id(hook, "unknown")
    clean_rule = _sanitize_id(rule_id, "unknown")
    target = path if path is not None else stats_file_path()
    limit = max_bytes if (max_bytes is not None and max_bytes >= 256) else _max_stats_bytes()
    ts_val = int(time.time()) if now_ts is None else int(now_ts)

    entry = json.dumps(
        {"ts": ts_val, "hook": clean_hook, "rule_id": clean_rule, "verdict": clean_verdict},
        separators=(",", ":"),
        ensure_ascii=True,
    ) + "\n"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _advisory_lock(target.with_name(target.name + ".lock")):
            if target.is_file() and target.stat().st_size >= limit:
                try:
                    os.replace(target, _rotated_path(target))
                except OSError:
                    pass
            with target.open("a", encoding="utf-8") as fh:
                fh.write(entry)
        return True
    except OSError:
        return False


def record_crash(
    hook: str,
    exc: BaseException | str,
    *,
    path: Path | None = None,
    now_ts: int | None = None,
) -> bool:
    """Increment the local silent-crash counter (exception class name only, zero sensitive data)."""
    target = path if path is not None else crash_file_path()
    clean_hook = _sanitize_id(hook, "unknown")
    err_name = _sanitize_error_name(exc)
    ts_val = int(time.time()) if now_ts is None else int(now_ts)
    tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with _advisory_lock(target.with_name(target.name + ".lock")):
            data: dict[str, Any] = {"total": 0, "hooks": {}, "last_ts": ts_val, "last_error": err_name}
            if target.is_file():
                try:
                    loaded = json.loads(target.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        raw_hooks = loaded.get("hooks")
                        hooks_map = (
                            {
                                _sanitize_id(k): int(v)
                                for k, v in raw_hooks.items()
                                if isinstance(v, int) and not isinstance(v, bool) and v > 0
                            }
                            if isinstance(raw_hooks, dict)
                            else {}
                        )
                        data["hooks"] = hooks_map
                        raw_tot = loaded.get("total")
                        data["total"] = (
                            int(raw_tot)
                            if isinstance(raw_tot, int) and not isinstance(raw_tot, bool) and raw_tot >= 0
                            else sum(hooks_map.values())
                        )
                except (OSError, ValueError, TypeError):
                    pass
            hooks_dict: dict[str, int] = data["hooks"]
            hooks_dict[clean_hook] = hooks_dict.get(clean_hook, 0) + 1
            data["total"] = int(data["total"]) + 1
            data["last_ts"] = ts_val
            data["last_error"] = err_name

            tmp.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=True) + "\n", encoding="utf-8")
            os.replace(tmp, target)
        return True
    except OSError:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        return False


def consume_crash_summary(*, path: Path | None = None) -> dict[str, Any] | None:
    """Atomically claim, parse, and clear the local crash counter so SessionStart alerts once without losing concurrent crashes."""
    target = path if path is not None else crash_file_path()
    if not target.is_file():
        return None
    claimed = target.with_name(f"{target.name}.{os.getpid()}.consuming")
    try:
        with _advisory_lock(target.with_name(target.name + ".lock")):
            if not target.is_file():
                return None
            os.replace(target, claimed)
    except OSError:
        return None

    try:
        loaded = json.loads(claimed.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    finally:
        try:
            claimed.unlink()
        except OSError:
            pass

    if not isinstance(loaded, dict):
        return None
    total = _safe_int(loaded.get("total"), 0)
    if total <= 0:
        return None
    raw_hooks = loaded.get("hooks")
    hooks = (
        {
            _sanitize_id(k): int(v)
            for k, v in raw_hooks.items()
            if isinstance(v, int) and not isinstance(v, bool) and v > 0
        }
        if isinstance(raw_hooks, dict)
        else {}
    )
    return {
        "total": total,
        "hooks": hooks,
        "last_ts": _safe_int(loaded.get("last_ts"), 0),
        "last_error": _sanitize_error_name(str(loaded.get("last_error") or "Exception")),
    }


def load_stats_records(path: Path, days: int = 30, now_ts: int | None = None) -> list[dict[str, Any]]:
    """Load valid 4-key telemetry entries within the last `days` (0 = all time) across active + `.1` rotated file."""
    cutoff = 0 if days <= 0 else (int(time.time()) if now_ts is None else int(now_ts)) - days * 86400
    records: list[dict[str, Any]] = []
    for candidate in (_rotated_path(path), path):
        if not candidate.is_file():
            continue
        try:
            lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line in lines:
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            ts = obj.get("ts")
            if not isinstance(ts, int) or isinstance(ts, bool) or ts < cutoff:
                continue
            verdict = str(obj.get("verdict") or "").strip().lower()
            if verdict not in ALLOWED_VERDICTS:
                continue
            records.append(
                {
                    "ts": ts,
                    "hook": _sanitize_id(str(obj.get("hook") or "")),
                    "rule_id": _sanitize_id(str(obj.get("rule_id") or "")),
                    "verdict": verdict,
                }
            )
    return records


def summarize_stats(path: Path, days: int = 30, now_ts: int | None = None) -> dict[str, Any]:
    records = load_stats_records(path, days=days, now_ts=now_ts)
    by_rule: Counter[str] = Counter()
    by_verdict: Counter[str] = Counter()
    by_hook: Counter[str] = Counter()
    force_ask_by_rule: Counter[str] = Counter()

    for rec in records:
        rid = rec["rule_id"]
        vrd = rec["verdict"]
        hk = rec["hook"]
        by_rule[rid] += 1
        by_verdict[vrd] += 1
        by_hook[hk] += 1
        if vrd == "force_ask":
            force_ask_by_rule[rid] += 1

    ranked_rules = [
        {"rule_id": rid, "hits": cnt, "force_ask": force_ask_by_rule.get(rid, 0)}
        for rid, cnt in by_rule.most_common()
    ]
    zero_hit_rules = [rid for rid in KNOWN_RULE_IDS if rid not in by_rule]
    noisy_candidates = [
        {"rule_id": rid, "force_ask": cnt}
        for rid, cnt in force_ask_by_rule.most_common(5)
        if cnt >= 5
    ]

    return {
        "stats_file": str(path),
        "days": days,
        "total_hits": len(records),
        "by_verdict": dict(by_verdict),
        "by_hook": dict(by_hook),
        "rules": ranked_rules,
        "noisy_force_ask_candidates": noisy_candidates,
        "zero_hit_known_rules": zero_hit_rules,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Summarize local-only agy-harness subtractive telemetry hit counts."
    )
    parser.add_argument("--days", type=int, default=30, help="Lookback window in days (0 = all time, default: 30).")
    parser.add_argument("--file", default="", help="Override stats JSONL path.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary.")
    args = parser.parse_args()

    target = Path(args.file).expanduser() if args.file else stats_file_path()
    summary = summarize_stats(target, days=max(0, args.days))

    if args.json:
        sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
        return 0

    win_lbl = f"last {summary['days']}d" if summary["days"] > 0 else "all time"
    print(f"=== AGY Harness Subtractive Telemetry ({win_lbl}) ===")
    print(f"File: {summary['stats_file']}")
    print(f"Total hits: {summary['total_hits']}")
    if summary["by_verdict"]:
        verdict_str = ", ".join(f"{k}={v}" for k, v in sorted(summary["by_verdict"].items()))
        print(f"By verdict: {verdict_str}")
    if summary["by_hook"]:
        hook_str = ", ".join(f"{k}={v}" for k, v in sorted(summary["by_hook"].items()))
        print(f"By hook:    {hook_str}")

    if summary["rules"]:
        print("\nTop triggered rules:")
        for row in summary["rules"]:
            fa = f" (force_ask={row['force_ask']})" if row["force_ask"] else ""
            print(f"  {row['hits']:4d}  {row['rule_id']}{fa}")
    else:
        print("\nNo rule hits recorded in this window.")

    if summary["noisy_force_ask_candidates"]:
        noisy = ", ".join(f"{x['rule_id']}({x['force_ask']})" for x in summary["noisy_force_ask_candidates"])
        print(f"\nNoisy force_ask candidates (>=5): {noisy}")

    print(f"\nZero-hit known rules ({len(summary['zero_hit_known_rules'])}/{len(KNOWN_RULE_IDS)}): "
          + (", ".join(summary["zero_hit_known_rules"][:10]) + (" ..." if len(summary["zero_hit_known_rules"]) > 10 else "")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
