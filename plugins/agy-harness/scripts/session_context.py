#!/usr/bin/env python3
"""Global SessionStart L2 auto-hydration & PreInvocation context-rot guard (v3.8).

Python 3 standard library only (zero third-party dependencies).
Strict adherence to Antigravity protojson hook schemas:
- SessionStart: pins worktree-scoped `.agy_session_base_sha.<hash>` & injects lean L2 summary.
- PreInvocation:
  * invocationNum != 0: immediate zero-noise fast-exit `{}` (no brittle mid-turn transcript regex nudges).
  * invocationNum == 0: pins worktree-scoped base_sha if missing; model-aware context window
    (auto-detects 1M for Neon/Helium/Carbon/Hydrogen/Gemini-4/Opus-5.6 with calibrated 160K warn / 240K critical,
    keeps 512K fallback when model unknown), tracking BOTH manual `/compact` AND automatic `CHECKPOINT`.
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

STATE_FILENAME = ".agy_context_guard_state.json"
SESSION_BASE_SHA_NAME = ".agy_session_base_sha"
COMPACT_CMD_RE = re.compile(r"^/compact(?:\s+[^?\n]{1,40})?$", re.IGNORECASE)
USER_REQ_INNER_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
ONE_MILLION_MODEL_RE = re.compile(
    r"(?:(?:^|[^a-z0-9])(?:neon|helium|carbon|hydrogen)(?:$|[^a-z0-9])|gemini-4|gemini-3|gemini-2\.5|opus-5\.6|sonnet-5\.6)",
    re.IGNORECASE,
)

DEFAULT_WARN_TOKENS = 250_000
DEFAULT_CRIT_TOKENS = 400_000
DEFAULT_WINDOW_TOKENS = 512_000
ONE_M_WINDOW_TOKENS = 1_000_000
ONE_M_WARN_TOKENS = 160_000   # Calibrated from transcript_audit (error rate peaks in 150K-200K bin)
ONE_M_CRIT_TOKENS = 240_000   # Tightened Context-Rot danger cap for multi-file coding accuracy

DEFAULT_WARN_KB = 900
DEFAULT_CRIT_KB = 1800
DEFAULT_WARN_LINES = 300
DEFAULT_CRIT_LINES = 550

PLUGINS_DIR = (Path.home() / ".gemini" / "config" / "plugins").resolve()


def _plugins_dir() -> Path:
    override = os.environ.get("AGY_PLUGINS_DIR", "").strip()
    return (Path(override).expanduser() if override else PLUGINS_DIR).resolve()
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


def emit(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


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


def _git_summary(repo_root: Path) -> str | None:
    import shutil
    import subprocess

    if not (repo_root / ".git").exists() or not shutil.which("git"):
        return None
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain=v1", "-b"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2,
        )
        if proc.returncode != 0:
            return None
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        if not lines:
            return None
        branch_line = lines[0].removeprefix("## ").strip()
        dirty_count = len(lines) - 1
        state = "clean" if dirty_count == 0 else f"dirty: {dirty_count}"
        return f"Git: {branch_line} ({state})"
    except Exception:
        return None


def _features_summary(repo_root: Path, lang: str = "en") -> str | None:
    fpath = repo_root / "features.json"
    if not fpath.is_file():
        return None
    if (repo_root / "plugins").is_dir() and not any(
        (repo_root / m).exists() for m in ("package.json", "pyproject.toml", "pubspec.yaml", "go.mod", "Cargo.toml", "src", "app")
    ):
        return None
    try:
        data = json.loads(fpath.read_text(encoding="utf-8"))
    except Exception:
        return tr(lang, "features_invalid_json", "features.json: invalid JSON (please inspect)")
    items = data if isinstance(data, list) else (data.get("features") if isinstance(data, dict) else None)
    if not isinstance(items, list) or not items:
        return None
    total = len(items)
    passed = sum(1 for item in items if isinstance(item, dict) and item.get("passes") is True)
    next_item = next((item for item in items if isinstance(item, dict) and item.get("passes") is not True), None)
    if next_item:
        fid = str(next_item.get("id") or "").strip()
        desc = str(
            next_item.get("feature")
            or next_item.get("description")
            or next_item.get("name")
            or next_item.get("title")
            or ""
        ).strip()
        if len(desc) > 64:
            desc = desc[:61] + "..."
        label = f"{fid} {desc}".strip()
        return tr(lang, "features_next", "features.json: {passed}/{total} passing; next: {label}", passed=passed, total=total, label=label)
    return tr(lang, "features_all_passing", "features.json: {passed}/{total} all passing", passed=passed, total=total)


def _task_plan_summary(repo_root: Path, lang: str = "en") -> str | None:
    tpath = repo_root / "task_plan.md"
    if not tpath.is_file():
        return None
    try:
        lines = tpath.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    title = next((ln.lstrip("# ").strip() for ln in lines if ln.startswith("# ")), "")
    pending = sum(1 for ln in lines if ln.lstrip().startswith("- [ ]"))
    done = sum(1 for ln in lines if ln.lstrip().startswith(("- [x]", "- [X]")))
    if pending == 0:
        return None
    if len(title) > 72:
        title = title[:69] + "..."
    return tr(lang, "task_plan_line", "task_plan.md: {title} (done {done} / pending {pending})", title=title, done=done, pending=pending)


def _progress_summary(repo_root: Path, lang: str = "en") -> list[str]:
    ppath = repo_root / "progress.md"
    if not ppath.is_file():
        return []
    try:
        lines = ppath.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []

    out: list[str] = []
    last_date = ""
    in_next = False
    next_bullets: list[str] = []

    for ln in lines[:120]:
        stripped = ln.strip()
        if not last_date and ("日期：" in stripped or "Date:" in stripped):
            last_date = stripped.lstrip("- ").strip()
        if stripped.startswith("## "):
            in_next = "下一步" in stripped or "Next" in stripped
            continue
        if in_next and stripped.startswith(("- ", "* ")):
            item = stripped[2:].strip()
            if len(item) > 100:
                item = item[:97] + "..."
            next_bullets.append(item)
            if len(next_bullets) >= 2:
                break

    if last_date:
        out.append(tr(lang, "progress_updated", "progress.md last updated: {last_date}", last_date=last_date))
    for bullet in next_bullets:
        out.append(tr(lang, "progress_next", "Next: {bullet}", bullet=bullet))
    return out


def _base_sha_scope_id(payload: dict[str, Any], repo_root: Path | None) -> str:
    """Stable per-(session, worktree) scope hash matching stop_verify.py."""
    import hashlib

    conv = str(payload.get("conversationId") or payload.get("sessionId") or "").strip()
    wt = str(repo_root.resolve()) if repo_root is not None else ""
    return hashlib.sha256(f"{conv}|{wt}".encode("utf-8")).hexdigest()[:12]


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


def _record_session_base_sha_if_missing(payload: dict[str, Any], repo_root: Path | None) -> None:
    """Pin worktree-scoped session starting HEAD SHA once so Stop detects commit drift & committed cheats."""
    art = payload.get("artifactDirectoryPath")
    if not isinstance(art, str) or not art.strip() or repo_root is None or not (repo_root / ".git").exists():
        return
    scope = _base_sha_scope_id(payload, repo_root)
    sp = Path(art) / "scratch" / f"{SESSION_BASE_SHA_NAME}.{scope}"
    if sp.is_file():
        return
    sha = _fast_read_head_sha(repo_root)
    if not sha:
        import shutil
        import subprocess

        if not shutil.which("git"):
            return
        try:
            p = subprocess.run(
                ["git", "rev-parse", "--verify", "HEAD"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2,
            )
            sha = p.stdout.strip() if p.returncode == 0 else None
        except Exception:
            sha = None
    if sha:
        try:
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(sha + "\n", encoding="utf-8")
        except OSError:
            pass


def _consume_previous_crash_alert(lang: str) -> str | None:
    """Fast-path check for previous-session hook crashes (single stat on clean sessions)."""
    override = os.environ.get("AGY_HARNESS_CRASH_FILE", "").strip()
    cpath = Path(override).expanduser() if override else (Path.home() / ".gemini" / "config" / "agy-harness-crashes.json")
    if not cpath.is_file():
        return None
    try:
        from harness_stats import consume_crash_summary

        info = consume_crash_summary(path=cpath)
    except Exception:
        return None
    if not info:
        return None
    total = int(info.get("total") or 0)
    hooks = info.get("hooks") or {}
    hooks_str = ", ".join(f"{k}:{v}" for k, v in sorted(hooks.items())) if isinstance(hooks, dict) and hooks else "unknown"
    last_err = str(info.get("last_error") or "Exception")
    return tr(
        lang,
        "crash_alert",
        "[agy-harness Crash Alert] {total} unhandled hook crash(es) recorded in previous session ({hooks_str}; last={last_err}). Run harness_doctor.py to inspect.",
        total=total,
        hooks_str=hooks_str,
        last_err=last_err,
    )


def run_session_start(payload: dict[str, Any], cli_cwd: str | None = None) -> int:
    repo_root = resolve_target_root(payload, cli_cwd=cli_cwd)
    cfg = load_config(repo_root)
    lang = cfg.language
    crash_alert = _consume_previous_crash_alert(lang)

    if repo_root is None:
        if crash_alert:
            _emit_system_nudge(crash_alert)
        else:
            emit({})
        return 0
    _record_session_base_sha_if_missing(payload, repo_root)

    l2_candidates = ("docs/PROJECT_WIKI.md", "progress.md", "task_plan.md", "features.json")
    present_l2 = [rel for rel in l2_candidates if (repo_root / rel).is_file()]
    git_line = _git_summary(repo_root)

    if not present_l2 and not git_line:
        if crash_alert:
            _emit_system_nudge(crash_alert)
        else:
            emit({})
        return 0

    header = tr(lang, "session_header", "[agy-harness L2 Hydration] Workspace: {workspace}", workspace=repo_root.name)
    summary_lines: list[str] = [header]
    if crash_alert:
        summary_lines.append(f"- {crash_alert}")
    if git_line:
        summary_lines.append(f"- {git_line}")
    if present_l2:
        l2_lbl = tr(lang, "l2_memory_files", "L2 memory files")
        summary_lines.append(f"- {l2_lbl}: {', '.join(present_l2)}")
    feat = _features_summary(repo_root, lang=lang)
    if feat:
        summary_lines.append(f"- {feat}")
    plan = _task_plan_summary(repo_root, lang=lang)
    if plan:
        summary_lines.append(f"- {plan}")
    for p_line in _progress_summary(repo_root, lang=lang):
        summary_lines.append(f"- {p_line}")

    emit(
        {
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": "\n".join(summary_lines),
                    }
                }
            ]
        }
    )
    return 0


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if raw.isdigit():
        return int(raw)
    return default


def _state_path(payload: dict[str, Any]) -> Path | None:
    art = payload.get("artifactDirectoryPath")
    if isinstance(art, str) and art.strip():
        return Path(art) / "scratch" / STATE_FILENAME
    return None


def _load_state(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_state(path: Path | None, state: dict[str, Any]) -> None:
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


_TX_TAIL_FALLBACK_BYTES = 1_048_576


def _scan_transcript_chunk(
    raw: bytes,
    init_compact: int = 0,
    init_tokens: int | None = None,
    init_cache_pct: int | None = None,
    init_model: str | None = None,
    prev_was_manual_compact: bool = False,
) -> tuple[int, int | None, int | None, int, str | None, bool]:
    lines = raw.splitlines()
    line_count = len(lines)

    compact_count = init_compact
    last_compact_idx = -1 if prev_was_manual_compact else -2
    last_compact_was_manual = prev_was_manual_compact
    has_compact_hint = b"/compact" in raw or b"CHECKPOINT" in raw
    if has_compact_hint:
        for idx, bline in enumerate(lines):
            if b"CHECKPOINT" in bline:
                try:
                    obj = json.loads(bline.decode("utf-8", errors="replace"))
                    if obj.get("type") == "CHECKPOINT":
                        # Don't double-count if immediately preceded by a manual /compact USER_INPUT
                        if not (last_compact_was_manual and idx == last_compact_idx + 1):
                            compact_count += 1
                        last_compact_idx = idx
                        last_compact_was_manual = False
                        continue
                except Exception:
                    pass
            if b"/compact" in bline and b"USER_INPUT" in bline:
                try:
                    obj = json.loads(bline.decode("utf-8", errors="replace"))
                    if obj.get("type") == "USER_INPUT":
                        raw_content = str(obj.get("content") or "")
                        m_req = USER_REQ_INNER_RE.search(raw_content)
                        req_text = (m_req.group(1) if m_req else raw_content).strip()
                        if COMPACT_CMD_RE.match(req_text):
                            compact_count += 1
                            last_compact_idx = idx
                            last_compact_was_manual = True
                except Exception:
                    pass

    end_was_manual_compact = bool(line_count > 0 and last_compact_was_manual and last_compact_idx == line_count - 1)
    latest_tokens: int | None = init_tokens
    latest_cache_pct: int | None = init_cache_pct
    latest_model: str | None = init_model
    found_planner = False
    for idx in range(line_count - 1, -1, -1):
        bline = lines[idx]
        if b"PLANNER_RESPONSE" not in bline or (b"input_tokens" not in bline and b"cache_read_tokens" not in bline):
            continue
        try:
            obj = json.loads(bline.decode("utf-8", errors="replace"))
        except Exception:
            continue
        if obj.get("type") != "PLANNER_RESPONSE":
            continue
        if isinstance(obj.get("model"), str) and obj["model"].strip():
            latest_model = obj["model"].strip()
        if idx < last_compact_idx:
            latest_tokens = 0
            latest_cache_pct = None
            found_planner = True
            break
        in_tok = obj.get("input_tokens")
        cache_tok = obj.get("cache_read_tokens")
        if isinstance(in_tok, (int, float)) or isinstance(cache_tok, (int, float)):
            in_val = int(in_tok or 0)
            cache_val = int(cache_tok or 0)
            latest_tokens = in_val + cache_val
            latest_cache_pct = round(cache_val * 100 / latest_tokens) if latest_tokens > 0 else None
            found_planner = True
            break

    if not found_planner and last_compact_idx >= 0:
        latest_tokens = 0
        latest_cache_pct = None

    return line_count, latest_tokens, latest_cache_pct, compact_count, latest_model, end_was_manual_compact


def _inspect_transcript(
    transcript: Path,
    tx_cache: dict[str, Any] | None = None,
) -> tuple[int, int, int | None, int | None, int, str | None]:
    """Return (size_bytes, line_count, latest_live_tokens, latest_cache_pct, compact_count, latest_model)."""
    st = transcript.stat()
    size_bytes = st.st_size
    mtime_ns = st.st_mtime_ns

    if (
        isinstance(tx_cache, dict)
        and tx_cache.get("size") == size_bytes
        and tx_cache.get("mtime_ns") == mtime_ns
        and isinstance(tx_cache.get("line_count"), int)
    ):
        return (
            size_bytes,
            int(tx_cache["line_count"]),
            tx_cache.get("latest_tokens"),
            tx_cache.get("latest_cache_pct"),
            int(tx_cache.get("compact_count") or 0),
            tx_cache.get("latest_model"),
        )

    prev_size = int(tx_cache.get("size") or -1) if isinstance(tx_cache, dict) else -1
    prev_sig = tx_cache.get("tail_sig") if isinstance(tx_cache, dict) else None
    if 0 < prev_size < size_bytes and isinstance(prev_sig, str):
        try:
            with transcript.open("rb") as fh:
                sig_start = max(0, prev_size - 64)
                fh.seek(sig_start)
                sig_bytes = fh.read(prev_size - sig_start)
                if sig_bytes.hex() == prev_sig and sig_bytes.endswith(b"\n"):
                    delta = fh.read()
                    d_lines, latest_tokens, latest_cache_pct, compact_count, latest_model, end_manual = _scan_transcript_chunk(
                        delta,
                        init_compact=int(tx_cache.get("compact_count") or 0),
                        init_tokens=tx_cache.get("latest_tokens"),
                        init_cache_pct=tx_cache.get("latest_cache_pct"),
                        init_model=tx_cache.get("latest_model"),
                        prev_was_manual_compact=bool(tx_cache.get("end_manual_compact")),
                    )
                    line_count = int(tx_cache.get("line_count") or 0) + d_lines
                    tail_sig = (sig_bytes + delta)[-64:].hex()
                    tx_cache.update({
                        "size": size_bytes,
                        "mtime_ns": mtime_ns,
                        "line_count": line_count,
                        "latest_tokens": latest_tokens,
                        "latest_cache_pct": latest_cache_pct,
                        "compact_count": compact_count,
                        "latest_model": latest_model,
                        "end_manual_compact": end_manual,
                        "tail_sig": tail_sig,
                    })
                    return size_bytes, line_count, latest_tokens, latest_cache_pct, compact_count, latest_model
        except OSError:
            pass

    if size_bytes <= _TX_TAIL_FALLBACK_BYTES:
        raw = transcript.read_bytes()
        line_count, latest_tokens, latest_cache_pct, compact_count, latest_model, end_manual = _scan_transcript_chunk(raw)
        tail_sig = raw[-64:].hex()
    else:
        with transcript.open("rb") as fh:
            fh.seek(size_bytes - _TX_TAIL_FALLBACK_BYTES)
            raw_tail = fh.read()
        nl = raw_tail.find(b"\n")
        if nl != -1:
            raw_tail = raw_tail[nl + 1 :]
        line_count, latest_tokens, latest_cache_pct, compact_count, latest_model, end_manual = _scan_transcript_chunk(raw_tail)
        tail_sig = raw_tail[-64:].hex()

    if isinstance(tx_cache, dict):
        tx_cache.update({
            "size": size_bytes,
            "mtime_ns": mtime_ns,
            "line_count": line_count,
            "latest_tokens": latest_tokens,
            "latest_cache_pct": latest_cache_pct,
            "compact_count": compact_count,
            "latest_model": latest_model,
            "end_manual_compact": end_manual,
            "tail_sig": tail_sig,
        })
    return size_bytes, line_count, latest_tokens, latest_cache_pct, compact_count, latest_model


def _emit_system_nudge(sys_msg: str, user_md: str | None = None) -> None:
    sm: dict[str, Any] = {"systemMessage": sys_msg}
    if user_md:
        sm["metadata"] = {"user_markdown": user_md}
    emit({"injectSteps": [{"systemMessage": sm}]})


def run_pre_invocation(payload: dict[str, Any]) -> int:
    try:
        invocation_num = int(payload.get("invocationNum") or 0)
    except (TypeError, ValueError):
        invocation_num = 0
    if invocation_num != 0:
        emit({})
        return 0

    _record_session_base_sha_if_missing(payload, resolve_target_root(payload))
    conv_id = str(payload.get("conversationId") or "default")
    spath = _state_path(payload)
    state = _load_state(spath)
    dirty_state = False

    transcript_raw = payload.get("transcriptPath")
    if not isinstance(transcript_raw, str) or not transcript_raw.strip():
        if dirty_state:
            _save_state(spath, state)
        emit({})
        return 0

    transcript = Path(transcript_raw)
    if not transcript.is_file():
        if dirty_state:
            _save_state(spath, state)
        emit({})
        return 0

    cfg = load_config(resolve_target_root(payload))
    if cfg.is_disabled("context_guard"):
        if dirty_state:
            _save_state(spath, state)
        emit({})
        return 0

    tx_caches = state.get("_tx_cache")
    if not isinstance(tx_caches, dict):
        tx_caches = {}
        state["_tx_cache"] = tx_caches
    conv_tx = tx_caches.get(conv_id)
    if not isinstance(conv_tx, dict):
        conv_tx = {}
    before_sig = (conv_tx.get("size"), conv_tx.get("mtime_ns"))

    try:
        size_bytes, line_count, latest_tokens, latest_cache_pct, compact_count, latest_model = _inspect_transcript(transcript, conv_tx)
    except OSError:
        if dirty_state:
            _save_state(spath, state)
        emit({})
        return 0

    if (conv_tx.get("size"), conv_tx.get("mtime_ns")) != before_sig:
        tx_caches[conv_id] = conv_tx
        dirty_state = True

    # Model-aware context window: auto-detect 1M for Neon / Helium / Carbon / Hydrogen / Gemini-4 / Opus-5.6 while guarding coding Context Rot
    explicit_win = os.environ.get("AGY_CONTEXT_WINDOW_TOKENS", "").strip()
    if explicit_win.isdigit():
        window_tokens = max(1, int(explicit_win))
    elif cfg.context_window_tokens is not None:
        window_tokens = cfg.context_window_tokens
    elif latest_model and ONE_MILLION_MODEL_RE.search(latest_model):
        window_tokens = ONE_M_WINDOW_TOKENS
    else:
        window_tokens = DEFAULT_WINDOW_TOKENS

    if window_tokens == ONE_M_WINDOW_TOKENS:
        scaled_warn = ONE_M_WARN_TOKENS
        scaled_crit = ONE_M_CRIT_TOKENS
    elif window_tokens == DEFAULT_WINDOW_TOKENS:
        scaled_warn = DEFAULT_WARN_TOKENS
        scaled_crit = DEFAULT_CRIT_TOKENS
    else:
        scaled_warn = round(window_tokens * 0.50)
        scaled_crit = round(window_tokens * 0.78)

    warn_tokens = _env_int("AGY_CONTEXT_WARN_TOKENS", cfg.context_warn_tokens if cfg.context_warn_tokens is not None else scaled_warn)
    crit_tokens = _env_int("AGY_CONTEXT_CRIT_TOKENS", cfg.context_crit_tokens if cfg.context_crit_tokens is not None else scaled_crit)
    if crit_tokens < warn_tokens:
        crit_tokens = warn_tokens
    warn_bytes = _env_int("AGY_CONTEXT_WARN_KB", DEFAULT_WARN_KB) * 1024
    crit_bytes = max(warn_bytes, _env_int("AGY_CONTEXT_CRIT_KB", DEFAULT_CRIT_KB) * 1024)
    warn_lines = _env_int("AGY_CONTEXT_WARN_LINES", DEFAULT_WARN_LINES)
    crit_lines = max(warn_lines, _env_int("AGY_CONTEXT_CRIT_LINES", DEFAULT_CRIT_LINES))

    bucket: str | None = None
    using_real_tokens = latest_tokens is not None
    if using_real_tokens:
        if latest_tokens >= crit_tokens:
            bucket = "critical"
        elif latest_tokens >= warn_tokens:
            bucket = "warn"
    else:
        if size_bytes >= crit_bytes or line_count >= crit_lines:
            bucket = "critical"
        elif size_bytes >= warn_bytes or line_count >= warn_lines:
            bucket = "warn"

    raw_entry = state.get(conv_id)
    if isinstance(raw_entry, dict):
        last_bucket = raw_entry.get("bucket")
        last_compact = int(raw_entry.get("compact") or 0)
    else:
        last_bucket = raw_entry
        last_compact = 0

    if bucket is None:
        if raw_entry is not None and (compact_count != last_compact or using_real_tokens):
            state.pop(conv_id, None)
            dirty_state = True
        if dirty_state:
            _save_state(spath, state)
        emit({})
        return 0

    if compact_count == last_compact and (
        last_bucket == bucket or (last_bucket == "critical" and bucket == "warn")
    ):
        if dirty_state:
            _save_state(spath, state)
        emit({})
        return 0

    state[conv_id] = {"bucket": bucket, "compact": compact_count}
    _save_state(spath, state)

    lang = cfg.language
    sep = "，" if lang in ("zh-HK", "zh-TW", "zh-CN", "ja") else ", "
    if using_real_tokens and latest_tokens is not None:
        tok_k = max(1, round(latest_tokens / 1000))
        win_k = max(1, round(window_tokens / 1000))
        win_pct = min(100, round(latest_tokens * 100 / window_tokens))
        meter_parts = [tr(lang, "meter_of", "{win_pct}% of {win_k}K", win_pct=win_pct, win_k=f"{win_k:,}")]
        if latest_model:
            meter_parts.append(latest_model)
        if latest_cache_pct is not None:
            cache_note = tr(lang, "meter_cache", "Cache hit {cache_pct}%", cache_pct=latest_cache_pct)
            if latest_cache_pct < 50:
                cache_note += tr(lang, "meter_cache_low", " (low — watch prefix churn)")
            meter_parts.append(cache_note)
        metric_str = tr(
            lang,
            "meter_real_fmt",
            "~{tok_k}K tokens ({parts})",
            tok_k=f"{tok_k:,}",
            parts=sep.join(meter_parts),
        )
    else:
        size_kb = max(1, size_bytes // 1024)
        metric_str = tr(lang, "meter_size_fmt", "{size_kb} KB ({line_count} lines)", size_kb=size_kb, line_count=line_count)

    if bucket == "critical":
        sys_msg = tr(
            lang,
            "ctx_crit_sys",
            "[agy-harness Context Rot Critical] Context reached {metric}. Before finishing this turn, persist key decisions, dead ends, and next steps to `progress.md`, and recommend `/compact` or a fresh session to maintain multi-file coding accuracy.",
            metric=metric_str,
        )
        user_md = tr(
            lang,
            "ctx_crit_user",
            "> **[agy-harness Context Warning]** Context reached **{metric}**. Persist handoff notes to `progress.md` and run `/compact` or open a fresh session.",
            metric=metric_str,
        )
    else:
        sys_msg = tr(
            lang,
            "ctx_warn_sys",
            "[agy-harness Context Warning] Context reached {metric}. Save progress and test evidence to `progress.md` before the next phase and consider `/compact`.",
            metric=metric_str,
        )
        user_md = tr(
            lang,
            "ctx_warn_user",
            "> **[agy-harness Context Notice]** Context reached **{metric}**. Consider running `/compact` after completing this milestone.",
            metric=metric_str,
        )

    _emit_system_nudge(sys_msg, user_md)
    return 0


def _main_impl() -> int:
    argv = sys.argv[1:]
    session_start = "--session-start" in argv
    pre_invocation = "--pre-invocation" in argv
    cli_cwd: str | None = None
    if "--cwd" in argv:
        idx = argv.index("--cwd")
        if idx + 1 < len(argv):
            cli_cwd = argv[idx + 1]
    if not session_start and not pre_invocation:
        sys.stderr.write("Usage: session_context.py (--session-start | --pre-invocation) [--cwd DIR]\n")
        return 2

    payload = read_stdin_json()
    if session_start:
        return run_session_start(payload, cli_cwd=cli_cwd)
    return run_pre_invocation(payload)


def main() -> int:
    try:
        return _main_impl()
    except Exception as exc:
        try:
            from harness_stats import record_crash

            record_crash("session_context", exc)
        except Exception:
            pass
        try:
            emit({})
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
