#!/usr/bin/env python3
"""Antigravity-native PreToolUse hook for context-mode v2.5 (macOS + Windows).

Importable via `evaluate_payload(payload)` so `agy-harness/scripts/pre_tool_guard.py`
can invoke these checks in-process (eliminating dual-Python cold-start overhead when
both plugins are installed), while remaining 100% functional standalone.

Fixes & enhancements:
- W4-22: Heredoc headers with trailing redirections (`cat <<'EOF' > notes.md`) keep the
  redirection while stripping the heredoc body (no false deny on `git log` inside heredoc data).
- W4-23 + H7: PowerShell `Get-Content` / `gc` bounded with `-TotalCount` / `-Head` / `-First` /
  `-Tail` / `-Last` (both space and colon syntax, e.g. `-TotalCount 50` and `-TotalCount:50`) allowed.
- Zero-retry `overwrite` for single unbounded `git log` / `docker logs` (non-`-f`) / `tree`.
- Strict leading `CTX_HOOK_BYPASS=1`, Office/doc/media window exemptions, Range cap (1,200L).
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

CAT_MAX_BYTES = 32 * 1024
READ_FILE_MAX_BYTES = 64 * 1024
MAX_RANGED_LINES = 1200

MEDIA_AND_WINDOWED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg", ".ico",
    ".pdf", ".docx", ".doc", ".pptx", ".ppt", ".odt", ".odp",
    ".xlsx", ".xls", ".ods",
    ".mp4", ".mov", ".webm", ".mkv", ".mp3", ".wav", ".m4a", ".ogg", ".flac", ".aac", ".opus",
}

BOUNDING_PIPE_RE = re.compile(
    r"\|\s*(?:head|tail|wc|awk|jq|cut|uniq|sort\s+-u|grep\s+-[a-zA-Z]*[cl]|sed\s+-n|python3?\b|node\b|select-object\b|select\b)",
    re.IGNORECASE,
)
STDOUT_REDIR_RE = re.compile(r"(?:^|[^0-9<])>{1,2}\s*[^\s&]")
HEREDOC_START_RE = re.compile(r"(?:^|[\s;|&(])<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1(?=\s*(?:$|[;&|)#><]|2>))")
BYPASS_PREFIX_RE = re.compile(r"^\s*(?:(?:env\s+)?CTX_HOOK_BYPASS=1(?:\s+|$)|\$env:CTX_HOOK_BYPASS=(?:'1'|\"1\"|1)\s*;\s*)")
PS_GC_BOUNDED_RE = re.compile(r"(?:^|\s)-(?:TotalCount|Head|First|Tail|Last)(?:\s+|:)\d+\b", re.IGNORECASE)
PS_GC_VALUE_FLAGS = {"-encoding", "-delimiter", "-readcount", "-totalcount", "-tail", "-head", "-first", "-last"}
_WIN_PATH_PREFIX_RE = re.compile(r"(?:^|[\s\"'=])[A-Za-z]:\\|\\\\")
_ZH_HK_ALIASES = frozenset({"zh-hk", "yue", "cantonese"})


def _is_zh_hk() -> bool:
    env_lang = os.environ.get("AGY_HARNESS_LANG", "").strip().lower().replace("_", "-")
    if env_lang:
        return env_lang in _ZH_HK_ALIASES
    override = os.environ.get("AGY_HARNESS_CONFIG", "").strip()
    cfg_path = Path(override).expanduser() if override else (Path.home() / ".gemini" / "config" / "agy-harness.json")
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            raw = str(data.get("language") or "").strip().lower().replace("_", "-")
            return raw in _ZH_HK_ALIASES
    except (OSError, ValueError):
        pass
    return False


def _msg(en: str, zh_hk: str) -> str:
    return zh_hk if _is_zh_hk() else en


def _strip_quotes(text: str) -> str:
    no_sq = re.sub(r"'[^']*'", "''", text)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', no_sq)


def _split_shell_chains(cmd: str) -> list[str]:
    """Split shell command on unquoted &&, ||, ;, or newline while safely stripping real heredoc bodies."""
    lines = cmd.splitlines()
    kept_lines: list[str] = []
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
                    kept_lines.append(prefix_raw + line[m.end() :])
                    continue
        kept_lines.append(line)
    cleaned = "\n".join(kept_lines)

    segments: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    dq_buf_start = -1
    escape = False
    is_nt = os.name == "nt"
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            ctx_slice = "".join(buf[dq_buf_start:]) if (in_dq and dq_buf_start >= 0) else "".join(buf)
            if is_nt or _WIN_PATH_PREFIX_RE.search(ctx_slice):
                buf.append(ch)
                i += 1
                continue
            buf.append(ch)
            escape = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            dq_buf_start = len(buf) if in_dq else -1
            buf.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq:
            if ch in (";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
            if i + 1 < n and cleaned[i : i + 2] in ("&&", "||"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def read_stdin_json() -> dict[str, Any]:
    if sys.stdin.isatty():
        return {}
    try:
        raw = sys.stdin.read().strip()
        if not raw:
            return {}
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def emit_allow() -> None:
    sys.stdout.write('{"decision":"allow"}\n')
    sys.stdout.flush()


def emit_deny(reason: str) -> None:
    sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def emit_overwrite(arg_key: str, new_cmd: str) -> None:
    sys.stdout.write(json.dumps({"decision": "allow", "overwrite": {arg_key: new_cmd}}, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def extract_tool(payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else payload.get("tool_call")
    if isinstance(tc, dict):
        name = str(tc.get("name") or "").strip().lower()
        args = tc.get("args")
        return name, args if isinstance(args, dict) else {}
    name = str(payload.get("tool_name") or payload.get("toolName") or "").strip().lower()
    args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else payload.get("args")
    return name, args if isinstance(args, dict) else {}


def _is_segment_bounded(seg: str) -> bool:
    surface = _strip_quotes(seg)
    return bool(BOUNDING_PIPE_RE.search(surface) or STDOUT_REDIR_RE.search(surface))


def _resolve_path(raw: str, cwd: str | None) -> Path | None:
    if not raw:
        return None
    p = Path(os.path.expanduser(raw))
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    return p


def _split_args(text: str) -> list[str]:
    use_posix = os.name != "nt" and not re.search(r"[A-Za-z]:\\", text)
    tokens = shlex.split(text, posix=use_posix)
    return [t.strip("\"'") if not use_posix else t for t in tokens]


def _has_existing_file_arg(seg: str, effective_cwd: str | None, *, is_search_cmd: bool = False) -> bool:
    """Return True if command targets explicit existing file(s) rather than a whole repo/directory."""
    try:
        tokens = _split_args(seg)
    except ValueError:
        return False
    positionals: list[str] = []
    has_explicit_pattern = False
    skip_next = False
    for tok in tokens[1:]:
        if skip_next:
            skip_next = False
            continue
        if tok == "--":
            continue
        if tok in ("-e", "--regexp", "-f", "--file"):
            has_explicit_pattern = True
            skip_next = True
            continue
        if tok in ("-C", "-A", "-B", "-g", "-t", "-T", "-m", "--glob", "--type", "--max-count", "--max-depth"):
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        positionals.append(tok)
    if is_search_cmd and not has_explicit_pattern:
        candidates = positionals[1:]
    elif not is_search_cmd and positionals and positionals[0] == "diff":
        candidates = positionals[1:]
    else:
        candidates = positionals
    if not candidates:
        return False
    found_file = False
    for raw in candidates:
        p = _resolve_path(raw, effective_cwd)
        if p is None:
            continue
        try:
            if p.is_dir():
                return False
            if p.is_file():
                found_file = True
        except OSError:
            continue
    return found_file


def _check_single_segment(seg: str, effective_cwd: str | None) -> str | None:
    if not seg or _is_segment_bounded(seg):
        return None

    # 1. Unbounded git log
    if re.search(r"^(?:env\s+\S+=\S+\s+)*git(?:\s+-C\s+(?:\"[^\"]+\"|'[^']+'|\S+))?\s+log\b", seg):
        if not re.search(r"(?:^|\s)(?:-\d+|-n\s*\d+|--max-count(?:=|\s)\d+|--stat|--shortstat|--name-only)", seg):
            return _msg(
                "[context-mode throttle] Unbounded `git log` may flood L1 context. "
                "Use `ctx_execute` to filter/summarize, or bound with `-n 30 --oneline` / `--stat` "
                "(prefix `CTX_HOOK_BYPASS=1`, or PowerShell `$env:CTX_HOOK_BYPASS='1'`, if full output is required).",
                "[context-mode 輸出截流] 偵測到無上限 `git log`，直接跑會塞爆 L1 上下文。"
                "請改用 `ctx_execute` 過濾摘要，或加 `-n 30 --oneline` / `--stat` 截流後再執行"
                "（確需全量可於指令開頭加 `CTX_HOOK_BYPASS=1`，PowerShell 用 `$env:CTX_HOOK_BYPASS='1'`）。",
            )

    # 2. Unbounded git diff
    if re.search(r"^(?:env\s+\S+=\S+\s+)*git(?:\s+-C\s+(?:\"[^\"]+\"|'[^']+'|\S+))?\s+diff\b", seg):
        if not re.search(r"(?:^|\s)(?:--stat|--shortstat|--numstat|--name-only|--name-status|--summary|--\s+\S)", seg):
            if not _has_existing_file_arg(seg, effective_cwd, is_search_cmd=False):
                return _msg(
                    "[context-mode throttle] Unbounded `git diff` may emit massive output. "
                    "Add `--stat` first or filter via `ctx_execute` "
                    "(prefix `CTX_HOOK_BYPASS=1`, or PowerShell `$env:CTX_HOOK_BYPASS='1'`, if full diff is required).",
                    "[context-mode 輸出截流] 偵測到無上限 `git diff`，直接跑容易爆出幾萬字 Diff。"
                    "請先加 `--stat` 睇改動範圍，或用 `ctx_execute` 過濾摘要（確需全量可於指令開頭加 `CTX_HOOK_BYPASS=1`，PowerShell 用 `$env:CTX_HOOK_BYPASS='1'`）。",
                )

    # 3. Unbounded or streaming docker logs (check -f/--follow ONLY after `logs`)
    m_dlog_chk = re.match(r"^docker(?:\s+compose(?:\s+-f\s+\S+)*)?\s+logs\b(.*)$", seg)
    if m_dlog_chk:
        after_logs = m_dlog_chk.group(1)
        if re.search(r"(?:^|\s)(?:-f\b|--follow\b)", after_logs):
            return _msg(
                "[context-mode throttle] `docker logs -f/--follow` streams indefinitely and hangs the command. "
                "Remove `-f` and use `--tail 100`.",
                "[context-mode 輸出截流] 偵測到 `docker logs -f/--follow` 持續串流，會令指令永久掛起。"
                "請移除 `-f` 並改用 `--tail 100`。",
            )
        if not re.search(r"(?:^|\s)(?:--tail(?:=|\s)\d+|-n\s*\d+)", after_logs):
            return _msg(
                "[context-mode throttle] Unbounded `docker logs` may emit massive old logs. "
                "Add `--tail 100` or filter via `ctx_execute` "
                "(prefix `CTX_HOOK_BYPASS=1`, or PowerShell `$env:CTX_HOOK_BYPASS='1'`, if full logs are required).",
                "[context-mode 輸出截流] 偵測到無上限 `docker logs`，容易吐出海量舊日誌。"
                "請加 `--tail 100` 或改用 `ctx_execute` 摘要過濾（確需全量可於指令開頭加 `CTX_HOOK_BYPASS=1`，PowerShell 用 `$env:CTX_HOOK_BYPASS='1'`）。",
            )

    # 4. Unbounded find
    if re.search(r"^find\s+", seg):
        if not re.search(r"(?:^|\s)(?:-maxdepth\s+[1-4]\b|-quit\b)", seg):
            return _msg(
                "[context-mode throttle] Unbounded recursive `find`. "
                "Add `-maxdepth 3` / `| head -n 50` or filter via `ctx_execute` "
                "(prefix `CTX_HOOK_BYPASS=1`, or PowerShell `$env:CTX_HOOK_BYPASS='1'`, if full output is required).",
                "[context-mode 輸出截流] 偵測到無上限 `find` 遞迴掃描。"
                "請加 `-maxdepth 3` / `| head -n 50`，或改用 `ctx_execute` 過濾（確需全量可於指令開頭加 `CTX_HOOK_BYPASS=1`，PowerShell 用 `$env:CTX_HOOK_BYPASS='1'`）。",
            )

    # 5. Unbounded recursive grep / rg
    if re.search(r"^(?:grep\s+(?:[^\n]*\s)?-[a-zA-Z]*[rR][a-zA-Z]*\b|rg\s+)", seg):
        if not re.search(
            r"(?:^|\s)(?:-[a-zA-Z]*[cl]\b|--files\b|--files-with-matches\b|--count\b|-m\s*\d+|--max-count(?:=|\s)\d+|--max-depth(?:=|\s)[1-4]\b)",
            seg,
        ):
            if not _has_existing_file_arg(seg, effective_cwd, is_search_cmd=True):
                return _msg(
                    "[context-mode throttle] Unbounded recursive search (`grep -r` / `rg`). "
                    "Add `| head -n 50` / `-l` / `-c` / `--max-depth 2` or filter via `ctx_execute` "
                    "(prefix `CTX_HOOK_BYPASS=1`, or PowerShell `$env:CTX_HOOK_BYPASS='1'`, if full output is required).",
                    "[context-mode 輸出截流] 偵測到無上限遞迴搜尋（`grep -r` / `rg`）。"
                    "請加 `| head -n 50` / `-l` / `-c` / `--max-depth 2`，或改用 `ctx_execute` 過濾（確需全量可於指令開頭加 `CTX_HOOK_BYPASS=1`，PowerShell 用 `$env:CTX_HOOK_BYPASS='1'`）。",
                )

    # 6. Unbounded ls -R / tree
    if re.search(r"^(?:ls\s+(?:[^\n]*\s)?-[a-zA-Z]*R[a-zA-Z]*\b|tree(?:\s|$))", seg):
        if not re.search(r"(?:^|\s)-L\s+[1-4]\b", seg):
            return _msg(
                "[context-mode throttle] Unbounded directory tree (`tree` / `ls -R`). "
                "Add `-L 3` / `| head -n 60` (Windows `| Select-Object -First 60`) or filter via `ctx_execute`.",
                "[context-mode 輸出截流] 偵測到無上限目錄樹（`tree` / `ls -R`）。"
                "請加 `-L 3` / `| head -n 60`（Windows 可用 `| Select-Object -First 60`），或改用 `ctx_execute` 過濾。",
            )

    # 7. Unpiped cat / PowerShell Get-Content / gc / type >32KB (honoring -TotalCount/-Head/-First/-Tail/-Last)
    m_cat = re.match(r"^\s*(cat|get-content|gc|type)\s+(.+?)\s*$", seg, re.IGNORECASE)
    if m_cat and "|" not in _strip_quotes(seg):
        cmd_word = m_cat.group(1).lower()
        if cmd_word in ("get-content", "gc") and PS_GC_BOUNDED_RE.search(seg):
            return None
        try:
            parts = _split_args(m_cat.group(2))
        except ValueError:
            parts = []
        file_args: list[str] = []
        skip_next = False
        for tok in parts:
            if skip_next:
                skip_next = False
                continue
            if cmd_word in ("get-content", "gc") and tok.lower() in PS_GC_VALUE_FLAGS:
                skip_next = True
                continue
            if tok.startswith("-"):
                continue
            file_args.append(tok)
        for farg in file_args:
            p = _resolve_path(farg, effective_cwd)
            if not p:
                continue
            try:
                if not p.is_file():
                    continue
                sz = p.stat().st_size
            except OSError:
                continue
            if sz > CAT_MAX_BYTES:
                kb = sz / 1024
                return _msg(
                    f"[context-mode throttle] Target file `{p.name}` is {kb:.1f} KB (>32 KB). "
                    "Use `ctx_index(path=...)` + `ctx_search`, `ctx_execute(file=...)`, or `head`/`tail`/`-TotalCount` to read a bounded slice.",
                    f"[context-mode 輸出截流] 讀取目標檔 `{p.name}` 達 {kb:.1f} KB（>32 KB），"
                    "請改用 `ctx_index(path=...)` + `ctx_search`、`ctx_execute(file=...)` 或 `head`/`tail`/`-TotalCount` 分段讀取。",
                )

    return None


def _try_safe_overwrite(seg: str) -> str | None:
    """Zero-retry overwrite for single unbounded commands with safe native limit flags."""
    if not seg or _is_segment_bounded(seg) or "|" in _strip_quotes(seg):
        return None

    m_glog = re.match(
        r"^(?P<prefix>(?:env\s+\S+=\S+\s+)*git(?:\s+-C\s+(?:\"[^\"]+\"|'[^']+'|\S+))?\s+log\b)(?P<rest>.*)$",
        seg,
    )
    if m_glog and not re.search(
        r"(?:^|\s)(?:-\d+|-n\s*\d+|--max-count(?:=|\s)\d+|--stat|--shortstat|--name-only)", seg
    ):
        rest = m_glog.group("rest")
        has_format = bool(re.search(r"(?:^|\s)(?:--pretty|--format|-p\b|--patch\b|--oneline\b)", rest))
        flags = "-n 30" if has_format else "-n 30 --oneline"
        return f"{m_glog.group('prefix')} {flags}{rest}"

    m_dlog = re.match(r"^(?P<prefix>docker(?:\s+compose(?:\s+-f\s+\S+)*)?\s+logs\b)(?P<rest>.*)$", seg)
    if m_dlog:
        rest = m_dlog.group("rest")
        if not re.search(r"(?:^|\s)(?:--tail(?:=|\s)\d+|-n\s*\d+|-f\b|--follow\b)", rest):
            return f"{m_dlog.group('prefix')} --tail 100{rest}"

    m_tree = re.match(r"^(?P<prefix>tree\b)(?P<rest>.*)$", seg)
    if (
        m_tree
        and os.name != "nt"
        and not re.search(r"(?:^|\s)/[fFaA](?:\s|$)", seg)
        and not re.search(r"(?:^|\s)-L\b", seg)
    ):
        return f"{m_tree.group('prefix')} -L 3{m_tree.group('rest')}"

    return None


def check_run_command(cmd: str, cwd: str | None) -> tuple[str | None, str | None]:
    stripped = cmd.strip()
    if not stripped or BYPASS_PREFIX_RE.match(stripped):
        return None, None

    segments = _split_shell_chains(stripped)
    if len(segments) == 1:
        rewritten = _try_safe_overwrite(segments[0])
        if rewritten:
            return None, rewritten

    effective_cwd = cwd
    for seg in segments:
        m_cd = re.match(r"^cd\s+(.+?)\s*$", seg)
        if m_cd:
            try:
                cd_parts = _split_args(m_cd.group(1))
                if cd_parts:
                    target = _resolve_path(cd_parts[0], effective_cwd)
                    if target and target.is_dir():
                        effective_cwd = str(target)
            except (ValueError, OSError):
                pass
            continue
        reason = _check_single_segment(seg, effective_cwd)
        if reason:
            return reason, None
    return None, None


def check_read_file(args: dict[str, Any], cwd: str | None) -> str | None:
    if any(args.get(k) is not None for k in ("SpreadsheetOptions", "DocumentOptions", "AudioOptions", "VideoOptions", "ByteOffset")):
        return None

    start = args.get("StartLine")
    end = args.get("EndLine")
    has_bounded_range = False
    if start is not None or end is not None:
        try:
            s_i = int(start) if start is not None else 1
            e_i = int(end) if end is not None else None
            if e_i is not None and 0 <= (e_i - s_i) <= MAX_RANGED_LINES:
                has_bounded_range = True
            elif start is not None and end is None and s_i > 1:
                has_bounded_range = True
        except (TypeError, ValueError):
            has_bounded_range = False
    if has_bounded_range:
        return None

    raw_path = (
        args.get("Path") or args.get("path") or args.get("TargetFile")
        or args.get("targetFile") or args.get("AbsolutePath") or args.get("file_path") or args.get("filename")
    )
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None
    p = _resolve_path(raw_path.strip(), cwd)
    if not p:
        return None
    try:
        if not p.is_file():
            return None
        if p.suffix.lower() in MEDIA_AND_WINDOWED_EXTENSIONS:
            return None
        sz = p.stat().st_size
    except OSError:
        return None
    if sz > READ_FILE_MAX_BYTES:
        kb = sz / 1024
        return _msg(
            f"[context-mode large-file guard] `{p.name}` is {kb:.1f} KB (>64 KB) without a bounded line range (<={MAX_RANGED_LINES} lines). "
            "Use `ctx_index(path=...)` + `ctx_search`, `ctx_execute(file=...)`, or specify `StartLine`/`EndLine` to avoid flooding L1 context.",
            f"[context-mode 大檔保護] `{p.name}` 達 {kb:.1f} KB（>64 KB）且未指定合理行號範圍（<={MAX_RANGED_LINES} 行）。"
            "請改用 `ctx_index(path=...)` + `ctx_search` 或 `ctx_execute(file=...)` 精準查詢，"
            "或指定 `StartLine`/`EndLine` 分段讀取，避免一次吞爆 L1 上下文。",
        )
    return None


def _safe_is_dir(path_str: str) -> bool:
    try:
        return Path(path_str).is_dir()
    except OSError:
        return False


def _resolve_cwd(payload: dict[str, Any]) -> str | None:
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip() and _safe_is_dir(cwd):
        return cwd
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for entry in ws_paths:
            if isinstance(entry, str) and entry.strip() and _safe_is_dir(entry):
                return entry
    return None


def evaluate_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Pure PreToolUse evaluation (safe for in-process delegation from pre_tool_guard.py)."""
    if not isinstance(payload, dict) or not payload:
        return {"decision": "allow"}
    tool_name, args = extract_tool(payload)
    cwd = _resolve_cwd(payload)

    reason: str | None = None
    overwrite_pair: tuple[str, str] | None = None
    if tool_name == "run_command":
        cmd_key = next(
            (k for k in ("CommandLine", "commandLine", "command", "cmd") if isinstance(args.get(k), str) and args.get(k).strip()),
            "CommandLine",
        )
        cmd = args.get(cmd_key) or ""
        if isinstance(cmd, str):
            reason, rewritten = check_run_command(cmd, cwd)
            if rewritten:
                overwrite_pair = (cmd_key, rewritten)
    elif tool_name in ("read_file", "view_file"):
        reason = check_read_file(args, cwd)

    if overwrite_pair:
        return {"decision": "allow", "overwrite": {overwrite_pair[0]: overwrite_pair[1]}}
    if reason:
        return {"decision": "deny", "reason": reason}
    return {"decision": "allow"}


def main() -> int:
    for _stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        if os.environ.get("AGY_CTX_HOOK_DELEGATED") == "1":
            emit_allow()
            return 0
        result = evaluate_payload(read_stdin_json())
        sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    except OSError:
        emit_allow()
    except Exception:
        emit_allow()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
