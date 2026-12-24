#!/usr/bin/env python3
"""Telemetry-driven self-improvement auditor for agy-harness v2.0.0.

Scans Antigravity `transcript.jsonl` logs across conversations to detect:
1. Tool error & retry-loop hotspots (where the agent repeatedly failed)
2. Context-hog tool outputs (>= 12 KB or truncated outputs bypassing context-mode)
3. User correction / pushback signals
4. Token & prompt-cache efficiency metrics
5. Concrete immunity proposals (Hooks, Tests, Skills, context-mode routing)

Python 3.9+ standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
CORRECTION_RE = re.compile(
    r"(?:錯咗|唔係咁|唔\s*work|唔得|搵唔到|仲未|點解仲|搞錯|還原|回滾"
    r"|\b(?:wrong|still\s+broken|that'?s\s+broken|is\s+broken|still\s+fail(?:ing|s)?|doesn'?t\s+work|not\s+working|revert|undo|rollback|can'?t\s+see|cant\s+see)\b)",
    re.IGNORECASE,
)
ERROR_CONTENT_RE = re.compile(
    r"(?:^Command exited with code [1-9]\d*|^Encountered error in tool execution)",
    re.IGNORECASE | re.MULTILINE,
)
SECRET_REDACT_RE = re.compile(
    r"(?:gh[pousr]_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})"
)

HOG_CHAR_THRESHOLD = 12_000


def redact(text: str) -> str:
    return SECRET_REDACT_RE.sub("[REDACTED]", text)


def probe_brain_dir(brain_dir: Path) -> tuple[bool, str | None]:
    """Explicitly test read access to brain_dir so sandbox PermissionError never masquerades as '0 issues'."""
    try:
        if not brain_dir.exists():
            return False, f"遙測目錄唔存在：{brain_dir}"
        if not brain_dir.is_dir():
            return False, f"遙測路徑唔係目錄：{brain_dir}"
        with os.scandir(brain_dir) as entries:
            next(entries, None)
        return True, None
    except PermissionError as exc:
        return False, f"沙盒無權存取 {brain_dir}（{exc.strerror or 'Permission denied'}），請授權主機執行後重跑"
    except OSError as exc:
        return False, f"讀取 {brain_dir} 失敗（{exc}）"


def discover_transcripts(brain_dir: Path, days: int) -> list[Path]:
    readable, _ = probe_brain_dir(brain_dir)
    if not readable:
        return []
    cutoff = (time.time() - days * 86400) if days > 0 else 0.0
    found: list[tuple[float, Path]] = []
    try:
        candidates = list(brain_dir.glob("*/.system_generated/logs/transcript.jsonl"))
    except OSError:
        return []
    for tpath in candidates:
        try:
            mtime = tpath.stat().st_mtime
        except OSError:
            continue
        if cutoff == 0.0 or mtime >= cutoff:
            found.append((mtime, tpath))
    found.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in found]


def analyze_transcript(path: Path) -> dict[str, Any]:
    conv_id = path.parents[2].name
    total_input = 0
    total_cache_read = 0
    total_output = 0
    planner_turns = 0
    tool_counts: Counter[str] = Counter()
    tool_errors: Counter[str] = Counter()
    error_categories: Counter[str] = Counter()
    context_hogs: list[dict[str, Any]] = []
    user_corrections: list[str] = []

    pending_tools: list[str] = []

    try:
        raw_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return {}

    for line in raw_lines:
        if not line.strip():
            continue
        try:
            step = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(step, dict):
            continue

        stype = str(step.get("type") or "")
        if stype == "USER_INPUT":
            content = str(step.get("content") or "")
            m = USER_REQ_RE.search(content)
            req = (m.group(1) if m else content).strip()
            if req and CORRECTION_RE.search(req):
                snippet = redact(" ".join(req.split())[:140])
                user_corrections.append(snippet)

        elif stype == "PLANNER_RESPONSE":
            planner_turns += 1
            total_input += int(step.get("input_tokens") or 0)
            total_cache_read += int(step.get("cache_read_tokens") or 0)
            total_output += int(step.get("output_tokens") or 0)
            tcalls = step.get("tool_calls") or []
            if isinstance(tcalls, list):
                for tc in tcalls:
                    if isinstance(tc, dict):
                        tname = str(tc.get("name") or "unknown")
                        tool_counts[tname] += 1
                        pending_tools.append(tname)

        elif stype == "GENERIC":
            tool_name = pending_tools.pop(0) if pending_tools else "unknown_tool"
            content = str(step.get("content") or "")
            status = str(step.get("status") or "").upper()
            clen = len(content)

            is_truncated = "truncated due to being too long" in content.lower()
            if clen >= HOG_CHAR_THRESHOLD or is_truncated:
                context_hogs.append(
                    {
                        "conv_id": conv_id[:8],
                        "tool": tool_name,
                        "chars": clen,
                        "truncated": is_truncated,
                    }
                )

            is_read_tool = tool_name in ("read_file", "view_file")
            raw_exit = step.get("exit_code")
            has_exit_code = isinstance(raw_exit, int) and not isinstance(raw_exit, bool)
            if is_read_tool:
                # Never regex-scan file contents read by read_file/view_file; trust structured status only.
                is_error = status == "ERROR"
            elif status == "ERROR":
                is_error = True
            elif has_exit_code:
                # Real AGY GENERIC steps record exit_code (content starts with "Created At: ...").
                is_error = raw_exit != 0
            else:
                is_error = bool(ERROR_CONTENT_RE.search(content))
            if is_error:
                tool_errors[tool_name] += 1
                low = content.lower()
                if (
                    "operation not permitted" in low
                    or "permissionerror" in low
                    or "there were sandbox errors" in low
                    or "sandbox error" in low
                ):
                    error_categories["sandbox_permission"] += 1
                elif "does not exist" in low or "no such file" in low:
                    error_categories["missing_path"] += 1
                elif "target" in low and tool_name == "edit_file":
                    error_categories["edit_target_mismatch"] += 1
                elif "command exited with code" in low:
                    error_categories["command_nonzero_exit"] += 1
                else:
                    error_categories["other_tool_error"] += 1

    retry_loops = [
        {"conv_id": conv_id[:8], "tool": t, "errors": cnt}
        for t, cnt in tool_errors.items()
        if cnt >= 3
    ]

    return {
        "conv_id": conv_id,
        "planner_turns": planner_turns,
        "input_tokens": total_input,
        "cache_read_tokens": total_cache_read,
        "output_tokens": total_output,
        "tool_counts": tool_counts,
        "tool_errors": tool_errors,
        "error_categories": error_categories,
        "retry_loops": retry_loops,
        "context_hogs": context_hogs,
        "user_corrections": user_corrections,
    }


def aggregate_reports(
    transcripts: list[Path],
    brain_dir_readable: bool = True,
    access_warning: str | None = None,
) -> dict[str, Any]:
    total_input = 0
    total_cache_read = 0
    total_output = 0
    total_turns = 0
    tool_counts: Counter[str] = Counter()
    tool_errors: Counter[str] = Counter()
    error_categories: Counter[str] = Counter()
    retry_loops: list[dict[str, Any]] = []
    context_hogs: list[dict[str, Any]] = []
    user_corrections: list[dict[str, str]] = []
    analyzed_convs = 0

    for path in transcripts:
        res = analyze_transcript(path)
        if not res or res["planner_turns"] == 0:
            continue
        analyzed_convs += 1
        total_turns += res["planner_turns"]
        total_input += res["input_tokens"]
        total_cache_read += res["cache_read_tokens"]
        total_output += res["output_tokens"]
        tool_counts.update(res["tool_counts"])
        tool_errors.update(res["tool_errors"])
        error_categories.update(res["error_categories"])
        retry_loops.extend(res["retry_loops"])
        context_hogs.extend(res["context_hogs"])
        for corr in res["user_corrections"]:
            user_corrections.append({"conv_id": res["conv_id"][:8], "snippet": corr})

    context_hogs.sort(key=lambda h: h["chars"], reverse=True)
    retry_loops.sort(key=lambda r: r["errors"], reverse=True)

    cache_denom = total_input + total_cache_read
    cache_hit_pct = round((total_cache_read / cache_denom) * 100.0, 1) if cache_denom > 0 else 0.0

    # Derive concrete immunity proposals from actual telemetry
    proposals: list[str] = []
    if not brain_dir_readable:
        proposals.append(
            f"**[WARN] 遙測目錄無法讀取**：{access_warning or '權限不足'} — 本次 0 對話並唔代表健康良好，請於主機權限重跑以取得真實遙測數據。"
        )
    non_ctx_hogs = [h for h in context_hogs if not h["tool"].startswith("ctx_")]
    if non_ctx_hogs:
        top_hog_tools = Counter(h["tool"] for h in non_ctx_hogs).most_common(2)
        names = ", ".join(f"`{t}` ({c}次)" for t, c in top_hog_tools)
        proposals.append(
            f"**Context-Mode 路由強化**：偵測到 {len(non_ctx_hogs)} 次超大工具輸出（≥12KB 或被截斷，主力：{names}），"
            "建議長輸出指令與大檔分析優先經 `ctx_execute`／`ctx_index` 過濾以壓低 L1 Token。"
        )
    if error_categories["sandbox_permission"] >= 2:
        proposals.append(
            f"**沙盒邊界優化**：偵測到 {error_categories['sandbox_permission']} 次沙盒權限失敗（`Operation not permitted`），"
            "涉及 `~/.gemini/config/` 讀寫建議優先用原生 `read_file`/`write_file`，需要執行外掛同步再明確申請主機執行。"
        )
    if error_categories["edit_target_mismatch"] >= 2:
        proposals.append(
            f"**編輯前必讀行號**：偵測到 {error_categories['edit_target_mismatch']} 次 `edit_file` 目標不匹配，"
            "對大檔做多處編輯前先用 `read_file` 核對精確區塊。"
        )
    if retry_loops:
        top_loop = retry_loops[0]
        proposals.append(
            f"**Eliminate retry loop**: conversation `{top_loop['conv_id']}` failed {top_loop['errors']}x consecutively on `{top_loop['tool']}`. "
            "Record the root cause in a proposal and add a regression test or knowledge entry (`plugins/agy-harness/knowledge/`)."
        )
    if cache_denom > 0 and cache_hit_pct < 70.0:
        proposals.append(
            f"**Prompt Cache 命中率偏低（{cache_hit_pct}%）**：檢查有冇頻繁開關外掛或過長對話引致快取失效，並保持 `minimal` profile。"
        )
    if not proposals:
        proposals.append("本週期未發現顯著重複摩擦點，現有 Harness 防線與 Token 衛生健康良好。")

    return {
        "brain_dir_readable": brain_dir_readable,
        "access_warning": access_warning,
        "conversations_analyzed": analyzed_convs,
        "planner_turns": total_turns,
        "input_tokens": total_input,
        "cache_read_tokens": total_cache_read,
        "output_tokens": total_output,
        "cache_hit_pct": cache_hit_pct,
        "top_tools": tool_counts.most_common(8),
        "top_tool_errors": tool_errors.most_common(6),
        "error_categories": dict(error_categories),
        "retry_loops": retry_loops[:10],
        "context_hogs_count": len(context_hogs),
        "top_context_hogs": context_hogs[:8],
        "user_corrections_count": len(user_corrections),
        "user_corrections_sample": user_corrections[:8],
        "immunity_proposals": proposals,
    }


def render_markdown(report: dict[str, Any], days: int) -> str:
    window = f"最近 {days} 日" if days > 0 else "全部紀錄"
    lines = [
        f"# Telemetry 遙測捉鬼與自動免疫報告（{window}）",
        "",
    ]
    if not report.get("brain_dir_readable", True):
        lines.extend(
            [
                f"> ⚠️ **[WARN]** {report.get('access_warning') or '遙測目錄無法讀取'}（以下 0 對話數據並非健康證明，請於主機權限重跑）",
                "",
            ]
        )
    lines.extend(
        [
            "## 1. 總覽指標",
            f"- 分析對話數：**{report['conversations_analyzed']}**（模型回合：**{report['planner_turns']}**）",
            f"- Token 消耗：新輸入 `{report['input_tokens']:,}` ｜ Cache 讀取 `{report['cache_read_tokens']:,}`（命中率 **{report['cache_hit_pct']}%**）｜ 輸出 `{report['output_tokens']:,}`",
            f"- 偵測異常：重試循環（≥3次錯）**{len(report['retry_loops'])}** 個 ｜ 超大輸出黑洞（≥12KB/截斷）**{report['context_hogs_count']}** 次 ｜ 用戶糾正訊號 **{report['user_corrections_count']}** 次",
            "",
            "## 2. 工具報錯熱點",
        ]
    )
    if report["top_tool_errors"]:
        for tool, cnt in report["top_tool_errors"]:
            lines.append(f"- `{tool}`：{cnt} 次錯誤")
    else:
        lines.append("- 無明顯工具報錯。")

    lines.append("")
    lines.append("## 3. 最大輸出／Token 黑洞（Top Context Hogs）")
    if report["top_context_hogs"]:
        for hog in report["top_context_hogs"][:5]:
            trunc = "（已截斷）" if hog["truncated"] else ""
            lines.append(f"- 對話 `{hog['conv_id']}` → `{hog['tool']}`：{hog['chars']:,} chars{trunc}")
    else:
        lines.append("- 零超大輸出黑洞。")

    lines.append("")
    lines.append("## 4. 用戶糾正／摩擦訊號（抽樣）")
    if report["user_corrections_sample"]:
        for item in report["user_corrections_sample"][:5]:
            lines.append(f"- `{item['conv_id']}`：{item['snippet']}")
    else:
        lines.append("- 本週期無明顯糾正訊號。")

    lines.append("")
    lines.append("## 5. 自動免疫改進提案（由人類審閱後寫入 Hook / Test / 知識庫）")
    for prop in report["immunity_proposals"]:
        lines.append(f"- {prop}")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze Antigravity transcripts for failure loops & token hogs.")
    parser.add_argument(
        "--brain-dir",
        default=str(Path.home() / ".gemini" / "antigravity" / "brain"),
        help="Path to Antigravity brain directory.",
    )
    parser.add_argument("--days", type=int, default=7, help="Lookback window in days (0 = all).")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    parser.add_argument("--out", help="Optional path to write the report.")
    args = parser.parse_args()

    brain_path = Path(args.brain_dir)
    readable, access_warning = probe_brain_dir(brain_path)
    transcripts = discover_transcripts(brain_path, days=args.days) if readable else []
    report = aggregate_reports(transcripts, brain_dir_readable=readable, access_warning=access_warning)

    output = json.dumps(report, ensure_ascii=False, indent=2) + "\n" if args.json else render_markdown(report, args.days)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
