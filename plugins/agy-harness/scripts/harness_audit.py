#!/usr/bin/env python3
"""Unhobbling Prompt-Debt & Harness Auditor for agy-harness v3.0.

Inspired by Anthropic Engineering "Unhobbling Agent Harnesses" (2026-12) and
Google Developers Blog "The Anatomy of Harness Engineering" (2026-09).

Audits any workspace + global agy-harness rules, hooks, and skills for:
1. Always-on rule bloat (line/byte budgets, estimated tokens/turn)
2. Legacy prompt debt ("think step by step", "take a deep breath", ALL-CAPS spam,
   redundant forced-review rituals)
3. Hook safety & cross-platform integrity (timeout bounds, valid lifecycle keys,
   platform-specific hardcoded paths)
4. Duplicate guidelines across global and workspace AGENTS.md / CLAUDE.md

Python 3.9+ stdlib only. Zero network / config.json access.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

PLUGIN_ROOT = Path(__file__).resolve().parents[1]

PROMPT_DEBT_PATTERNS: list[tuple[re.Pattern[str], str, int]] = [
    (re.compile(r"\bthink step by step\b", re.IGNORECASE), "過時 CoT 微管理（think step by step）", 8),
    (re.compile(r"\btake a deep breath\b", re.IGNORECASE), "過時安撫咒語（take a deep breath）", 8),
    (re.compile(r"\bdouble[- ]?check every(?:thing| single)\b", re.IGNORECASE), "冗餘強制覆核（增加延遲與 token）", 6),
    (re.compile(r"\b(?:never ever|absolutely always)\b", re.IGNORECASE), "重複強度修飾（可改寫為精準規則或 Hook）", 4),
    (re.compile(r"\b(?:CRITICAL|IMPORTANT|MUST|NEVER|ALWAYS)\b"), "大寫強度詞（ALL-CAPS）", 2),
]

MAC_ONLY_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9_.-]+|/opt/homebrew/|\brsync\s+-a)")
VALID_HOOK_EVENTS = {"SessionStart", "PreInvocation", "PreToolUse", "PostToolUse", "Stop", "enabled"}


def audit_rule_file(path: Path, label: str, is_windows: bool) -> tuple[list[dict[str, Any]], int, int]:
    findings: list[dict[str, Any]] = []
    if not path.is_file():
        return findings, 0, 0
    text = path.read_text(encoding="utf-8", errors="ignore")
    byte_len = len(text.encode("utf-8"))
    lines = text.splitlines()
    line_cnt = len(lines)

    if line_cnt > 120 or byte_len > 8000:
        findings.append(
            {
                "severity": "warn",
                "target": label,
                "message": f"常駐規則偏肥：{line_cnt} 行 / {byte_len:,} B（建議 <120 行、<=8 KB，善用 conditional rules / skills 按需載入）",
                "penalty": 15,
            }
        )
    elif line_cnt > 60:
        findings.append(
            {
                "severity": "info",
                "target": label,
                "message": f"常駐規則中度偏長：{line_cnt} 行 / {byte_len:,} B（可評估移走低頻條文以符合 Unhobbling）",
                "penalty": 5,
            }
        )

    caps_hits = 0
    for pat, desc, pen in PROMPT_DEBT_PATTERNS:
        hits = pat.findall(text)
        if not hits:
            continue
        if "ALL-CAPS" in desc:
            caps_hits = len(hits)
            if caps_hits >= 5:
                findings.append(
                    {
                        "severity": "warn",
                        "target": label,
                        "message": f"{desc} 出現 {caps_hits} 次（過度強調易失衡，建議轉交確定性 Hooks）",
                        "penalty": min(12, caps_hits),
                    }
                )
        else:
            findings.append(
                {
                    "severity": "warn",
                    "target": label,
                    "message": f"{desc}（{len(hits)} 次）",
                    "penalty": min(12, pen * len(hits)),
                }
            )

    if is_windows and MAC_ONLY_PATH_RE.search(text):
        # Ignore docs mentioning macOS sync explicitly in README; flag only operational rules.
        if path.name != "README.md":
            findings.append(
                {
                    "severity": "info",
                    "target": label,
                    "message": "偵測到 macOS 專屬路徑／`rsync` 引用（留意 Windows 雙平台兼容性）",
                    "penalty": 2,
                }
            )
    return findings, line_cnt, byte_len


def audit_hooks_json(path: Path, label: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not path.is_file():
        return findings
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [{"severity": "fail", "target": label, "message": f"JSON 解析失敗：{exc}", "penalty": 30}]
    if not isinstance(data, dict):
        return [{"severity": "fail", "target": label, "message": "頂層必須為 JSON Object", "penalty": 30}]

    for group, body in data.items():
        if not isinstance(body, dict):
            continue
        for key, val in body.items():
            if key not in VALID_HOOK_EVENTS:
                findings.append(
                    {
                        "severity": "fail",
                        "target": f"{label}:{group}",
                        "message": f"非法 Hook 生命週期鍵 `{key}`（會令 protojson fail-open）",
                        "penalty": 25,
                    }
                )
            elif key in ("SessionStart", "PreInvocation", "Stop") and isinstance(val, list):
                for entry in val:
                    if isinstance(entry, dict) and not entry.get("timeout"):
                        findings.append(
                            {
                                "severity": "warn",
                                "target": f"{label}:{group}.{key}",
                                "message": "缺少 timeout 上限，風險為卡死對話回合",
                                "penalty": 8,
                            }
                        )
    return findings


def run_audit(workspace: Path) -> dict[str, Any]:
    is_windows = os.name == "nt"
    findings: list[dict[str, Any]] = []
    always_on_bytes = 0
    always_on_lines = 0

    candidates: list[tuple[Path, str]] = [
        (PLUGIN_ROOT / "rules" / "AGENTS.md", "global:agy-harness/rules/AGENTS.md"),
        (workspace / "AGENTS.md", "workspace:AGENTS.md"),
        (workspace / "CLAUDE.md", "workspace:CLAUDE.md"),
    ]
    seen: set[Path] = set()
    for p, label in candidates:
        if not p.is_file():
            continue
        rp = p.resolve()
        if rp in seen:
            continue
        seen.add(rp)
        f, lines, nbytes = audit_rule_file(p, label, is_windows)
        findings.extend(f)
        always_on_lines += lines
        always_on_bytes += nbytes

    for hp, hlabel in (
        (PLUGIN_ROOT / "hooks.json", "global:agy-harness/hooks.json"),
        (workspace / ".agents" / "hooks.json", "workspace:.agents/hooks.json"),
    ):
        findings.extend(audit_hooks_json(hp, hlabel))

    # Deduplication check between global & workspace AGENTS.md
    g_agents = PLUGIN_ROOT / "rules" / "AGENTS.md"
    w_agents = workspace / "AGENTS.md"
    if g_agents.is_file() and w_agents.is_file() and g_agents.resolve() != w_agents.resolve():
        g_lines = {ln.strip() for ln in g_agents.read_text(encoding="utf-8", errors="ignore").splitlines() if len(ln.strip()) >= 28}
        w_lines = {ln.strip() for ln in w_agents.read_text(encoding="utf-8", errors="ignore").splitlines() if len(ln.strip()) >= 28}
        dupes = g_lines & w_lines
        if dupes:
            findings.append(
                {
                    "severity": "warn",
                    "target": "global↔workspace AGENTS.md",
                    "message": f"發現 {len(dupes)} 行完全重複規則，可精簡避免雙倍扣 Token",
                    "penalty": min(15, 5 * len(dupes)),
                }
            )

    # Version drift check between plugin.json and README.md header
    pjson = PLUGIN_ROOT / "plugin.json"
    readme = PLUGIN_ROOT / "README.md"
    if pjson.is_file() and readme.is_file():
        try:
            ver = str(json.loads(pjson.read_text(encoding="utf-8")).get("version") or "").strip()
            rhead = (readme.read_text(encoding="utf-8", errors="ignore").splitlines() or [""])[0]
            if ver and ver not in rhead:
                findings.append({"severity": "warn", "target": "version-drift", "message": f"plugin.json={ver} 同 README 標題 `{rhead}` 版本唔一致", "penalty": 5})
        except Exception:
            pass

    total_penalty = sum(int(f.get("penalty") or 0) for f in findings)
    score = max(0, 100 - total_penalty)
    est_tokens = round(always_on_bytes / 3.5)

    return {
        "score": score,
        "healthy": score >= 80 and not any(f["severity"] == "fail" for f in findings),
        "always_on_lines": always_on_lines,
        "always_on_bytes": always_on_bytes,
        "estimated_always_on_tokens": est_tokens,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AGY Harness Unhobbling & Prompt-Debt Auditor.")
    parser.add_argument("--workspace", default=os.getcwd(), help="Target workspace root.")
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    args = parser.parse_args()

    res = run_audit(Path(args.workspace).resolve())
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        status = "HEALTHY" if res["healthy"] else "NEEDS_TRIM"
        print(
            f"=== Harness Unhobbling Audit: {status} | Score {res['score']}/100 | "
            f"Always-On {res['always_on_lines']}L / {res['always_on_bytes']:,}B (~{res['estimated_always_on_tokens']:,} tok/turn) ==="
        )
        if not res["findings"]:
            print("- Zero prompt debt, zero invalid hook keys, zero duplicate rules.")
        for f in res["findings"]:
            print(f"[{f['severity'].upper()}] {f['target']}: {f['message']}")
    return 0 if res["healthy"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
