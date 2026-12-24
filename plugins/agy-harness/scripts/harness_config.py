#!/usr/bin/env python3
"""External user & project configuration loader for agy-harness (v3.5+).

Security model (zero RCE, monotonic project overrides):
- Global user config (`~/.gemini/config/agy-harness.json`, or `AGY_HARNESS_CONFIG` env)
  survives plugin upgrades untouched and is anti-tamper protected by `pre_tool_guard.py`.
- Project config (`<workspace>/.agy-harness.json`) is strictly monotonic:
  it can ONLY tighten protections (`extra_secret_filenames`, `extra_secret_patterns`)
  or tune non-security review ergonomics (`blind_review_threshold`). It can NEVER
  disable checks, alter language/context guardrails, or execute host commands.
- Tier-1 hard security checks (destructive host ops, Docker escapes, private keys,
  hardcoded secret write leaks) can NEVER be disabled by any config file.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_GLOBAL_CONFIG_PATH = Path.home() / ".gemini" / "config" / "agy-harness.json"
PROJECT_CONFIG_FILENAME = ".agy-harness.json"

ALLOWED_LANGUAGES = {"en", "zh-HK"}
# Only non-Tier-1 ergonomics / optional checks may be toggled via global user config.
DISABLABLE_CHECKS = frozenset({
    "blind_review",
    "context_guard",
    "agents_md_budget",
    "host_typecheck",
    "docker_sandbox_check",
})


@dataclass(frozen=True)
class HarnessConfig:
    language: str = "en"
    context_window_tokens: int | None = None
    context_warn_tokens: int | None = None
    context_crit_tokens: int | None = None
    blind_review_threshold: int = 4
    max_agents_md_lines: int = 150
    disable_checks: frozenset[str] = field(default_factory=frozenset)
    extra_secret_filenames: tuple[str, ...] = ()
    extra_secret_patterns: tuple[tuple[str, str], ...] = ()

    def is_disabled(self, check_name: str) -> bool:
        return check_name in self.disable_checks

    @property
    def is_zh(self) -> bool:
        return self.language == "zh-HK"


def _read_json_dict(path: Path) -> dict[str, Any]:
    try:
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _parse_positive_int(val: Any, minimum: int = 1) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int) and val >= minimum:
        return val
    return None


def _parse_secret_filenames(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, str):
            cleaned = item.strip().lower()
            if cleaned and len(cleaned) <= 128:
                out.append(cleaned)
    return out


def _parse_secret_patterns(raw: Any) -> list[tuple[str, str]]:
    if not isinstance(raw, list):
        return []
    out: list[tuple[str, str]] = []
    for idx, item in enumerate(raw):
        pat = ""
        label = f"Custom secret pattern #{idx + 1}"
        if isinstance(item, str):
            pat = item.strip()
        elif isinstance(item, dict):
            raw_pat = item.get("pattern")
            raw_lbl = item.get("label")
            if isinstance(raw_pat, str):
                pat = raw_pat.strip()
            if isinstance(raw_lbl, str) and raw_lbl.strip():
                label = raw_lbl.strip()[:80]
        if not pat or len(pat) > 256:
            continue
        try:
            re.compile(pat)
        except re.error:
            continue
        out.append((pat, label))
    return out


def global_config_path() -> Path:
    override = os.environ.get("AGY_HARNESS_CONFIG", "").strip()
    if override:
        return Path(override).expanduser()
    return DEFAULT_GLOBAL_CONFIG_PATH


def load_config(workspace: Path | None = None) -> HarnessConfig:
    gdata = _read_json_dict(global_config_path())
    pdata = _read_json_dict(workspace / PROJECT_CONFIG_FILENAME) if workspace is not None else {}

    # Language: env > global config > default ("en")
    raw_lang = os.environ.get("AGY_HARNESS_LANG", "").strip() or str(gdata.get("language") or "en").strip()
    if raw_lang.lower() in ("zh-hk", "zh_hk", "zh-tw", "yue", "cantonese"):
        language = "zh-HK"
    else:
        language = "en"

    # Global-only context thresholds
    ctx_window = _parse_positive_int(gdata.get("context_window_tokens"), minimum=1000)
    ctx_warn = _parse_positive_int(gdata.get("context_warn_tokens"), minimum=1000)
    ctx_crit = _parse_positive_int(gdata.get("context_crit_tokens"), minimum=1000)

    # Ergonomics
    blind_thr = _parse_positive_int(gdata.get("blind_review_threshold"), minimum=1) or 4
    proj_blind = _parse_positive_int(pdata.get("blind_review_threshold"), minimum=1)
    if proj_blind is not None:
        blind_thr = proj_blind

    max_agents = _parse_positive_int(gdata.get("max_agents_md_lines"), minimum=20) or 150

    # Global-only allowlisted opt-out checks (project config is NEVER allowed to disable checks)
    disabled: set[str] = set()
    raw_dis = gdata.get("disable_checks")
    if isinstance(raw_dis, list):
        for entry in raw_dis:
            if isinstance(entry, str) and entry.strip() in DISABLABLE_CHECKS:
                disabled.add(entry.strip())

    # Additive/monotonic secret protections from BOTH global and project config
    filenames = list(dict.fromkeys(_parse_secret_filenames(gdata.get("extra_secret_filenames")) + _parse_secret_filenames(pdata.get("extra_secret_filenames"))))
    patterns = _parse_secret_patterns(gdata.get("extra_secret_patterns")) + _parse_secret_patterns(pdata.get("extra_secret_patterns"))

    return HarnessConfig(
        language=language,
        context_window_tokens=ctx_window,
        context_warn_tokens=ctx_warn,
        context_crit_tokens=ctx_crit,
        blind_review_threshold=blind_thr,
        max_agents_md_lines=max_agents,
        disable_checks=frozenset(disabled),
        extra_secret_filenames=tuple(filenames),
        extra_secret_patterns=tuple(patterns),
    )
