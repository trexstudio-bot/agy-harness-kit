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
MAX_SECRET_PATTERNS = 64
MAX_REGEX_REPEAT_BOUND = 1000
MAX_REGEX_NESTING = 12
MAX_VAR_REPEATS = 6
MAX_WIDE_REPEATS = 4
MAX_UNBOUNDED_ANY = 1
MAX_AMBIGUOUS_BRANCHES = 2

try:
    from re import _parser as _re_parser  # type: ignore[attr-defined]
except ImportError:  # Python 3.9 - 3.10
    import sre_parse as _re_parser  # type: ignore[no-redef]

_RE_MAXREPEAT: int = int(getattr(_re_parser, "MAXREPEAT", 4294967295))
_RE_REPEAT_OPS = frozenset(
    op for op in (
        getattr(_re_parser, "MAX_REPEAT", None),
        getattr(_re_parser, "MIN_REPEAT", None),
        getattr(_re_parser, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_RE_GROUP_OPS = frozenset(
    op for op in (
        getattr(_re_parser, "SUBPATTERN", None),
        getattr(_re_parser, "ATOMIC_GROUP", None),
    )
    if op is not None
)
_RE_BACKREF_OPS = frozenset(
    op for op in (
        getattr(_re_parser, "GROUPREF", None),
        getattr(_re_parser, "GROUPREF_EXISTS", None),
    )
    if op is not None
)
_RE_ASSERT_OPS = frozenset(
    op for op in (
        getattr(_re_parser, "ASSERT", None),
        getattr(_re_parser, "ASSERT_NOT", None),
    )
    if op is not None
)

# Distinct negative sentinels prevent false overlap between disjoint Unicode classes (\d vs \s).
_UNI_OTHER = -1
_UNI_DIGIT = -2
_UNI_WORD = -3
_UNI_SPACE = -4
_ASCII_ALL = frozenset(range(128))
_ASCII_DIGITS = frozenset(range(48, 58))
_ASCII_SPACE = frozenset({9, 10, 11, 12, 13, 32})
_ASCII_WORD = _ASCII_DIGITS | frozenset(range(65, 91)) | frozenset(range(97, 123)) | {95}
_ALL_CHARS = _ASCII_ALL | {_UNI_OTHER, _UNI_DIGIT, _UNI_WORD, _UNI_SPACE}

ALLOWED_LANGUAGES = frozenset({"en", "zh-HK", "zh-TW", "zh-CN", "ja", "ko", "es", "de", "fr"})
_LANGUAGE_ALIASES: dict[str, str] = {
    "en": "en", "en-us": "en", "en-gb": "en",
    "zh-hk": "zh-HK", "zh_hk": "zh-HK", "yue": "zh-HK", "cantonese": "zh-HK",
    "zh-tw": "zh-TW", "zh_tw": "zh-TW", "zh-hant": "zh-TW",
    "zh-cn": "zh-CN", "zh_cn": "zh-CN", "zh-hans": "zh-CN", "zh-sg": "zh-CN", "zh": "zh-CN",
    "ja": "ja", "ja-jp": "ja", "jp": "ja",
    "ko": "ko", "ko-kr": "ko", "kr": "ko",
    "es": "es", "es-es": "es", "es-mx": "es",
    "de": "de", "de-de": "de",
    "fr": "fr", "fr-fr": "fr",
}
_MESSAGES_DIR = Path(__file__).resolve().parents[1] / "locales" / "messages"
_MESSAGES_CACHE: dict[str, dict[str, Any]] = {}


def normalize_language(raw: str | None) -> str:
    if not raw:
        return "en"
    key = raw.strip().lower().replace("_", "-")
    return _LANGUAGE_ALIASES.get(key, "en")


def load_messages(lang: str) -> dict[str, Any]:
    """Lazy-load external hook message catalog (zero disk read when lang == 'en')."""
    norm = normalize_language(lang)
    if norm == "en" or norm not in ALLOWED_LANGUAGES:
        return {}
    cached = _MESSAGES_CACHE.get(norm)
    if cached is not None:
        return cached
    mpath = _MESSAGES_DIR / f"{norm}.json"
    data: dict[str, Any] = {}
    if mpath.is_file():
        try:
            loaded = json.loads(mpath.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, ValueError):
            data = {}
    _MESSAGES_CACHE[norm] = data
    return data


def tr(lang: str, key: str, default: str, **kwargs: Any) -> str:
    """Format a localized UI template with automatic fallback to English `default`."""
    norm = normalize_language(lang)
    template = default
    if norm != "en":
        ui = load_messages(norm).get("ui")
        if isinstance(ui, dict) and isinstance(ui.get(key), str):
            template = ui[key]
    if not kwargs:
        return template
    try:
        return template.format(**kwargs)
    except (KeyError, ValueError, IndexError, AttributeError, TypeError):
        return default.format(**kwargs)


def translate_verdict(lang: str, en_text: str) -> str:
    """Translate a static pre_tool_guard verdict via lazy-loaded JSON; fallback to English."""
    norm = normalize_language(lang)
    if norm == "en":
        return en_text
    verdicts = load_messages(norm).get("verdicts")
    if isinstance(verdicts, dict):
        val = verdicts.get(en_text)
        if isinstance(val, str) and val:
            return val
    return en_text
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
        data = json.loads(path.read_text(encoding="utf-8-sig"))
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


def _fold_ascii_case(chars: frozenset[int], flags: int) -> frozenset[int]:
    if not (flags & re.IGNORECASE):
        return chars
    extra: set[int] = set()
    for ch in chars:
        if 65 <= ch <= 90:
            extra.add(ch + 32)
        elif 97 <= ch <= 122:
            extra.add(ch - 32)
    return chars | extra if extra else chars


def _category_charset(cat: Any) -> frozenset[int]:
    name = str(cat).upper()
    if "NOT_DIGIT" in name:
        return (_ASCII_ALL - _ASCII_DIGITS) | {_UNI_OTHER, _UNI_WORD, _UNI_SPACE}
    if "DIGIT" in name:
        return _ASCII_DIGITS | {_UNI_DIGIT}
    if "NOT_SPACE" in name:
        return (_ASCII_ALL - _ASCII_SPACE) | {_UNI_OTHER, _UNI_DIGIT, _UNI_WORD}
    if "SPACE" in name:
        return _ASCII_SPACE | {_UNI_SPACE}
    if "NOT_WORD" in name:
        return (_ASCII_ALL - _ASCII_WORD) | {_UNI_OTHER, _UNI_SPACE}
    if "WORD" in name:
        return _ASCII_WORD | {_UNI_DIGIT, _UNI_WORD}
    return _ALL_CHARS


def _in_charset(items: Any, flags: int) -> frozenset[int]:
    negate = False
    pos: set[int] = set()
    for sub_op, sub_av in items:
        if sub_op == _re_parser.NEGATE:
            negate = True
        elif sub_op == _re_parser.LITERAL:
            pos.add(sub_av if 0 <= sub_av <= 127 else _UNI_OTHER)
        elif sub_op == _re_parser.RANGE:
            lo, hi = sub_av
            if lo <= 127:
                pos.update(range(max(0, lo), min(127, hi) + 1))
            if hi > 127:
                pos.add(_UNI_OTHER)
        elif sub_op == _re_parser.CATEGORY:
            pos.update(_category_charset(sub_av))
        else:
            pos.update(_ALL_CHARS)
    folded = _fold_ascii_case(frozenset(pos), flags)
    return (_ALL_CHARS - folded) if negate else folded


def _seq_nullable_and_first(seq: Any, flags: int) -> tuple[bool, frozenset[int]]:
    """Return (can_match_empty, possible_first_chars) for a parsed regex sequence."""
    first: set[int] = set()
    for op, av in seq:
        if op == _re_parser.AT or op in _RE_ASSERT_OPS:
            continue
        n_null, n_first = _node_nullable_and_first(op, av, flags)
        first.update(n_first)
        if not n_null:
            return False, frozenset(first)
    return True, frozenset(first)


def _node_nullable_and_first(op: Any, av: Any, flags: int) -> tuple[bool, frozenset[int]]:
    if op == _re_parser.LITERAL:
        ch = frozenset({av if 0 <= av <= 127 else _UNI_OTHER})
        return False, _fold_ascii_case(ch, flags)
    if op == _re_parser.NOT_LITERAL:
        if 0 <= av <= 127:
            excl = _fold_ascii_case(frozenset({av}), flags)
            return False, _ALL_CHARS - excl
        return False, _ALL_CHARS
    if op == _re_parser.ANY:
        return False, _ALL_CHARS
    if op == _re_parser.IN:
        return False, _in_charset(av, flags)
    if op == _re_parser.CATEGORY:
        return False, _category_charset(av)
    if op == _re_parser.AT or op in _RE_ASSERT_OPS:
        return True, frozenset()
    if op in _RE_REPEAT_OPS:
        lo, _hi, body = av
        b_null, b_first = _seq_nullable_and_first(body, flags)
        return (lo == 0 or b_null), b_first
    if op in _RE_GROUP_OPS:
        if op == _re_parser.SUBPATTERN:
            _gid, add_f, del_f, sub = av
            sub_flags = (flags | add_f) & ~del_f
        else:
            sub = av
            sub_flags = flags
        return _seq_nullable_and_first(sub, sub_flags)
    if op == _re_parser.BRANCH:
        _dummy, branches = av
        any_null = False
        first: set[int] = set()
        for br in branches:
            b_null, b_first = _seq_nullable_and_first(br, flags)
            any_null = any_null or b_null
            first.update(b_first)
        return any_null, frozenset(first)
    return False, _ALL_CHARS


def _is_safe_secret_regex(pat: str) -> bool:
    """Reject ReDoS-prone regexes (nested quantifiers, overlapping/nullable branches,
    adjacent or group-wrapped overlapping variable repeats, backreferences, huge bounds)."""
    try:
        parsed = _re_parser.parse(pat)
    except (re.error, ValueError, TypeError):
        return False

    base_flags = int(getattr(parsed.state, "flags", 0))
    var_repeat_count = 0
    wide_repeat_count = 0
    unbounded_any_count = 0
    ambiguous_branch_count = 0

    def _dedup_charsets(items: list[frozenset[int]]) -> list[frozenset[int]]:
        seen: set[frozenset[int]] = set()
        out: list[frozenset[int]] = []
        for cs in items:
            if cs and cs not in seen:
                seen.add(cs)
                out.append(cs)
        return out

    def _check_seq(
        seq: Any,
        flags: int,
        in_repeat: bool,
        depth: int,
        incoming_trailing: list[frozenset[int]],
    ) -> tuple[bool, list[frozenset[int]]]:
        nonlocal var_repeat_count, wide_repeat_count, unbounded_any_count, ambiguous_branch_count
        if depth > MAX_REGEX_NESTING:
            return False, []
        # Active variable-multi-repeat charsets that remain reachable without a disjoint barrier.
        trailing = list(incoming_trailing)
        for op, av in seq:
            if op in _RE_BACKREF_OPS:
                return False, []
            if op in _RE_ASSERT_OPS:
                if in_repeat:
                    return False, []
                _dir, sub = av
                ok_sub, _ = _check_seq(sub, flags, in_repeat=False, depth=depth + 1, incoming_trailing=[])
                if not ok_sub:
                    return False, []
                continue
            if op == _re_parser.AT:
                continue
            if op in _RE_REPEAT_OPS:
                lo, hi, body = av
                if lo > MAX_REGEX_REPEAT_BOUND or (hi != _RE_MAXREPEAT and hi > MAX_REGEX_REPEAT_BOUND):
                    return False, []
                is_variable = lo != hi
                is_multi = hi > 1
                # Star-height >= 2: any variable-length quantifier inside a multi-repetition -> ReDoS risk.
                if in_repeat and is_variable:
                    return False, []
                body_null, body_first = _seq_nullable_and_first(body, flags)
                if is_multi and body_null:
                    return False, []
                if is_variable:
                    var_repeat_count += 1
                    if var_repeat_count > MAX_VAR_REPEATS:
                        return False, []
                is_wide = hi == _RE_MAXREPEAT or (hi - lo) >= 10
                if is_wide:
                    wide_repeat_count += 1
                    if wide_repeat_count > MAX_WIDE_REPEATS:
                        return False, []
                    if body_first == _ALL_CHARS:
                        unbounded_any_count += 1
                        if unbounded_any_count > MAX_UNBOUNDED_ANY:
                            return False, []
                if is_variable and is_multi:
                    if any(prev_cs & body_first for prev_cs in trailing):
                        return False, []
                ok_body, body_trailing = _check_seq(
                    body,
                    flags,
                    in_repeat=(in_repeat or is_multi),
                    depth=depth + 1,
                    incoming_trailing=([] if (is_variable and is_multi) else trailing),
                )
                if not ok_body:
                    return False, []
                next_trailing: list[frozenset[int]] = []
                if lo == 0 or body_null:
                    next_trailing.extend(trailing)
                else:
                    # Only keep prior repeats that overlap this non-nullable barrier.
                    next_trailing.extend(cs for cs in trailing if cs & body_first)
                next_trailing.extend(body_trailing)
                if is_variable and is_multi:
                    next_trailing.append(body_first)
                trailing = _dedup_charsets(next_trailing)
                continue
            if op in _RE_GROUP_OPS:
                if op == _re_parser.SUBPATTERN:
                    _gid, add_f, del_f, sub = av
                    sub_flags = (flags | add_f) & ~del_f
                else:
                    sub = av
                    sub_flags = flags
                ok_sub, sub_trailing = _check_seq(
                    sub,
                    sub_flags,
                    in_repeat=in_repeat,
                    depth=depth + 1,
                    incoming_trailing=trailing,
                )
                if not ok_sub:
                    return False, []
                trailing = sub_trailing
                continue
            if op == _re_parser.BRANCH:
                _dummy, branches = av
                seen_first: set[int] = set()
                merged_trailing: list[frozenset[int]] = []
                branch_ambiguous = False
                for br in branches:
                    ok_br, br_trailing = _check_seq(
                        br,
                        flags,
                        in_repeat=in_repeat,
                        depth=depth + 1,
                        incoming_trailing=trailing,
                    )
                    if not ok_br:
                        return False, []
                    merged_trailing.extend(br_trailing)
                    b_null, b_first = _seq_nullable_and_first(br, flags)
                    if b_null or (seen_first & b_first):
                        branch_ambiguous = True
                    seen_first.update(b_first)
                if branch_ambiguous:
                    if in_repeat:
                        return False, []
                    ambiguous_branch_count += 1
                    if ambiguous_branch_count > MAX_AMBIGUOUS_BRANCHES:
                        return False, []
                trailing = _dedup_charsets(merged_trailing)
                continue
            # Fixed non-nullable token only blocks prior repeats whose charset is disjoint from it.
            _, tok_first = _node_nullable_and_first(op, av, flags)
            trailing = [cs for cs in trailing if cs & tok_first]
        return True, trailing

    ok, _ = _check_seq(parsed, base_flags, in_repeat=False, depth=0, incoming_trailing=[])
    return ok


def _parse_secret_patterns(raw: Any) -> list[tuple[str, str]]:
    if not isinstance(raw, list):
        return []
    out: list[tuple[str, str]] = []
    for idx, item in enumerate(raw):
        if len(out) >= MAX_SECRET_PATTERNS:
            break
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
        if not _is_safe_secret_regex(pat):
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
    language = normalize_language(raw_lang)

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
