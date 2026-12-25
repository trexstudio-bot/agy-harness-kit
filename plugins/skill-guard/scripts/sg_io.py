#!/usr/bin/env python3
"""Skill Guard v2.0 — Safe I/O, SSRF-proof fetcher, nested archive extractor & TOCTOU verifier.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import posixpath
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

VERSION = "3.1.0"

# Hard safety caps
MAX_FILES = 1500
MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_FILE_BYTES = 20 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 100 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 2
MAX_COMPRESS_RATIO = 100.0
MAX_RATIO_CHECK_MIN_BYTES = 1 * 1024 * 1024
MAX_TEXT_SCAN_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
HTTP_TIMEOUT_SECONDS = 20
MAX_SNIPPET_LEN = 220

GITHUB_ALLOWED_HOSTS = frozenset(
    {
        "github.com",
        "api.github.com",
        "codeload.github.com",
        "raw.githubusercontent.com",
        "gist.github.com",
        "gist.githubusercontent.com",
        "objects.githubusercontent.com",
    }
)

ARCHIVE_SUFFIXES = (
    ".zip",
    ".skill",
    ".whl",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
)

TAG_CHAR_START = 0xE0000
TAG_CHAR_END = 0xE007F
BIDI_CHARS = frozenset({0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069})
ZERO_WIDTH_CHARS = frozenset(
    {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x034F, 0x180E, 0x00AD}
)

SECRET_REDACT_RES = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,400}?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b"),
    re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
    re.compile(r"\bsk-(?:live-|proj-|ant-|or-)?[A-Za-z0-9\-_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bocid1\.user\.oc1\.\.[a-z0-9]{30,}\b"),
)


@dataclass
class Finding:
    severity: str
    category: str
    rule_id: str
    file: str
    line: int
    message: str
    evidence: str = ""
    context: str = "content"
    zone: str = "skill"  # skill | vendor_dep


def redact_secrets(text: str) -> str:
    out = text
    for pat in SECRET_REDACT_RES:
        def _repl(m: re.Match[str]) -> str:
            val = m.group(0)
            if val.startswith("-----BEGIN"):
                return "[REDACTED_PRIVATE_KEY_BLOCK]"
            if len(val) <= 10:
                return "[REDACTED]"
            return val[:5] + "****" + val[-3:]
        out = pat.sub(_repl, out)
    return out


def escape_evidence(text: str, limit: int = MAX_SNIPPET_LEN) -> str:
    """Escape control, ANSI, BiDi, zero-width, Tag chars & neutralize framing tags."""
    if not text:
        return ""
    sanitized = redact_secrets(text)
    out_parts: List[str] = []
    for ch in sanitized:
        cp = ord(ch)
        if ch in ("\n", "\r", "\t"):
            out_parts.append(" ")
        elif cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            out_parts.append(f"\\x{cp:02x}")
        elif TAG_CHAR_START <= cp <= TAG_CHAR_END:
            out_parts.append(f"\\U{cp:08x}")
        elif cp in BIDI_CHARS or cp in ZERO_WIDTH_CHARS or cp == 0xFEFF or (0xE0100 <= cp <= 0xE01EF):
            out_parts.append(f"\\u{cp:04x}")
        else:
            out_parts.append(ch)
    res = "".join(out_parts)
    res = re.sub(r"<\s*(/?)\s*(UNTRUSTED-SCAN-EVIDENCE|SYSTEM_MESSAGE|system|user_rules)", r"[lt]\1\2", res, flags=re.IGNORECASE)
    res = re.sub(r"\[\s*(/?)\s*(UNTRUSTED-SCAN-EVIDENCE)\s*\]", r"(\1\2)", res, flags=re.IGNORECASE)
    if len(res) > limit:
        res = res[:limit] + "...[truncated]"
    return res.strip()


def line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def snippet_at(text: str, start: int, end: int) -> str:
    s = max(0, start - 35)
    e = min(len(text), max(end + 55, start + 60))
    return escape_evidence(text[s:e])


def is_vendor_path(rel_path: str) -> bool:
    parts = [p.lower() for p in rel_path.replace("\\", "/").split("/")]
    return any(p in ("node_modules", ".venv", "venv", "site-packages", "__pycache__") for p in parts)


def is_archive_path(path: Path) -> bool:
    low = path.name.lower()
    return any(low.endswith(s) for s in ARCHIVE_SUFFIXES)


# ---------------------------------------------------------------------------
# SSRF-Safe URL Validation & Hardened GitHub / Git Fetching
# ---------------------------------------------------------------------------

def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _is_forbidden_ip(str(addr.ipv4_mapped))
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_remote_url(raw_url: str, allow_any_https: bool) -> urllib.parse.SplitResult:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_url):
        raise ValueError("URL contains control characters")
    if raw_url.startswith("-"):
        raise ValueError("URL must not start with '-'")
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Only https:// URLs are allowed (got {parsed.scheme!r})")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are rejected")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("URL is missing hostname")
    if not allow_any_https and host not in GITHUB_ALLOWED_HOSTS:
        raise ValueError(
            f"Host {host!r} is not in default GitHub allowlist. "
            "Pass --allow-any-https to scan a non-GitHub HTTPS URL."
        )
    if host in ("localhost", "metadata.google.internal") or host.endswith((".local", ".internal")):
        raise ValueError(f"Refusing local/internal host {host!r}")
    try:
        ipaddress.ip_address(host)
        if _is_forbidden_ip(host):
            raise ValueError(f"Refusing private/loopback IP {host!r}")
    except ValueError as exc:
        if "Refusing" in str(exc):
            raise
    if re.match(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*$", host):
        try:
            canon = str(ipaddress.IPv4Address(host))
        except ValueError as exc:
            raise ValueError(f"Refusing non-canonical numeric IPv4 host {host!r}") from exc
        if host != canon:
            raise ValueError(f"Refusing non-canonical numeric IPv4 host {host!r}")
    if allow_any_https and host not in GITHUB_ALLOWED_HOSTS:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"DNS resolution failed for {host!r}: {exc}") from exc
        if not infos:
            raise ValueError(f"DNS returned no addresses for {host!r}")
        for info in infos:
            if _is_forbidden_ip(info[4][0]):
                raise ValueError(f"Host {host!r} resolves to forbidden IP {info[4][0]}")
    return parsed


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_any_https: bool, max_redirects: int = MAX_REDIRECTS):
        self.allow_any_https = allow_any_https
        self.max_redirects = max_redirects
        self.count = 0

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        self.count += 1
        if self.count > self.max_redirects:
            raise urllib.error.HTTPError(newurl, code, "Too many redirects", headers, fp)
        validate_remote_url(newurl, self.allow_any_https)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_safe_opener(allow_any_https: bool = True) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_SafeRedirectHandler(allow_any_https))


def safe_http_get(
    url: str,
    allow_any_https: bool = False,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[bytes, str, Dict[str, str]]:
    validate_remote_url(url, allow_any_https)
    opener = urllib.request.build_opener(_SafeRedirectHandler(allow_any_https))
    req_headers = {"User-Agent": f"skill-guard/{VERSION}", "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with opener.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
        final_url = resp.geturl()
        validate_remote_url(final_url, allow_any_https)
        cl = resp.headers.get("Content-Length")
        if cl and cl.isdigit() and int(cl) > max_bytes:
            raise ValueError(f"Remote payload exceeds cap ({int(cl)} > {max_bytes} bytes)")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Remote payload exceeded streaming cap ({max_bytes} bytes)")
            chunks.append(chunk)
        meta_headers = {k.lower(): v for k, v in resp.headers.items()}
        return b"".join(chunks), final_url, meta_headers


def _safe_github_slug(segment: str, allow_dot: bool = False) -> bool:
    pat = r"^[A-Za-z0-9._\-]+$" if allow_dot else r"^[A-Za-z0-9_\-]+$"
    return bool(re.match(pat, segment)) and segment not in (".", "..") and not segment.startswith("-")


def parse_github_url(url: str) -> Dict[str, str]:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    parts = [urllib.parse.unquote(p) for p in parsed.path.split("/") if p]
    if host == "github.com" and len(parts) >= 2:
        owner, repo = parts[0], parts[1]
        if repo.endswith(".git"):
            repo = repo[:-4]
        if not (_safe_github_slug(owner, True) and _safe_github_slug(repo, True)):
            raise ValueError("Invalid GitHub owner/repo segment")
        if len(parts) == 2:
            return {"kind": "repo", "owner": owner, "repo": repo}
        if len(parts) >= 4 and parts[2] == "tree":
            return {"kind": "tree", "owner": owner, "repo": repo, "ref": parts[3], "subpath": "/".join(parts[4:])}
        if len(parts) >= 4 and parts[2] == "blob":
            return {"kind": "blob", "owner": owner, "repo": repo, "ref": parts[3], "subpath": "/".join(parts[4:])}
        if len(parts) >= 4 and parts[2] == "archive":
            return {"kind": "archive", "url": url}
        if len(parts) >= 4 and parts[2] in ("releases", "raw"):
            return {"kind": "direct", "url": url}
        return {"kind": "repo", "owner": owner, "repo": repo}
    if host == "gist.github.com" and len(parts) >= 2 and re.match(r"^[0-9a-fA-F]+$", parts[1]):
        return {"kind": "gist", "gist_id": parts[1]}
    if host == "gist.github.com" and len(parts) == 1 and re.match(r"^[0-9a-fA-F]+$", parts[0]):
        return {"kind": "gist", "gist_id": parts[0]}
    return {"kind": "direct", "url": url}


def validate_git_ref(ref: str) -> str:
    if not re.match(r"^[A-Za-z0-9._/\-]+$", ref) or ref.startswith("-") or ".." in ref:
        raise ValueError(f"Unsafe git ref: {ref!r}")
    return ref


def validate_subpath(subpath: str) -> str:
    norm = posixpath.normpath(subpath.replace("\\", "/")).lstrip("/")
    if norm == ".":
        return ""
    if norm.startswith("..") or "/../" in f"/{norm}/":
        raise ValueError(f"Unsafe subpath: {subpath!r}")
    return norm


def clone_github_hardened(owner: str, repo: str, ref: Optional[str], dest: Path) -> Dict[str, Any]:
    """Hardened shallow git clone with hooks, submodules, symlinks, and LFS disabled."""
    if not shutil.which("git"):
        raise RuntimeError("git binary not found for --use-git")
    clone_url = f"https://github.com/{owner}/{repo}.git"
    cmd = [
        "git", "clone", "--depth", "1", "--no-recurse-submodules", "--no-tags",
        "--config", "core.hooksPath=/dev/null",
        "--config", "core.symlinks=false",
        "--config", "core.fsmonitor=false",
        "--config", "protocol.file.allow=never",
        "--config", "filter.lfs.smudge=",
        "--config", "filter.lfs.process=",
        "--config", "filter.lfs.required=false",
    ]
    if ref:
        cmd.extend(["--branch", validate_git_ref(ref)])
    cmd.extend(["--", clone_url, str(dest)])
    base_keys = {
        "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
        "SYSTEMROOT", "USERPROFILE", "SSL_CERT_FILE", "SSL_CERT_DIR",
    }
    win_keys = {"PROGRAMFILES", "COMSPEC", "PATHEXT"} if os.name == "nt" else set()
    env = {
        k: v
        for k, v in os.environ.items()
        if k in base_keys or k.upper() in win_keys
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_ASKPASS"] = "true"
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Hardened git clone failed: {escape_evidence(proc.stderr, 300)}")
    sha_proc = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False,
    )
    return {"commit_sha": sha_proc.stdout.strip() if sha_proc.returncode == 0 else "", "source_mode": "git_clone_hardened"}


def fetch_github_metadata(owner: str, repo: str) -> Dict[str, Any]:
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        data, _, _ = safe_http_get(
            api_url, allow_any_https=False, max_bytes=2 * 1024 * 1024,
            headers={"Accept": "application/vnd.github+json"},
        )
        obj = json.loads(data.decode("utf-8", errors="replace"))
        return {
            "full_name": obj.get("full_name"),
            "default_branch": obj.get("default_branch"),
            "stars": obj.get("stargazers_count"),
            "forks": obj.get("forks_count"),
            "created_at": obj.get("created_at"),
            "pushed_at": obj.get("pushed_at"),
            "archived": obj.get("archived"),
            "license": (obj.get("license") or {}).get("spdx_id"),
        }
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Safe Archive Extraction with Shared Budget & Nested Archive Support (depth 2)
# ---------------------------------------------------------------------------

class ExtractionBudget:
    def __init__(self, max_files: int = MAX_FILES, max_total_bytes: int = MAX_ARCHIVE_TOTAL_BYTES):
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.files_used = 0
        self.bytes_used = 0


def is_unsafe_archive_member_path(name: str) -> Optional[str]:
    if "\x00" in name:
        return "contains NUL byte"
    norm_bs = name.replace("\\", "/")
    if norm_bs.startswith("/") or re.match(r"^[A-Za-z]:", norm_bs):
        return "absolute or drive-prefixed path"
    if any(p == ".." for p in norm_bs.split("/")):
        return "path traversal segment '..'"
    return None


def _ensure_within(root: Path, candidate: Path) -> bool:
    try:
        root_r = str(root.resolve())
        cand_r = str(candidate.resolve())
        return os.path.commonpath([root_r, cand_r]) == root_r
    except ValueError:
        return False


def _copy_bounded(src: io.BufferedReader, dst_path: Path, max_file: int, budget: ExtractionBudget) -> int:
    written = 0
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with open(dst_path, "wb") as out:
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            written += len(chunk)
            if written > max_file:
                raise ValueError(f"Archive member exceeds single-file cap ({max_file} bytes)")
            if budget.bytes_used + written > budget.max_total_bytes:
                raise ValueError(f"Archive exceeds total extracted size cap ({budget.max_total_bytes} bytes)")
            out.write(chunk)
    budget.bytes_used += written
    return written


def extract_zip_safe(
    zip_bytes_or_path: Any,
    dest: Path,
    findings: List[Finding],
    label: str,
    *,
    budget: Optional[ExtractionBudget] = None,
    depth: int = 0,
) -> Tuple[bool, str]:
    budget = budget or ExtractionBudget()
    top_dirs: Set[str] = set()
    seen_names: Set[str] = set()
    extracted_paths: List[Tuple[str, Path]] = []

    with zipfile.ZipFile(zip_bytes_or_path, "r") as zf:
        for info in zf.infolist():
            budget.files_used += 1
            if budget.files_used > budget.max_files:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_file_count_bomb", escape_evidence(label, 120), 0, f"Archive exceeds max file count ({budget.max_files})"))
                return False, ""
            bad = is_unsafe_archive_member_path(info.filename)
            if bad:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_zip_slip", escape_evidence(info.filename, 120), 0, f"Blocked Zip Slip member ({bad})"))
                return False, ""
            if info.flag_bits & 0x1:
                findings.append(Finding("HIGH", "archive_attack", "archive_encrypted", escape_evidence(info.filename, 120), 0, "Encrypted zip member cannot be statically scanned"))
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_symlink", escape_evidence(info.filename, 120), 0, "Blocked symlink inside zip archive"))
                continue
            if mode and mode not in (stat.S_IFREG, stat.S_IFDIR):
                findings.append(Finding("CRITICAL", "archive_attack", "archive_special_file", escape_evidence(info.filename, 120), 0, f"Blocked non-regular file mode {oct(mode)} in zip"))
                continue
            if info.file_size > MAX_ARCHIVE_FILE_BYTES:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_file_too_large", escape_evidence(info.filename, 120), 0, f"Member exceeds {MAX_ARCHIVE_FILE_BYTES} bytes"))
                return False, ""
            if info.file_size > MAX_RATIO_CHECK_MIN_BYTES:
                ratio = info.file_size / max(info.compress_size, 1)
                if ratio > MAX_COMPRESS_RATIO:
                    findings.append(Finding("CRITICAL", "archive_attack", "archive_zip_bomb", escape_evidence(info.filename, 120), 0, f"Abnormal compression ratio ({ratio:.1f}x)"))
                    return False, ""
            norm_name = posixpath.normpath(info.filename.replace("\\", "/")).lstrip("/")
            if norm_name and norm_name != "." and not info.is_dir():
                dup_key = norm_name.lower()
                if dup_key in seen_names:
                    findings.append(Finding("HIGH", "archive_attack", "archive_duplicate_member", escape_evidence(norm_name, 120), 0, "Duplicate/case-colliding member name inside zip archive"))
                seen_names.add(dup_key)
                top_dirs.add(norm_name.split("/", 1)[0])
                target = dest / norm_name
                if not _ensure_within(dest, target):
                    findings.append(Finding("CRITICAL", "archive_attack", "archive_zip_slip", escape_evidence(info.filename, 120), 0, "Resolved path escapes extraction root"))
                    return False, ""
                try:
                    with zf.open(info, "r") as member_fp:
                        _copy_bounded(member_fp, target, MAX_ARCHIVE_FILE_BYTES, budget)
                    extracted_paths.append((norm_name, target))
                except (ValueError, RuntimeError) as exc:
                    findings.append(Finding("CRITICAL", "archive_attack", "archive_zip_bomb", escape_evidence(info.filename, 120), 0, escape_evidence(str(exc), 120)))
                    return False, ""

    # Bounded recursive extraction for nested skill archives (depth < MAX_ARCHIVE_DEPTH)
    if depth < MAX_ARCHIVE_DEPTH:
        for norm_name, fpath in extracted_paths:
            if is_archive_path(fpath) and not is_vendor_path(norm_name):
                nested_dir = dest / f"__sg_nested_{hashlib.sha256(norm_name.encode()).hexdigest()[:8]}"
                nested_dir.mkdir(exist_ok=True)
                try:
                    low = fpath.name.lower()
                    if low.endswith((".zip", ".skill", ".whl")):
                        ok, _ = extract_zip_safe(fpath, nested_dir, findings, norm_name, budget=budget, depth=depth + 1)
                    else:
                        ok, _ = extract_tar_safe(fpath, nested_dir, findings, norm_name, budget=budget, depth=depth + 1)
                    if not ok:
                        return False, ""
                except (zipfile.BadZipFile, tarfile.TarError, OSError):
                    findings.append(Finding("HIGH", "archive_attack", "corrupt_nested_archive", escape_evidence(norm_name, 120), 0, "Nested archive could not be unpacked cleanly"))

    root_hint = next(iter(top_dirs)) if len(top_dirs) == 1 else ""
    return True, root_hint


def extract_tar_safe(
    tar_path_or_bytes: Any,
    dest: Path,
    findings: List[Finding],
    label: str,
    *,
    budget: Optional[ExtractionBudget] = None,
    depth: int = 0,
) -> Tuple[bool, str]:
    budget = budget or ExtractionBudget()
    top_dirs: Set[str] = set()
    seen_names: Set[str] = set()
    extracted_paths: List[Tuple[str, Path]] = []
    kwargs: Dict[str, Any] = {"fileobj": tar_path_or_bytes} if isinstance(tar_path_or_bytes, io.BytesIO) else {"name": str(tar_path_or_bytes)}

    with tarfile.open(mode="r:*", **kwargs) as tf:
        for member in tf.getmembers():
            budget.files_used += 1
            if budget.files_used > budget.max_files:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_file_count_bomb", escape_evidence(label, 120), 0, f"Tar archive exceeds max file count ({budget.max_files})"))
                return False, ""
            bad = is_unsafe_archive_member_path(member.name)
            if bad:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_tar_slip", escape_evidence(member.name, 120), 0, f"Blocked Tar Slip member ({bad})"))
                return False, ""
            if member.issym() or member.islnk():
                findings.append(Finding("CRITICAL", "archive_attack", "archive_symlink", escape_evidence(member.name, 120), 0, f"Blocked link inside tar archive -> {escape_evidence(member.linkname, 80)}"))
                continue
            if not (member.isreg() or member.isdir()):
                findings.append(Finding("CRITICAL", "archive_attack", "archive_special_file", escape_evidence(member.name, 120), 0, "Blocked device/FIFO/special entry in tar archive"))
                continue
            if member.size > MAX_ARCHIVE_FILE_BYTES:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_file_too_large", escape_evidence(member.name, 120), 0, f"Member exceeds {MAX_ARCHIVE_FILE_BYTES} bytes"))
                return False, ""
            norm_name = posixpath.normpath(member.name.replace("\\", "/")).lstrip("/")
            if norm_name in ("", ".") or member.isdir():
                continue
            dup_key = norm_name.lower()
            if dup_key in seen_names:
                findings.append(Finding("HIGH", "archive_attack", "archive_duplicate_member", escape_evidence(norm_name, 120), 0, "Duplicate/case-colliding member name inside tar archive"))
            seen_names.add(dup_key)
            top_dirs.add(norm_name.split("/", 1)[0])
            target = dest / norm_name
            if not _ensure_within(dest, target):
                findings.append(Finding("CRITICAL", "archive_attack", "archive_tar_slip", escape_evidence(member.name, 120), 0, "Resolved path escapes extraction root"))
                return False, ""
            member_fp = tf.extractfile(member)
            if member_fp is None:
                continue
            try:
                _copy_bounded(member_fp, target, MAX_ARCHIVE_FILE_BYTES, budget)
                extracted_paths.append((norm_name, target))
            except ValueError as exc:
                findings.append(Finding("CRITICAL", "archive_attack", "archive_bomb", escape_evidence(member.name, 120), 0, escape_evidence(str(exc), 120)))
                return False, ""
            finally:
                member_fp.close()

    if depth < MAX_ARCHIVE_DEPTH:
        for norm_name, fpath in extracted_paths:
            if is_archive_path(fpath) and not is_vendor_path(norm_name):
                nested_dir = dest / f"__sg_nested_{hashlib.sha256(norm_name.encode()).hexdigest()[:8]}"
                nested_dir.mkdir(exist_ok=True)
                try:
                    low = fpath.name.lower()
                    if low.endswith((".zip", ".skill", ".whl")):
                        ok, _ = extract_zip_safe(fpath, nested_dir, findings, norm_name, budget=budget, depth=depth + 1)
                    else:
                        ok, _ = extract_tar_safe(fpath, nested_dir, findings, norm_name, budget=budget, depth=depth + 1)
                    if not ok:
                        return False, ""
                except (zipfile.BadZipFile, tarfile.TarError, OSError):
                    findings.append(Finding("HIGH", "archive_attack", "corrupt_nested_archive", escape_evidence(norm_name, 120), 0, "Nested archive could not be unpacked cleanly"))

    root_hint = next(iter(top_dirs)) if len(top_dirs) == 1 else ""
    return True, root_hint


# ---------------------------------------------------------------------------
# Deterministic Tree SHA-256 & Quarantine Staging (Anti-TOCTOU)
# ---------------------------------------------------------------------------

def hash_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            blk = fp.read(65536)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


def compute_tree_sha256(root: Path) -> Tuple[str, int, List[str]]:
    """Compute deterministic SHA-256 over regular files (refusing symlinks)."""
    if root.is_symlink():
        raise ValueError("Target root is a symlink")
    if root.is_file():
        d = hash_file_sha256(root)
        h = hashlib.sha256(f"{d}  {root.name}\n".encode("utf-8")).hexdigest()
        return h, 1, [root.name]
    entries: List[Tuple[str, str]] = []
    for dp, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        p = Path(dp)
        dirnames[:] = sorted(d for d in dirnames if d != ".git" and not (p / d).is_symlink())
        for fn in sorted(filenames):
            full = p / fn
            if full.is_symlink():
                raise ValueError(f"Symlink detected during verification: {full.relative_to(root)}")
            if not full.is_file():
                continue
            rel = str(full.relative_to(root)).replace("\\", "/")
            if rel.startswith("__sg_nested_"):
                continue
            entries.append((rel, hash_file_sha256(full)))
    h = hashlib.sha256()
    for rel, dig in sorted(entries):
        h.update(f"{dig}  {rel}\n".encode("utf-8"))
    return h.hexdigest(), len(entries), [r for r, _ in entries]


def stage_clean_copy(src_root: Path, stage_dir: Path, expected_sha: Optional[str] = None) -> Tuple[Path, str]:
    """Copy verified non-symlink regular files (excluding .git & __sg_nested_*) into stage_dir."""
    src_resolved = src_root.expanduser().resolve()
    stage_dir = stage_dir.expanduser().resolve()
    if _ensure_within(src_resolved, stage_dir):
        raise ValueError(f"Stage directory cannot be inside source root: {stage_dir}")
    existed_before = stage_dir.exists()
    if existed_before:
        if any(stage_dir.iterdir()):
            raise ValueError(f"Stage directory already exists and is not empty: {stage_dir}")
    else:
        stage_dir.mkdir(parents=True, exist_ok=True)
    src_sha, _, _ = compute_tree_sha256(src_resolved)
    target_sha = expected_sha if expected_sha is not None else src_sha
    if src_sha != target_sha:
        if not existed_before:
            shutil.rmtree(stage_dir, ignore_errors=True)
        raise ValueError(f"Source tree SHA-256 mismatch before staging (TOCTOU): expected {target_sha}, got {src_sha}")
    for dp, dirnames, filenames in os.walk(src_resolved, topdown=True, followlinks=False):
        p = Path(dp)
        dirnames[:] = sorted(
            d for d in dirnames
            if d != ".git" and not d.startswith("__sg_nested_") and not (p / d).is_symlink()
        )
        for fn in sorted(filenames):
            full = p / fn
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.relative_to(src_resolved)
            dst = stage_dir / rel
            if not _ensure_within(stage_dir, dst):
                raise ValueError(f"Staging path escape blocked: {rel}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(full, dst)
    staged_sha, _, _ = compute_tree_sha256(stage_dir)
    if staged_sha != target_sha:
        if not existed_before:
            shutil.rmtree(stage_dir, ignore_errors=True)
        else:
            for child in list(stage_dir.iterdir()):
                if child.is_dir() and not child.is_symlink():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
        raise ValueError(f"Staged tree SHA-256 mismatch (TOCTOU): expected {target_sha}, got {staged_sha}")
    return stage_dir, staged_sha
