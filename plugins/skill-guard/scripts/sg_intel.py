#!/usr/bin/env python3
"""Skill Guard v3.0 — Opt-In Supply-Chain Threat Intel (OSV.dev & VirusTotal Hash Lookup).

Zero external dependencies (Python 3.9+ stdlib only).
100% opt-in so default Skill Guard scans stay completely offline & private:
  - `--osv`: Extracts pinned packages from package-lock.json, package.json, requirements.txt,
    go.mod, Cargo.lock and queries https://api.osv.dev/v1/querybatch (free, no key).
    OpenSSF Malicious Packages (`MAL-*`) -> CRITICAL (BLOCK); CVEs/GHSAs -> HIGH (REVIEW).
  - `--vt`: Queries https://www.virustotal.com/api/v3/files/{sha256} using `VT_API_KEY` env var.
    PRIVACY GUARANTEE: Sends ONLY SHA-256 hashes of binary/archive files — NEVER uploads file bytes!
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from sg_io import HTTP_TIMEOUT_SECONDS, VERSION, Finding, escape_evidence

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
VT_FILES_URL = "https://www.virustotal.com/api/v3/files/"
MAX_OSV_PACKAGES = 200
MAX_VT_HASHES = 15


def extract_dependencies_from_tree(root: Path) -> List[Tuple[str, str, str, str]]:
    """Return unique list of (ecosystem, package_name, version, rel_file) tuples."""
    found: Dict[Tuple[str, str, str], str] = {}

    for dp, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        p = Path(dp)
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "node_modules", ".venv", "venv") and not (p / d).is_symlink())
        for fn in sorted(filenames):
            full = p / fn
            if full.is_symlink() or not full.is_file():
                continue
            low = fn.lower()
            rel = str(full.relative_to(root)).replace("\\", "/")
            try:
                if full.stat().st_size > 10 * 1024 * 1024:
                    continue
                if low == "package-lock.json":
                    data = json.loads(full.read_text(encoding="utf-8", errors="replace"))
                    pkgs = data.get("packages") or {}
                    if isinstance(pkgs, dict):
                        for k, v in pkgs.items():
                            if not k or not isinstance(v, dict):
                                continue
                            ver = str(v.get("version", "")).strip()
                            if not ver:
                                continue
                            nm = k.split("node_modules/")[-1]
                            if nm:
                                found.setdefault(("npm", nm, ver), rel)
                    deps = data.get("dependencies") or {}
                    if isinstance(deps, dict):
                        for nm, v in deps.items():
                            if isinstance(v, dict) and v.get("version"):
                                found.setdefault(("npm", str(nm), str(v["version"])), rel)
                elif low == "package.json":
                    data = json.loads(full.read_text(encoding="utf-8", errors="replace"))
                    for sect in ("dependencies", "devDependencies", "optionalDependencies"):
                        deps = data.get(sect) or {}
                        if isinstance(deps, dict):
                            for nm, spec in deps.items():
                                m = re.match(r"^[~^=]?(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)$", str(spec).strip())
                                if m:
                                    found.setdefault(("npm", str(nm), m.group(1)), rel)
                elif low.startswith("requirements") and low.endswith(".txt"):
                    for line in full.read_text(encoding="utf-8", errors="replace").splitlines():
                        line = line.split("#", 1)[0].strip()
                        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)", line)
                        if m:
                            found.setdefault(("PyPI", m.group(1), m.group(2)), rel)
                elif low == "go.mod":
                    for line in full.read_text(encoding="utf-8", errors="replace").splitlines():
                        m = re.match(r"^\s*(?:require\s+)?([A-Za-z0-9_.\-/]+)\s+v(\d+\.\d+\.\d+[^\s]*)", line)
                        if m:
                            found.setdefault(("Go", m.group(1), m.group(2)), rel)
                elif low == "cargo.lock":
                    txt = full.read_text(encoding="utf-8", errors="replace")
                    for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', txt):
                        found.setdefault(("crates.io", m.group(1), m.group(2)), rel)
            except Exception:
                continue
            if len(found) >= MAX_OSV_PACKAGES:
                break
        if len(found) >= MAX_OSV_PACKAGES:
            break

    return [(eco, nm, ver, rel) for (eco, nm, ver), rel in list(found.items())[:MAX_OSV_PACKAGES]]


def query_osv_batch(
    deps: Sequence[Tuple[str, str, str, str]],
    add_finding: Callable[[Finding], None],
    *,
    http_post: Optional[Callable[[str, bytes], bytes]] = None,
) -> Dict[str, Any]:
    if not deps:
        return {"osv_checked": 0, "osv_hits": 0}
    queries = [{"package": {"name": nm, "ecosystem": eco}, "version": ver} for eco, nm, ver, _ in deps]
    payload = json.dumps({"queries": queries}).encode("utf-8")

    try:
        if http_post is not None:
            raw = http_post(OSV_BATCH_URL, payload)
        else:
            req = urllib.request.Request(
                OSV_BATCH_URL,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": f"skill-guard/{VERSION}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
                raw = resp.read(8 * 1024 * 1024)
        obj = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception as exc:
        add_finding(Finding("INFO", "threat_intel", "osv_query_unavailable", "<osv.dev>", 0, f"OSV.dev query skipped/failed: {escape_evidence(str(exc), 140)}", "", "intel"))
        return {"osv_checked": len(deps), "osv_hits": 0, "osv_error": escape_evidence(str(exc), 140)}

    hits = 0
    results = obj.get("results") or []
    for (eco, nm, ver, rel), res in zip(deps, results):
        vulns = (res or {}).get("vulns") or []
        if not vulns:
            continue
        for v in vulns[:5]:
            vid = str(v.get("id", "UNKNOWN"))
            is_mal = vid.upper().startswith("MAL-")
            hits += 1
            add_finding(Finding(
                "CRITICAL" if is_mal else "HIGH",
                "supply_chain_malware" if is_mal else "supply_chain_cve",
                "osv_malicious_package" if is_mal else "osv_known_vulnerability",
                rel,
                0,
                f"OSV.dev {'MALICIOUS PACKAGE' if is_mal else 'vulnerability'} {escape_evidence(vid, 40)} in {escape_evidence(eco, 16)}:{escape_evidence(nm, 60)}@{escape_evidence(ver, 30)}",
                escape_evidence(f"{vid} ({nm}=={ver})", 140),
                "intel",
            ))
    return {"osv_checked": len(deps), "osv_hits": hits}


def query_virustotal_hashes(
    hash_items: Sequence[Tuple[str, str]],
    add_finding: Callable[[Finding], None],
    *,
    api_key: Optional[str] = None,
    http_get: Optional[Callable[[str, Dict[str, str]], Tuple[int, bytes]]] = None,
) -> Dict[str, Any]:
    """Check SHA-256 hashes ONLY (never uploads files) against VirusTotal v3 API."""
    key = api_key if api_key is not None else os.environ.get("VT_API_KEY", "").strip()
    if not key:
        add_finding(Finding("INFO", "threat_intel", "vt_key_not_configured", "<virustotal>", 0, "VirusTotal hash lookup skipped: set VT_API_KEY env var to enable --vt", "", "intel"))
        return {"vt_checked": 0, "vt_hits": 0, "vt_skipped": "no_api_key"}

    checked = 0
    hits = 0
    for rel, sha256 in list(hash_items)[:MAX_VT_HASHES]:
        if not re.match(r"^[0-9a-f]{64}$", sha256.lower()):
            continue
        url = f"{VT_FILES_URL}{sha256.lower()}"
        hdrs = {"x-apikey": key, "User-Agent": f"skill-guard/{VERSION}", "Accept": "application/json"}
        try:
            if http_get is not None:
                status, raw = http_get(url, hdrs)
            else:
                req = urllib.request.Request(url, headers=hdrs, method="GET")
                try:
                    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
                        status, raw = resp.status, resp.read(2 * 1024 * 1024)
                except urllib.error.HTTPError as he:
                    status, raw = he.code, b""
            checked += 1
            if status == 404:
                continue  # Unknown hash on VT — clean/unseen
            if status != 200:
                add_finding(Finding("INFO", "threat_intel", "vt_api_error", rel, 0, f"VirusTotal returned HTTP {status} for hash {sha256[:12]}...", "", "intel"))
                continue
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            stats = (((obj.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            if mal > 0:
                hits += 1
                add_finding(Finding("CRITICAL", "malware_hash", "vt_malicious_hash", rel, 0, f"VirusTotal flagged file hash as MALICIOUS ({mal} engines, suspicious={susp})", f"sha256={sha256}", "intel"))
            elif susp > 0:
                hits += 1
                add_finding(Finding("HIGH", "malware_hash", "vt_suspicious_hash", rel, 0, f"VirusTotal flagged file hash as SUSPICIOUS ({susp} engines)", f"sha256={sha256}", "intel"))
        except Exception as exc:
            add_finding(Finding("INFO", "threat_intel", "vt_query_error", rel, 0, f"VirusTotal hash lookup failed: {escape_evidence(str(exc), 120)}", "", "intel"))
            break
    return {"vt_checked": checked, "vt_hits": hits}
