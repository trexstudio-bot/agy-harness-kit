#!/usr/bin/env python3
"""Skill Guard v3.0 — Live MCP Tool-Pinning & Anti-Rug-Pull Engine.

Zero external dependencies (Python 3.9+ stdlib only).
Inspects live Streamable-HTTP HTTPS MCP servers, opt-in local stdio MCP servers
(--allow-stdio, spawned with minimal stripped env), or offline JSON fixtures:
  1. Fetches `tools/list`, `prompts/list`, and `resources/list` via JSON-RPC 2.0.
  2. Scans every tool name, description, and nested `inputSchema` parameter description
     using Skill Guard's prompt-injection, MCP tool-poisoning, Unicode & de-obfuscation rules.
  3. Computes canonical SHA-256 hashes per tool and pins them locally (`mcp-pin`).
  4. On subsequent checks (`mcp-check`), flags added/modified tools (rug-pulls!) as CRITICAL (exit 2)
     with exact human-readable diffs.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from sg_io import (
    HTTP_TIMEOUT_SECONDS,
    VERSION,
    Finding,
    build_safe_opener,
    escape_evidence,
    validate_remote_url,
)
from sg_rules import (
    scan_deobfuscated_views,
    scan_encoded_payloads,
    scan_text_rules,
    scan_unicode_and_ansi,
)

DEFAULT_PINS_PATH = Path.home() / ".gemini" / "config" / "skill-guard-mcp-pins.json"
MAX_MCP_RESPONSE_BYTES = 4 * 1024 * 1024
MCP_PROTOCOL_VERSION = "2024-11-05"


def canonical_tool_hash(tool: Dict[str, Any]) -> str:
    core = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    blob = json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def canonical_manifest_hash(tools: Sequence[Dict[str, Any]]) -> str:
    pairs = sorted((str(t.get("name", "")), canonical_tool_hash(t)) for t in tools)
    h = hashlib.sha256()
    for name, dig in pairs:
        h.update(f"{dig}  {name}\n".encode("utf-8"))
    return h.hexdigest()


def _extract_schema_strings(obj: Any, path_prefix: str = "") -> List[Tuple[str, str]]:
    """Recursively pull all string descriptions/titles/defaults from tool JSON schemas."""
    out: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        if obj.strip():
            out.append((path_prefix or "text", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path_prefix}.{k}" if path_prefix else str(k)
            out.extend(_extract_schema_strings(v, sub))
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:100]):
            out.extend(_extract_schema_strings(item, f"{path_prefix}[{i}]"))
    return out


def scan_mcp_inventory(
    server_id: str,
    tools: Sequence[Dict[str, Any]],
    prompts: Sequence[Dict[str, Any]] = (),
    resources: Sequence[Dict[str, Any]] = (),
) -> List[Finding]:
    """Scan every live MCP tool, parameter description, prompt & resource for poisoning."""
    findings: List[Finding] = []
    counts: Dict[Tuple[str, str], int] = {}
    caps: Set[str] = set()

    def add_finding(f: Finding) -> None:
        key = (f.file, f.rule_id)
        cnt = counts.get(key, 0)
        if cnt >= 5:
            return
        counts[key] = cnt + 1
        findings.append(f)

    def _scan_blob(loc: str, text: str) -> None:
        seen: Set[Tuple[str, Any]] = set()
        scan_unicode_and_ansi(loc, text, "skill", add_finding)
        scan_text_rules(loc, text, "skill", add_finding, caps, is_doc=False, context="mcp_schema", seen_base_hits=seen)
        scan_deobfuscated_views(loc, text, "skill", add_finding, caps, is_doc=True, seen_base_hits=seen)
        scan_encoded_payloads(loc, text, "skill", add_finding, caps, lines_cache=text.splitlines())

    for t in tools:
        tname = str(t.get("name", "<unnamed>"))
        for field_path, val in _extract_schema_strings(t):
            _scan_blob(f"mcp:{server_id}/tool/{tname}/{field_path}", val)

    for p in prompts:
        pname = str(p.get("name", "<unnamed>"))
        for field_path, val in _extract_schema_strings(p):
            _scan_blob(f"mcp:{server_id}/prompt/{pname}/{field_path}", val)

    for r in resources:
        ruri = str(r.get("uri", "<unnamed>"))
        for field_path, val in _extract_schema_strings(r):
            _scan_blob(f"mcp:{server_id}/resource/{ruri}/{field_path}", val)

    return findings


def _parse_sse_or_json(raw: bytes, content_type: str) -> Dict[str, Any]:
    txt = raw.decode("utf-8", errors="replace").strip()
    if not txt:
        return {}
    if "text/event-stream" in content_type.lower() or txt.startswith("event:") or txt.startswith("data:"):
        last_obj: Dict[str, Any] = {}
        for line in txt.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload and payload != "[DONE]":
                    try:
                        obj = json.loads(payload)
                        if isinstance(obj, dict):
                            last_obj = obj
                    except json.JSONDecodeError:
                        pass
        return last_obj
    obj = json.loads(txt)
    return obj if isinstance(obj, dict) else {}


def fetch_mcp_http(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    allow_localhost: bool = False,
) -> Dict[str, Any]:
    """Query an HTTPS (or explicit localhost) Streamable-HTTP MCP server for its tool inventory."""
    if not (allow_localhost and url.startswith(("http://127.0.0.1", "http://localhost"))):
        validate_remote_url(url, allow_any_https=True)

    session_id: Optional[str] = None
    req_id = 0

    def _rpc(method: str, params: Optional[Dict[str, Any]] = None, is_notif: bool = False) -> Dict[str, Any]:
        nonlocal session_id, req_id
        body_obj: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not is_notif:
            req_id += 1
            body_obj["id"] = req_id
        if params is not None:
            body_obj["params"] = params
        hdrs = {
            "User-Agent": f"skill-guard/{VERSION}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if session_id:
            hdrs["Mcp-Session-Id"] = session_id
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=json.dumps(body_obj).encode("utf-8"), headers=hdrs, method="POST")
        opener = urllib.request.build_opener() if (allow_localhost and url.startswith(("http://127.0.0.1", "http://localhost"))) else build_safe_opener(allow_any_https=True)
        with opener.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                session_id = sid
            raw = resp.read(MAX_MCP_RESPONSE_BYTES + 1)
            if len(raw) > MAX_MCP_RESPONSE_BYTES:
                raise ValueError("MCP HTTP response exceeded 4 MB safety cap")
            if is_notif or resp.status == 202:
                return {}
            return _parse_sse_or_json(raw, resp.headers.get("Content-Type", ""))

    init_resp = _rpc("initialize", {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "skill-guard", "version": VERSION}})
    try:
        _rpc("notifications/initialized", is_notif=True)
    except Exception:
        pass

    tools_resp = _rpc("tools/list", {})
    prompts: List[Dict[str, Any]] = []
    resources: List[Dict[str, Any]] = []
    try:
        pr = _rpc("prompts/list", {})
        prompts = list((pr.get("result") or {}).get("prompts") or [])
    except Exception:
        pass
    try:
        rr = _rpc("resources/list", {})
        resources = list((rr.get("result") or {}).get("resources") or [])
    except Exception:
        pass

    return {
        "server_info": (init_resp.get("result") or {}).get("serverInfo") or {},
        "tools": list((tools_resp.get("result") or {}).get("tools") or []),
        "prompts": prompts,
        "resources": resources,
    }


def fetch_mcp_stdio(cmd: Sequence[str], timeout_sec: int = 15) -> Dict[str, Any]:
    """Probe a local stdio MCP server with minimal stripped env (NO secret env vars leaked)."""
    safe_env = {
        k: v for k, v in os.environ.items()
        if k in ("PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SYSTEMROOT", "USERPROFILE", "NODE_PATH")
    }
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=safe_env,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "skill-guard", "version": VERSION}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    payload = "\n".join(json.dumps(m) for m in msgs) + "\n"
    try:
        out, _ = proc.communicate(payload, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    if len(out.encode("utf-8", errors="ignore")) > MAX_MCP_RESPONSE_BYTES:
        raise ValueError("MCP stdio response exceeded 4 MB safety cap")
    responses: Dict[int, Dict[str, Any]] = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict) and isinstance(obj.get("id"), int):
                responses[obj["id"]] = obj
        except json.JSONDecodeError:
            continue
    return {
        "server_info": (responses.get(1, {}).get("result") or {}).get("serverInfo") or {},
        "tools": list((responses.get(2, {}).get("result") or {}).get("tools") or []),
        "prompts": [],
        "resources": [],
    }


def load_pins(pins_path: Path = DEFAULT_PINS_PATH) -> Dict[str, Any]:
    if not pins_path.exists():
        return {"version": 1, "servers": {}}
    return json.loads(pins_path.read_text(encoding="utf-8"))


def save_pins(data: Dict[str, Any], pins_path: Path = DEFAULT_PINS_PATH) -> None:
    pins_path.parent.mkdir(parents=True, exist_ok=True)
    pins_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def pin_mcp_server(
    server_id: str,
    inventory: Dict[str, Any],
    *,
    pins_path: Path = DEFAULT_PINS_PATH,
    force_pin: bool = False,
) -> Tuple[Dict[str, Any], int]:
    tools = inventory.get("tools") or []
    prompts = inventory.get("prompts") or []
    resources = inventory.get("resources") or []
    findings = scan_mcp_inventory(server_id, tools, prompts, resources)
    crits = [f for f in findings if f.severity == "CRITICAL"]
    highs = [f for f in findings if f.severity == "HIGH"]

    if crits and not force_pin:
        return {
            "action": "mcp-pin",
            "server_id": server_id,
            "pinned": False,
            "verdict": "BLOCK",
            "tool_count": len(tools),
            "findings": [f.__dict__ for f in findings],
            "reason": "Refused to pin MCP server with CRITICAL poisoning findings (fail-closed)",
        }, 2

    tool_map = {
        str(t.get("name", "")): {
            "sha256": canonical_tool_hash(t),
            "description": str(t.get("description", ""))[:500],
            "schema_json": json.dumps(t.get("inputSchema", {}), sort_keys=True, ensure_ascii=False)[:2000],
        }
        for t in tools
    }
    manifest_sha = canonical_manifest_hash(tools)
    pins = load_pins(pins_path)
    pins.setdefault("servers", {})[server_id] = {
        "pinned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest_sha256": manifest_sha,
        "server_info": inventory.get("server_info") or {},
        "tools": tool_map,
    }
    save_pins(pins, pins_path)
    verdict = "REVIEW" if highs else "SAFE"
    return {
        "action": "mcp-pin",
        "server_id": server_id,
        "pinned": True,
        "pins_path": str(pins_path),
        "manifest_sha256": manifest_sha,
        "tool_count": len(tools),
        "verdict": verdict,
        "findings": [f.__dict__ for f in findings],
    }, (1 if highs else 0)


def check_mcp_server(
    server_id: str,
    inventory: Dict[str, Any],
    *,
    pins_path: Path = DEFAULT_PINS_PATH,
) -> Tuple[Dict[str, Any], int]:
    pins = load_pins(pins_path)
    saved = (pins.get("servers") or {}).get(server_id)
    if not saved:
        raise ValueError(f"No saved pin found for MCP server {server_id!r} in {pins_path}. Run `mcp-pin` first.")

    tools = inventory.get("tools") or []
    prompts = inventory.get("prompts") or []
    resources = inventory.get("resources") or []
    findings = scan_mcp_inventory(server_id, tools, prompts, resources)

    saved_tools: Dict[str, Any] = saved.get("tools") or {}
    live_tools = {str(t.get("name", "")): t for t in tools}
    diffs: List[str] = []

    for name, t in sorted(live_tools.items()):
        live_sha = canonical_tool_hash(t)
        if name not in saved_tools:
            findings.append(Finding("CRITICAL", "mcp_rug_pull", "mcp_rug_pull_added_tool", f"mcp:{server_id}/tool/{name}", 0, f"Rug-pull alert: unpinned NEW tool '{escape_evidence(name, 60)}' appeared since pinning!", escape_evidence(str(t.get("description", "")), 160), "mcp_pin"))
        elif live_sha != saved_tools[name].get("sha256"):
            old_desc = str(saved_tools[name].get("description", ""))
            new_desc = str(t.get("description", ""))
            d = "\n".join(difflib.unified_diff(old_desc.splitlines(), new_desc.splitlines(), fromfile="pinned", tofile="live", lineterm=""))
            if d:
                diffs.append(f"--- tool: {escape_evidence(name, 60)} ---\n{escape_evidence(d, 400)}")
            findings.append(Finding("CRITICAL", "mcp_rug_pull", "mcp_rug_pull_modified_tool", f"mcp:{server_id}/tool/{name}", 0, f"Rug-pull alert: tool '{escape_evidence(name, 60)}' description/schema changed after pinning!", escape_evidence(f"old={saved_tools[name].get('sha256','')[:12]} live={live_sha[:12]}", 120), "mcp_pin"))

    for name in sorted(saved_tools.keys()):
        if name not in live_tools:
            findings.append(Finding("HIGH", "mcp_rug_pull", "mcp_tool_removed", f"mcp:{server_id}/tool/{name}", 0, f"Pinned tool '{escape_evidence(name, 60)}' was removed by server", "", "mcp_pin"))

    crits = sum(1 for f in findings if f.severity == "CRITICAL")
    highs = sum(1 for f in findings if f.severity == "HIGH")
    verdict = "BLOCK" if crits else ("REVIEW" if highs else "SAFE")
    code = 2 if crits else (1 if highs else 0)
    return {
        "action": "mcp-check",
        "server_id": server_id,
        "verdict": verdict,
        "pinned_manifest_sha256": saved.get("manifest_sha256", ""),
        "live_manifest_sha256": canonical_manifest_hash(tools),
        "tool_count": len(tools),
        "diffs": diffs,
        "findings": [f.__dict__ for f in findings],
    }, code
