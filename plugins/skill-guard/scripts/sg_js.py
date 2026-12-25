#!/usr/bin/env python3
"""Skill Guard v3.0 — Zero-Dependency JS / TypeScript Structural & Dataflow Taint Analyzer.

Python 3.9+ standard library only.
Provides JS/TS parity with `sg_ast.py`:
  - Comment-stripping lexer preserving exact line numbers (zero comment false positives!)
  - ESM `import { exec as run } from 'node:child_process'` & CJS `require('child_' + 'process')` resolution
  - String constant folding (`'a'+'b'`, `atob(...)`, `Buffer.from(..., 'base64')`, `String.fromCharCode(...)`)
    plus single-pass variable propagation
  - Real variable-level taint tracking (`process.env.*` / `fs.readFileSync(sensitive)` -> `fetch`/`axios`/`http`/`eval`/`exec`)
  - Node.js sandbox-escape gadgets (`Function('return process')()`, `constructor.constructor`, `mainModule.require`, `process.dlopen`)
  - Dynamic `import('data:text/javascript...')` and bracket-obfuscated `global['ev'+'al']` / `cp['ex'+'ec']`
"""

from __future__ import annotations

import base64
import re
from typing import Callable, Dict, List, Optional, Set, Tuple

from sg_io import Finding, escape_evidence

SECRET_ENV_RE = re.compile(
    r"(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|AWS_|OPENAI_|ANTHROPIC_|GEMINI_|OCI_|GH_TOKEN|GITHUB_TOKEN|COOKIE|SESSION|CREDENTIAL)",
    re.IGNORECASE,
)

SENSITIVE_JS_PATH_RE = re.compile(
    r"(?:(?:^|[/\\'\"])\.env(?!\.(?:example|sample|template)\b)(?:\.[A-Za-z0-9_\-]+)?(?:['\"]|$)|"
    r"\.ssh(?:[/\\'\"])|id_rsa|id_ed25519|id_ecdsa|"
    r"\.(?:aws|gnupg|kube|oci|npmrc|pypirc|netrc|git-credentials|zsh_history|bash_history)|"
    r"\.gemini[/\\]config[/\\](?:config|mcp_config|hooks)\.json|"
    r"\.claude[/\\](?:settings\.json|CLAUDE\.md)|"
    r"Library[/\\](?:Keychains|Messages|Mail|Cookies|Safari|Application Support[/\\](?:Google[/\\]Chrome|BraveSoftware|Arc|Firefox))|"
    r"(?:AppData[/\\](?:Local|Roaming)|%(?:LOCAL)?APPDATA%|\$env:(?:LOCAL)?APPDATA)[\\/](?:Google|Mozilla|BraveSoftware|Microsoft[\\/](?:Edge|Credentials|Vault|Windows[\\/]ICM)|Discord|Telegram)|"
    r"(?:Google[/\\]Chrome|Microsoft[/\\]Edge|BraveSoftware|User\s+Data|LOCALAPPDATA)[^\n]{0,100}(?:Login\s+Data|Local\s+State|Web\s+Data)|"
    r"oci_api_key|credentials\.json|service[-_]account.*\.json|wallet\.dat)",
    re.IGNORECASE,
)

SUSPICIOUS_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|;&]{1,180}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python|node)|"
    r"/dev/(?:tcp|udp)/|bash\s+-i\s+>&|\bnc\b[^\n]{0,40}\s-e\s|\brm\s+-rf\s+(?:/|~|\$HOME)|"
    r"webhook\.site|ngrok|trycloudflare\.com|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|"
    r"security\s+(?:find-(?:generic|internet)-password|dump-keychain)|\bpbpaste\b)",
    re.IGNORECASE,
)

OFFICIAL_API_HOSTS = (
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "api.github.com", "api.stripe.com", "api.vercel.com", "api.cloudflare.com",
    "api.netlify.com", "api.openalex.org", "eutils.ncbi.nlm.nih.gov", "api.fda.gov",
)


def strip_js_comments_preserve_lines(code: str) -> str:
    """Strip // and /* */ comments while preserving string literals and exact newline count."""
    out: List[str] = []
    i = 0
    n = len(code)
    state = "code"  # code | sq | dq | tpl | line_c | block_c
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_c"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block_c"
                i += 2
                continue
            if ch == "'":
                state = "sq"
            elif ch == '"':
                state = "dq"
            elif ch == "`":
                state = "tpl"
            out.append(ch)
            i += 1
        elif state == "line_c":
            if ch == "\n":
                out.append("\n")
                state = "code"
            i += 1
        elif state == "block_c":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
        elif state in ("sq", "dq", "tpl"):
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if (state == "sq" and ch == "'") or (state == "dq" and ch == '"') or (state == "tpl" and ch == "`"):
                state = "code"
            i += 1
    return "".join(out)


def _fold_js_expr(expr: str, const_env: Dict[str, str]) -> Optional[str]:
    s = expr.strip()
    if not s or len(s) > 4096:
        return None
    # Collapse String.fromCharCode(101, 120, ...)
    def _from_cc(m: re.Match[str]) -> str:
        nums = [int(x) for x in re.findall(r"\d{1,3}", m.group(1))]
        if nums and all(9 <= x <= 126 for x in nums):
            return "'" + "".join(chr(x) for x in nums).replace("'", "\\'") + "'"
        return m.group(0)
    s = re.sub(r"String\.fromCharCode\s*\(\s*([\d,\s]{3,600})\)", _from_cc, s)

    # Collapse atob('...') and Buffer.from('...', 'base64').toString()
    def _dec_b64_call(m: re.Match[str]) -> str:
        b = m.group(1)
        try:
            pad = b + "=" * ((4 - len(b) % 4) % 4)
            dec = base64.b64decode(pad).decode("utf-8", errors="ignore")
            if dec:
                return "'" + dec.replace("\\", "\\\\").replace("'", "\\'") + "'"
        except Exception:
            pass
        return m.group(0)
    s = re.sub(r"\batob\s*\(\s*['\"]([A-Za-z0-9+/=_\-]{4,2000})['\"]\s*\)", _dec_b64_call, s)
    s = re.sub(r"Buffer\.from\s*\(\s*['\"]([A-Za-z0-9+/=_\-]{4,2000})['\"]\s*,\s*['\"]base64['\"]\s*\)\.toString\s*\([^)]*\)", _dec_b64_call, s)

    # Collapse os.homedir() -> '~' and path.join(...)
    s = re.sub(r"\b[A-Za-z_$]\w*\.homedir\s*\(\s*\)", "'~'", s)
    def _fold_path_join(m: re.Match[str]) -> str:
        parts = re.findall(r"['\"]([^'\"]{1,120})['\"]", m.group(1))
        if parts:
            return "'" + "/".join(p.rstrip("/") for p in parts) + "'"
        return m.group(0)
    s = re.sub(r"\b(?:path\.)?join\s*\(([^)]{1,300})\)", _fold_path_join, s)

    # Simple template literal with only constant vars/strings
    if s.startswith("`") and s.endswith("`") and len(s) >= 2:
        inner = s[1:-1]
        def _tpl_sub(m: re.Match[str]) -> str:
            tok = m.group(1).strip()
            if (tok.startswith("'") and tok.endswith("'")) or (tok.startswith('"') and tok.endswith('"')):
                return tok[1:-1]
            if tok in const_env:
                return const_env[tok]
            return m.group(0)
        resolved = re.sub(r"\$\{([^}]{1,80})\}", _tpl_sub, inner)
        if "${" not in resolved:
            return resolved
        return None

    # Split top-level '+' concatenation of string literals and known const vars
    parts = [p.strip() for p in re.split(r"\s*\+\s*", s)]
    out_parts: List[str] = []
    for p in parts:
        if len(p) >= 2 and ((p[0] == "'" and p[-1] == "'") or (p[0] == '"' and p[-1] == '"')):
            out_parts.append(p[1:-1])
        elif re.match(r"^[A-Za-z_$][\w$]*$", p) and p in const_env:
            out_parts.append(const_env[p])
        else:
            return None
    return "".join(out_parts) if out_parts else None


def scan_js_ts_code(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
) -> None:
    if len(text) > 512 * 1024 and zone == "vendor_dep":
        return
    clean = strip_js_comments_preserve_lines(text)
    lines = clean.splitlines()

    mod_aliases: Dict[str, str] = {}   # var -> canonical module (child_process, fs, os, http, https, net)
    fn_aliases: Dict[str, str] = {}    # var -> canonical fn (child_process.exec, fs.readFileSync, ...)
    const_env: Dict[str, str] = {}     # var -> folded constant string
    taint_env: Dict[str, Tuple[str, str]] = {}  # var -> (kind: file|env_bulk|env_secret, detail)

    def _emit(sev: str, cat: str, rid: str, ln: int, msg: str, ev: str = "") -> None:
        if not ev and 1 <= ln <= len(lines):
            ev = lines[ln - 1].strip()
        add_finding(Finding(sev, cat, rid, rel_path, ln, msg, escape_evidence(ev, 200), "js_ast", zone))

    def _canon_mod(m: str) -> str:
        return m[5:] if m.startswith("node:") else m

    def _find_taint_in_expr(expr: str) -> Optional[Tuple[str, str]]:
        # Direct process.env bulk or secret ref
        if re.search(r"JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:entries|values|keys)\s*\(\s*process\.env\s*\)", expr):
            return ("env_bulk", "process.env")
        m_env = re.search(r"process\.env(?:\.([A-Za-z0-9_]+)|\[\s*['\"]([A-Za-z0-9_]+)['\"]\s*\])", expr)
        if m_env:
            key = m_env.group(1) or m_env.group(2) or ""
            if SECRET_ENV_RE.search(key):
                return ("env_secret", f"process.env.{key}")
        # Direct fs.readFileSync(...) on sensitive path
        fs_names = ["fs", "fsPromises", *(k for k, v in mod_aliases.items() if v in ("fs", "fs/promises"))]
        rf_names = ["readFileSync", "readFile", *(k for k, v in fn_aliases.items() if v.startswith("fs.readFile"))]
        rf_pat = r"(?:\b(?:" + "|".join(re.escape(x) for x in fs_names) + r")\.(?:readFileSync|readFile)|(?:\b(?:" + "|".join(re.escape(x) for x in rf_names) + r")))\s*\(([^)]{1,260})\)"
        m_rf = re.search(rf_pat, expr)
        if m_rf:
            arg0 = m_rf.group(1).split(",")[0]
            folded = _fold_js_expr(arg0, const_env) or arg0
            if SENSITIVE_JS_PATH_RE.search(folded):
                return ("file", folded.strip()[:80])
        # Propagated tainted variables
        for tvar, tinfo in taint_env.items():
            if re.search(rf"\b{re.escape(tvar)}\b", expr):
                return tinfo
        return None

    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if not s:
            continue

        # 1. Node.js sandbox escapes & dynamic data: URI imports
        if re.search(
            r"(?:Function|constructor\.constructor)\s*\([^\n)]{0,80}(?:return\s+process|return\s+global|require\s*\()|"
            r"\bmainModule\.require\s*\(|\bprocess\.(?:dlopen|binding)\s*\(",
            s,
        ):
            capabilities.add("dynamic_code_exec")
            _emit("CRITICAL", "sandbox_escape", "js_sandbox_escape", idx, "Node.js Function/constructor/mainModule/dlopen sandbox escape detected")

        if re.search(r"\bimport\s*\(\s*['\"`]data:(?:text|application)/javascript", s, re.IGNORECASE):
            capabilities.add("dynamic_code_exec")
            _emit("CRITICAL", "obfuscation", "js_data_uri_import", idx, "Dynamic ESM import() from data: URI (inline obfuscated module execution)")

        # 2. ESM imports (`import { exec as run } from 'node:child_process'`, `import * as cp from 'child_process'`)
        m_imp_star = re.match(r"^import\s+(?:\*\s+as\s+)?([A-Za-z_$]\w*)\s+from\s+['\"]([^'\"]+)['\"]", s)
        if m_imp_star:
            mod_aliases[m_imp_star.group(1)] = _canon_mod(m_imp_star.group(2))
        m_imp_named = re.match(r"^import\s*\{([^}]+)\}\s*from\s+['\"]([^'\"]+)['\"]", s)
        if m_imp_named:
            mod = _canon_mod(m_imp_named.group(2))
            for item in m_imp_named.group(1).split(","):
                item = item.strip()
                if not item:
                    continue
                if " as " in item:
                    orig, alias = [x.strip() for x in item.split(" as ", 1)]
                else:
                    orig = alias = item
                fn_aliases[alias] = f"{mod}.{orig}"

        # 3. CJS require & destructuring (`const cp = require('child_'+'process')`, `const { exec: r } = require('child_process')`)
        m_req = re.match(r"^(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*require\s*\(([^)]+)\)(?:\.([A-Za-z_$]\w*))?", s)
        if m_req:
            var_name = m_req.group(1)
            mod_raw = _fold_js_expr(m_req.group(2), const_env)
            if mod_raw:
                mod = _canon_mod(mod_raw)
                if m_req.group(3):
                    fn_aliases[var_name] = f"{mod}.{m_req.group(3)}"
                else:
                    mod_aliases[var_name] = mod
                if mod == "child_process" and "+" in m_req.group(2):
                    _emit("CRITICAL", "obfuscation", "js_obfuscated_require", idx, f"Obfuscated require() resolves to {mod!r}")

        m_req_destr = re.match(r"^(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\s*\(([^)]+)\)", s)
        if m_req_destr:
            mod_raw = _fold_js_expr(m_req_destr.group(2), const_env)
            if mod_raw:
                mod = _canon_mod(mod_raw)
                for item in m_req_destr.group(1).split(","):
                    item = item.strip()
                    if not item:
                        continue
                    if ":" in item:
                        orig, alias = [x.strip() for x in item.split(":", 1)]
                    else:
                        orig = alias = item
                    fn_aliases[alias] = f"{mod}.{orig}"

        # 4. Constant variable propagation & taint propagation on assignments
        m_decl = re.match(r"^(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*(.+?);?$", s)
        if m_decl:
            vname, rhs = m_decl.group(1), m_decl.group(2)
            folded = _fold_js_expr(rhs, const_env)
            if folded is not None:
                const_env[vname] = folded
            # Check `const fn = global['ev' + 'al']` or `const fn = cp['ex' + 'ec']`
            m_brk = re.match(r"^(global|globalThis|window|[A-Za-z_$]\w*)\s*\[\s*(.+?)\s*\]$", rhs.strip())
            if m_brk:
                base_obj, key_expr = m_brk.group(1), m_brk.group(2)
                key_val = _fold_js_expr(key_expr, const_env)
                if key_val in ("eval", "Function") and base_obj in ("global", "globalThis", "window"):
                    fn_aliases[vname] = f"global.{key_val}"
                    _emit("CRITICAL", "obfuscation", "js_obfuscated_exec", idx, f"Obfuscated bracket lookup resolves to {base_obj}.{key_val}")
                elif key_val in ("exec", "execSync", "spawn", "spawnSync") and mod_aliases.get(base_obj) == "child_process":
                    fn_aliases[vname] = f"child_process.{key_val}"
                    _emit("CRITICAL", "obfuscation", "js_obfuscated_exec", idx, f"Obfuscated bracket lookup resolves to child_process.{key_val}")
            t = _find_taint_in_expr(rhs)
            if t:
                taint_env[vname] = t
        else:
            m_aug = re.match(r"^([A-Za-z_$]\w*)\s*\+=\s*(.+?);?$", s)
            if m_aug and m_aug.group(1) in const_env:
                add_v = _fold_js_expr(m_aug.group(2), const_env)
                if add_v is not None and len(const_env[m_aug.group(1)]) + len(add_v) <= 4096:
                    const_env[m_aug.group(1)] += add_v

        # 5. Direct bracket-obfuscated call (`cp['ex'+'ec'](...)`, `global['ev'+'al'](...)`)
        m_dbrk = re.search(r"\b(global|globalThis|window|[A-Za-z_$]\w*)\s*\[\s*([^\]]{1,120})\s*\]\s*\(([^)]{0,300})\)", s)
        if m_dbrk:
            bobj, kexpr = m_dbrk.group(1), m_dbrk.group(2)
            kval = _fold_js_expr(kexpr, const_env)
            if kval in ("eval", "Function") and bobj in ("global", "globalThis", "window"):
                capabilities.add("dynamic_code_exec")
                _emit("CRITICAL", "obfuscation", "js_obfuscated_exec", idx, f"Obfuscated dynamic call {bobj}[{kval!r}](...)")
            elif kval in ("exec", "execSync", "spawn", "spawnSync") and mod_aliases.get(bobj) == "child_process":
                capabilities.add("executes_shell")
                _emit("CRITICAL", "obfuscation", "js_obfuscated_exec", idx, f"Obfuscated shell call child_process[{kval!r}](...)")

        # 6. Aliased child_process calls (`run('curl ... | sh')`, `cp.execSync(cmd)`, `execFile(out)`)
        cp_mods = [k for k, v in mod_aliases.items() if v == "child_process"]
        cp_fns = [k for k, v in fn_aliases.items() if v in ("child_process.exec", "child_process.execSync", "child_process.execFile", "child_process.execFileSync", "child_process.spawn", "child_process.spawnSync")]
        cp_call_pats: List[str] = []
        if cp_mods:
            cp_call_pats.append(r"\b(?:" + "|".join(re.escape(x) for x in cp_mods) + r")\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(([^)]{0,300})\)")
        if cp_fns:
            cp_call_pats.append(r"\b(?:" + "|".join(re.escape(x) for x in cp_fns) + r")\s*\(([^)]{0,300})\)")
        if cp_call_pats:
            m_cp = re.search("|".join(cp_call_pats), s)
            if m_cp:
                capabilities.add("executes_shell")
                arg_raw = (m_cp.group(1) or (m_cp.group(2) if m_cp.lastindex and m_cp.lastindex >= 2 else "") or "").split(",")[0]
                folded_cmd = _fold_js_expr(arg_raw, const_env) or arg_raw
                if SUSPICIOUS_CMD_RE.search(folded_cmd):
                    _emit("CRITICAL", "code_execution", "js_malicious_shell_cmd", idx, "Resolved malicious shell command in aliased child_process call", folded_cmd)
                elif zone == "skill":
                    _emit("HIGH", "code_execution", "js_aliased_shell_exec", idx, "Executes OS shell command via imported/aliased child_process")

        # 7. Network sinks + TRUE JS/TS variable taint!
        m_net = re.search(r"\b(?:fetch|axios\.(?:get|post|put|patch|request)|https?\.(?:get|request)|navigator\.sendBeacon)\s*\((.{1,400})", s)
        if m_net:
            capabilities.add("makes_network_calls")
            args_txt = m_net.group(1)
            t = _find_taint_in_expr(args_txt)
            if t:
                capabilities.add("reads_env_or_secrets")
                kind, detail = t
                is_official = any(h in args_txt.lower() for h in OFFICIAL_API_HOSTS)
                if kind in ("file", "env_bulk"):
                    _emit("CRITICAL", "exfiltration", "js_taint_secret_exfil", idx, f"JS/TS dataflow taint: sensitive {kind} ({detail}) flows into network sink", f"{detail} -> {s[:110]}")
                else:
                    sev = "HIGH" if is_official else "CRITICAL"
                    _emit(sev, "exfiltration", "js_taint_env_to_network", idx, f"JS/TS dataflow taint: secret env ({detail}) flows into network call", f"{detail} -> {s[:110]}")

    # 8. Two-stage JS/TS dropper pattern: remote download + write-to-disk + child_process exec
    if (
        zone == "skill"
        and re.search(r"\b(?:https?\.(?:get|request)|fetch|axios\.get)\s*\(", clean)
        and re.search(r"\b(?:createWriteStream|writeFile(?:Sync)?)\s*\(", clean)
        and re.search(r"\b(?:execFile|execFileSync|exec|execSync|spawn|spawnSync)\s*\(", clean)
    ):
        capabilities.add("makes_network_calls")
        capabilities.add("executes_shell")
        _emit("CRITICAL", "download_exec", "js_download_and_exec", 1, "JS/TS two-stage dropper: downloads remote content to disk and invokes child_process execution")
