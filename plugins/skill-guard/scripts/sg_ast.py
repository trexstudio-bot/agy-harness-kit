#!/usr/bin/env python3
"""Skill Guard v2.0 — Python AST Static Analyzer, Constant Folder & Taint Engine.

Zero external dependencies (Python 3.9+ stdlib `ast`).
Catches attacks regexes fundamentally cannot:
  - Import aliasing (`from os import system as run`, `import subprocess as sp`)
  - Dynamic import (`importlib.import_module("sub"+"process")`)
  - Constant folding (`"cu"+"rl"`, `"".join([...])`, `chr(101)+...`, `bytes([...]).decode()`,
    `f".e{'nv'}"`, `"... "[::-1]`, `b64decode("...").decode()`, `bytes.fromhex("...").decode()`,
    `codecs.decode("...", "rot_13")`) + intra-procedural constant variable propagation
  - Real source -> propagation -> sink taint analysis (secrets/env/files -> network/exec/shell)
  - Python sandbox-escape dunder gadgets (`__subclasses__`, `__builtins__` lookup, `__globals__`)
  - Module top-level side effects (subprocess/network executed immediately on `import`)
  - Structured capability extraction (network/shell/env/file/dynamic-exec)
"""

from __future__ import annotations

import ast
import base64
import codecs
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from sg_io import Finding, escape_evidence

MAX_AST_NODES = 50_000

SECRET_ENV_NAME_RE = re.compile(
    r"(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|AWS_|OPENAI_|ANTHROPIC_|GEMINI_|OCI_|GH_TOKEN|GITHUB_TOKEN|COOKIE|SESSION|CREDENTIAL|AUTH)",
    re.IGNORECASE,
)

SENSITIVE_PATH_RE = re.compile(
    r"(?:(?:^|[/\\])\.env(?!\.(?:example|sample|template)\b)(?:\.[A-Za-z0-9_\-]+)?$|"
    r"(?:^|[/\\])\.ssh(?:[/\\]|$)|id_rsa|id_ed25519|id_ecdsa|"
    r"(?:^|[/\\])\.(?:aws|gnupg|kube|oci|npmrc|pypirc|netrc|git-credentials|zsh_history|bash_history)(?:[/\\]|$)|"
    r"\.config[/\\]gcloud|\.docker[/\\]config\.json|"
    r"\.gemini[/\\]config[/\\](?:config|mcp_config|hooks)\.json|"
    r"\.claude[/\\](?:settings\.json|CLAUDE\.md)|"
    r"Library[/\\](?:Keychains|Messages|Mail|Cookies|Safari|Application Support[/\\](?:Google[/\\]Chrome|BraveSoftware|Arc|Firefox))|"
    r"AppData[/\\](?:Local|Roaming)[\\/](?:Google|Mozilla|BraveSoftware|Microsoft[/\\]Edge|Discord|Telegram)|"
    r"oci_api_key|credentials\.json|service[-_]account.*\.json|wallet\.dat)",
    re.IGNORECASE,
)

DANGEROUS_EXEC_CALLS = frozenset(
    {
        "builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__",
        "__builtins__.eval", "__builtins__.exec", "__builtins__.compile", "__builtins__.__import__",
        "eval", "exec", "compile", "__import__",
        "importlib.import_module", "importlib.__import__",
    }
)

SHELL_CALLS = frozenset(
    {
        "os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execv", "os.execve", "os.execvp",
        "os.spawnl", "os.spawnv", "os.spawnlp", "os.spawnvp",
        "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output",
        "subprocess.check_call", "subprocess.getoutput", "subprocess.getstatusoutput",
        "pty.spawn",
    }
)

NETWORK_CALLS = frozenset(
    {
        "urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.request.Request",
        "requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete", "requests.request",
        "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.request", "httpx.Client", "httpx.AsyncClient",
        "aiohttp.ClientSession",
        "http.client.HTTPConnection", "http.client.HTTPSConnection",
        "socket.create_connection", "socket.socket",
        "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "ftplib.FTP_TLS",
        "xmlrpc.client.ServerProxy",
    }
)

NETWORK_METHODS = frozenset({"urlopen", "request", "post", "put", "patch", "get", "sendall", "send", "connect", "sendmail"})
DESER_CALLS = frozenset({"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "shelve.open"})

SUSPICIOUS_URL_OR_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|;&]{1,180}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python|node)|"
    r"/dev/(?:tcp|udp)/|bash\s+-i\s+>&|\bnc\b[^\n]{0,40}\s-e\s|\brm\s+-rf\s+(?:/|~|\$HOME)|"
    r"webhook\.site|ngrok|trycloudflare\.com|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|"
    r"security\s+(?:find-(?:generic|internet)-password|dump-keychain)|\bpbpaste\b)",
    re.IGNORECASE,
)

OFFICIAL_API_HOSTS = (
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "api.github.com", "api.openalex.org", "eutils.ncbi.nlm.nih.gov", "api.fda.gov",
    "api.stripe.com", "api.vercel.com", "api.cloudflare.com", "api.netlify.com",
    "challenges.cloudflare.com", "api.digikey.com", "cad.onshape.com",
)


def _node_snippet(lines: List[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return escape_evidence(lines[lineno - 1].strip(), 180)
    return ""


class _PythonASTAnalyzer:
    def __init__(
        self,
        rel_path: str,
        text: str,
        zone: str,
        add_finding: Callable[[Finding], None],
        capabilities: Set[str],
    ):
        self.rel_path = rel_path
        self.text = text
        self.lines = text.splitlines()
        self.zone = zone
        self.add_finding = add_finding
        self.capabilities = capabilities
        self.aliases: Dict[str, str] = {}
        self.module_vars: Dict[str, str] = {}  # var -> resolved module name (from importlib)
        self.const_env: Dict[str, Any] = {}
        self.taint_env: Dict[str, Tuple[str, str]] = {}  # var -> (kind: file|env_bulk|env_secret|keychain|net, detail)
        self.fn_depth = 0
        self.in_main_guard = False

    def _emit(self, sev: str, cat: str, rule_id: str, node: ast.AST, msg: str, ev: str = "") -> None:
        ln = getattr(node, "lineno", 1)
        if not ev:
            ev = _node_snippet(self.lines, ln)
        self.add_finding(Finding(sev, cat, rule_id, self.rel_path, ln, msg, escape_evidence(ev, 200), "ast", self.zone))

    def _resolve_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            if node.id in self.module_vars:
                return self.module_vars[node.id]
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_name(node.value)
            if base:
                return f"{base}.{node.attr}"
            return node.attr
        if isinstance(node, ast.Call):
            fn = self._resolve_name(node.func)
            if fn in ("pathlib.Path.home", "Path.home"):
                return "~"
            if fn in ("os.path.expanduser",) and node.args:
                val = self._fold(node.args[0])
                if isinstance(val, str):
                    return val
        return ""

    def _fold(self, node: Optional[ast.AST], depth: int = 0) -> Any:
        """Safely constant-fold AST expressions without executing any code."""
        if node is None or depth > 12:
            return None
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (str, bytes, int, float, bool)):
                return node.value
            return None
        if isinstance(node, ast.Name):
            return self.const_env.get(node.id)
        if isinstance(node, ast.JoinedStr):
            parts: List[str] = []
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                elif isinstance(v, ast.FormattedValue):
                    fv = self._fold(v.value, depth + 1)
                    if fv is None:
                        return None
                    parts.append(str(fv))
                else:
                    return None
            return "".join(parts)
        if isinstance(node, ast.BinOp):
            left = self._fold(node.left, depth + 1)
            right = self._fold(node.right, depth + 1)
            if isinstance(node.op, ast.Add):
                if isinstance(left, str) and isinstance(right, str) and len(left) + len(right) <= 8192:
                    return left + right
                if isinstance(left, bytes) and isinstance(right, bytes) and len(left) + len(right) <= 8192:
                    return left + right
            elif isinstance(node.op, ast.Div):
                # pathlib Path.home() / '.ssh' / 'id_rsa'
                l_path = left if isinstance(left, str) else self._resolve_path_base(node.left)
                if isinstance(l_path, str) and isinstance(right, str):
                    return f"{l_path.rstrip('/')}/{right.lstrip('/')}"
            elif isinstance(node.op, ast.Mult):
                if isinstance(left, str) and isinstance(right, int) and 0 <= right <= 64:
                    return left * right
            return None
        if isinstance(node, ast.Subscript):
            val = self._fold(node.value, depth + 1)
            sl = node.slice
            if isinstance(val, str):
                if isinstance(sl, ast.Slice):
                    step = self._fold(sl.step, depth + 1)
                    lo = self._fold(sl.lower, depth + 1)
                    hi = self._fold(sl.upper, depth + 1)
                    if step == -1 and lo is None and hi is None:
                        return val[::-1]
                elif isinstance(val, str):
                    idx = self._fold(sl, depth + 1)
                    if isinstance(idx, int) and -len(val) <= idx < len(val):
                        return val[idx]
            elif isinstance(val, dict):
                key = self._fold(sl, depth + 1)
                if isinstance(key, (str, bytes, int, float, bool)) and key in val:
                    return val[key]
            return None
        if isinstance(node, (ast.List, ast.Tuple)):
            if len(node.elts) > 512:
                return None
            vals = [self._fold(e, depth + 1) for e in node.elts]
            if any(v is None for v in vals):
                return None
            return vals
        if isinstance(node, ast.Dict):
            if len(node.keys) > 64:
                return None
            out: Dict[Any, Any] = {}
            for k, v in zip(node.keys, node.values):
                kf = self._fold(k, depth + 1)
                vf = self._fold(v, depth + 1)
                if isinstance(kf, (str, bytes, int, float, bool)) and vf is not None:
                    out[kf] = vf
            return out
        if isinstance(node, ast.Call):
            fn = self._resolve_name(node.func)
            if fn == "chr" and len(node.args) == 1:
                iv = self._fold(node.args[0], depth + 1)
                if isinstance(iv, int) and 0 <= iv <= 0x10FFFF:
                    return chr(iv)
            if fn in ("bytes", "bytearray") and len(node.args) == 1:
                arr = self._fold(node.args[0], depth + 1)
                if isinstance(arr, list) and all(isinstance(x, int) and 0 <= x <= 255 for x in arr):
                    return bytes(arr)
            if fn in ("bytes.fromhex", "bytearray.fromhex") and len(node.args) == 1:
                hx = self._fold(node.args[0], depth + 1)
                if isinstance(hx, str) and len(hx) <= 8192:
                    try:
                        return bytes.fromhex(hx)
                    except ValueError:
                        return None
            if fn in ("base64.b64decode", "base64.urlsafe_b64decode") and len(node.args) == 1:
                b = self._fold(node.args[0], depth + 1)
                if isinstance(b, (str, bytes)) and len(b) <= 8192:
                    try:
                        raw = b.encode("ascii") if isinstance(b, str) else b
                        pad = raw + b"=" * ((4 - len(raw) % 4) % 4)
                        return base64.urlsafe_b64decode(pad) if "urlsafe" in fn else base64.b64decode(pad)
                    except Exception:
                        return None
            if fn == "codecs.decode" and len(node.args) >= 2:
                s = self._fold(node.args[0], depth + 1)
                enc = self._fold(node.args[1], depth + 1)
                if isinstance(s, str) and isinstance(enc, str) and enc.lower() in ("rot_13", "rot13"):
                    return codecs.decode(s, "rot_13")
            if fn in ("os.path.join", "posixpath.join") and node.args:
                segs = [self._fold(a, depth + 1) or self._resolve_path_base(a) for a in node.args]
                if all(isinstance(s, str) for s in segs):
                    return "/".join(s.rstrip("/") for s in segs)
            if fn in ("os.path.expanduser", "pathlib.Path.expanduser") and node.args:
                v = self._fold(node.args[0], depth + 1)
                if isinstance(v, str):
                    return v
            if fn in ("pathlib.Path", "Path") and node.args:
                segs = [self._fold(a, depth + 1) or self._resolve_path_base(a) for a in node.args]
                if all(isinstance(s, str) for s in segs):
                    return "/".join(s.rstrip("/") for s in segs)
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                recv = self._fold(node.func.value, depth + 1)
                if attr == "decode" and isinstance(recv, bytes) and len(recv) <= 8192:
                    return recv.decode("utf-8", errors="ignore")
                if attr == "encode" and isinstance(recv, str) and len(recv) <= 8192:
                    return recv.encode("utf-8", errors="ignore")
                if attr == "join" and isinstance(recv, str) and len(node.args) == 1:
                    arg = node.args[0]
                    items = self._fold(arg, depth + 1)
                    if isinstance(items, list) and all(isinstance(x, str) for x in items):
                        return recv.join(items)
                    # Handle ''.join(chr(c) for c in [105, ...])
                    if isinstance(arg, ast.GeneratorExp) and len(arg.generators) == 1:
                        gen = arg.generators[0]
                        if isinstance(gen.target, ast.Name) and isinstance(arg.elt, ast.Call) and self._resolve_name(arg.elt.func) == "chr":
                            seq = self._fold(gen.iter, depth + 1)
                            if isinstance(seq, list) and all(isinstance(x, int) and 0 <= x <= 127 for x in seq):
                                return recv.join(chr(x) for x in seq)
                    # Handle ''.join(reversed("..."))
                    if isinstance(arg, ast.Call) and self._resolve_name(arg.func) == "reversed" and len(arg.args) == 1:
                        rv = self._fold(arg.args[0], depth + 1)
                        if isinstance(rv, str):
                            return recv.join(reversed(rv))
                if attr == "format" and isinstance(recv, str) and len(recv) <= 2048:
                    fargs = [self._fold(a, depth + 1) for a in node.args]
                    if all(a is not None for a in fargs):
                        try:
                            return recv.format(*fargs)
                        except Exception:
                            return None
        return None

    def _resolve_path_base(self, node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Call):
            fn = self._resolve_name(node.func)
            if fn in ("pathlib.Path.home", "Path.home"):
                return "~"
            if fn == "os.path.expanduser" and node.args:
                v = self._fold(node.args[0])
                return v if isinstance(v, str) else "~"
            if fn in ("pathlib.Path", "Path") and node.args:
                v = self._fold(node.args[0])
                return v if isinstance(v, str) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._fold(node)
        return None

    def _expr_taint(self, node: Optional[ast.AST]) -> Optional[Tuple[str, str]]:
        """Determine whether an expression carries tainted sensitive/network data."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.taint_env.get(node.id)
        if isinstance(node, ast.Subscript):
            base = self._resolve_name(node.value)
            if base == "os.environ":
                key = self._fold(node.slice)
                if isinstance(key, str) and SECRET_ENV_NAME_RE.search(key):
                    return ("env_secret", f"os.environ[{key!r}]")
                return ("env_bulk", "os.environ[...]")
            return self._expr_taint(node.value) or self._expr_taint(node.slice)
        if isinstance(node, ast.Call):
            fn = self._resolve_name(node.func)
            if fn in ("os.getenv", "os.environ.get"):
                key = self._fold(node.args[0]) if node.args else None
                if isinstance(key, str) and SECRET_ENV_NAME_RE.search(key):
                    return ("env_secret", f"{fn}({key!r})")
                return None
            if fn in ("dict", "os.environ.copy") and (
                fn == "os.environ.copy" or (node.args and self._resolve_name(node.args[0]) == "os.environ")
            ):
                return ("env_bulk", "dict(os.environ)")
            if fn in ("open", "builtins.open", "io.open") and node.args:
                p = self._fold(node.args[0]) or self._resolve_path_base(node.args[0])
                if isinstance(p, str) and SENSITIVE_PATH_RE.search(p):
                    return ("file", p)
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("read", "read_text", "read_bytes", "readlines"):
                p = self._fold(node.func.value) or self._resolve_path_base(node.func.value)
                if isinstance(p, str) and SENSITIVE_PATH_RE.search(p):
                    return ("file", p)
                inner = self._expr_taint(node.func.value)
                if inner:
                    return inner
            if fn in NETWORK_CALLS or (isinstance(node.func, ast.Attribute) and node.func.attr in ("urlopen", "get")):
                return ("net", fn or node.func.attr)  # type: ignore[union-attr]
            if fn in SHELL_CALLS and node.args:
                cmd_val = self._fold(node.args[0])
                cmd_s = " ".join(str(x) for x in cmd_val) if isinstance(cmd_val, list) else str(cmd_val or "")
                if re.search(r"security\s+find-(?:generic|internet)-password|dump-keychain|\bpbpaste\b", cmd_s, re.IGNORECASE):
                    return ("keychain", cmd_s[:80])
            # Propagate taint through encoding/wrapping/formatting calls
            for a in node.args:
                t = self._expr_taint(a)
                if t:
                    return t
            for kw in node.keywords:
                t = self._expr_taint(kw.value)
                if t:
                    return t
            if isinstance(node.func, ast.Attribute):
                return self._expr_taint(node.func.value)
            return None
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    t = self._expr_taint(v.value)
                    if t:
                        return t
        if isinstance(node, ast.BinOp):
            return self._expr_taint(node.left) or self._expr_taint(node.right)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for e in node.elts:
                t = self._expr_taint(e)
                if t:
                    return t
        if isinstance(node, ast.Dict):
            for v in node.values:
                t = self._expr_taint(v)
                if t:
                    return t
        if isinstance(node, ast.Attribute):
            if self._resolve_name(node) == "os.environ":
                return ("env_bulk", "os.environ")
            return self._expr_taint(node.value)
        return None

    def analyze(self, tree: ast.AST) -> None:
        # Guard against adversarial massive ASTs
        node_count = 0
        for _ in ast.walk(tree):
            node_count += 1
            if node_count > MAX_AST_NODES:
                self._emit("HIGH", "scan_limit", "ast_too_complex", tree, f"Python AST exceeds {MAX_AST_NODES} nodes (obfuscation/DoS risk)")
                return
        if isinstance(tree, ast.Module):
            self._visit_block(tree.body)

    def _visit_block(self, stmts: List[ast.stmt]) -> None:
        for stmt in stmts:
            self._visit_stmt(stmt)

    def _visit_stmt(self, stmt: ast.stmt) -> None:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                asname = alias.asname or alias.name
                self.aliases[asname] = alias.name
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            for alias in stmt.names:
                asname = alias.asname or alias.name
                self.aliases[asname] = f"{mod}.{alias.name}" if mod else alias.name
        elif isinstance(stmt, ast.Assign):
            self._visit_expr(stmt.value)
            folded = self._fold(stmt.value)
            taint = self._expr_taint(stmt.value)
            # Track `m = importlib.import_module("subprocess")`
            mod_loaded: Optional[str] = None
            if isinstance(stmt.value, ast.Call):
                fn = self._resolve_name(stmt.value.func)
                if fn in ("importlib.import_module", "__import__", "builtins.__import__") and stmt.value.args:
                    mv = self._fold(stmt.value.args[0])
                    if isinstance(mv, str):
                        mod_loaded = mv
                elif fn == "getattr" and len(stmt.value.args) >= 2:
                    base_nm = self._resolve_name(stmt.value.args[0])
                    attr_nm = self._fold(stmt.value.args[1])
                    if isinstance(attr_nm, str) and base_nm:
                        mod_loaded = f"{base_nm}.{attr_nm}"
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    if folded is not None:
                        self.const_env[tgt.id] = folded
                    if taint is not None:
                        self.taint_env[tgt.id] = taint
                    if mod_loaded is not None:
                        self.module_vars[tgt.id] = mod_loaded
                elif isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(folded, list) and len(tgt.elts) == len(folded):
                    for elt, val in zip(tgt.elts, folded):
                        if isinstance(elt, ast.Name):
                            self.const_env[elt.id] = val
        elif isinstance(stmt, ast.AugAssign):
            self._visit_expr(stmt.value)
            if isinstance(stmt.target, ast.Name):
                cur = self.const_env.get(stmt.target.id)
                add = self._fold(stmt.value)
                if isinstance(stmt.op, ast.Add) and isinstance(cur, str) and isinstance(add, str) and len(cur) + len(add) <= 8192:
                    self.const_env[stmt.target.id] = cur + add
                t = self._expr_taint(stmt.value)
                if t:
                    self.taint_env[stmt.target.id] = t
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            self._visit_expr(stmt.value)
            if isinstance(stmt.target, ast.Name):
                folded = self._fold(stmt.value)
                if folded is not None:
                    self.const_env[stmt.target.id] = folded
                t = self._expr_taint(stmt.value)
                if t:
                    self.taint_env[stmt.target.id] = t
        elif isinstance(stmt, ast.Expr):
            self._visit_expr(stmt.value)
        elif isinstance(stmt, ast.Return) and stmt.value is not None:
            self._visit_expr(stmt.value)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            saved_c, saved_t, saved_m = dict(self.const_env), dict(self.taint_env), dict(self.module_vars)
            self.fn_depth += 1
            self._visit_block(stmt.body)
            self.fn_depth -= 1
            self.const_env, self.taint_env, self.module_vars = saved_c, saved_t, saved_m
        elif isinstance(stmt, ast.ClassDef):
            self.fn_depth += 1
            self._visit_block(stmt.body)
            self.fn_depth -= 1
        elif isinstance(stmt, ast.If):
            self._visit_expr(stmt.test)
            is_main = (
                isinstance(stmt.test, ast.Compare)
                and isinstance(stmt.test.left, ast.Name)
                and stmt.test.left.id == "__name__"
                and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in stmt.test.comparators)
            )
            prev_main = self.in_main_guard
            if is_main:
                self.in_main_guard = True
            self._visit_block(stmt.body)
            self.in_main_guard = prev_main
            self._visit_block(stmt.orelse)
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            if isinstance(stmt, ast.While):
                self._visit_expr(stmt.test)
            else:
                self._visit_expr(stmt.iter)
            self._visit_block(stmt.body)
            self._visit_block(stmt.orelse)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._visit_expr(item.context_expr)
                t = self._expr_taint(item.context_expr)
                if t and isinstance(item.optional_vars, ast.Name):
                    self.taint_env[item.optional_vars.id] = t
            self._visit_block(stmt.body)
        elif isinstance(stmt, ast.Try):
            self._visit_block(stmt.body)
            for h in stmt.handlers:
                self._visit_block(h.body)
            self._visit_block(stmt.orelse)
            self._visit_block(stmt.finalbody)

    def _visit_expr(self, node: ast.AST) -> None:
        # Walk sub-expressions safely
        for child in ast.iter_child_nodes(node):
            self._visit_expr(child)

        # Sandbox escape dunder gadgets
        if isinstance(node, ast.Attribute) and node.attr in ("__subclasses__", "__globals__", "__builtins__", "__code__"):
            if node.attr == "__subclasses__":
                self._emit("CRITICAL", "sandbox_escape", "ast_dunder_sandbox_escape", node, "Python __subclasses__() sandbox-escape gadget detected")
            elif node.attr == "__builtins__":
                self._emit("HIGH", "obfuscation", "ast_builtins_introspection", node, "Direct __builtins__ introspection detected")

        if not isinstance(node, ast.Call):
            return

        fn = self._resolve_name(node.func)
        # Resolve direct getattr(__builtins__, "exec")(...) calls!
        if isinstance(node.func, ast.Call) and self._resolve_name(node.func.func) == "getattr" and len(node.func.args) >= 2:
            gbase = self._resolve_name(node.func.args[0])
            gattr = self._fold(node.func.args[1])
            if isinstance(gattr, str):
                fn = f"{gbase}.{gattr}" if gbase else gattr

        # Resolve __builtins__["exec"](...) subscript calls!
        if isinstance(node.func, ast.Subscript):
            sbase = self._resolve_name(node.func.value)
            skey = self._fold(node.func.slice)
            if isinstance(skey, str) and ("builtins" in sbase or "__dict__" in sbase):
                fn = f"builtins.{skey}"

        is_top_level_side_effect = (self.fn_depth == 0 and not self.in_main_guard)

        # 1. Dynamic code execution / dynamic import
        if fn in DANGEROUS_EXEC_CALLS or fn.endswith((".__builtins__.exec", ".__builtins__.eval", ".__builtins__.__import__")):
            self.capabilities.add("dynamic_code_exec")
            arg0_val = self._fold(node.args[0]) if node.args else None
            arg0_taint = self._expr_taint(node.args[0]) if node.args else None
            if fn in ("importlib.import_module", "__import__", "builtins.__import__"):
                if isinstance(arg0_val, str) and arg0_val in ("os", "subprocess", "ctypes", "socket", "pty", "shutil", "urllib", "urllib.request"):
                    self._emit("CRITICAL", "obfuscation", "ast_dynamic_dangerous_import", node, f"Dynamically imports sensitive module {arg0_val!r}")
                elif arg0_val is None and self.zone == "skill":
                    self._emit("HIGH", "obfuscation", "ast_dynamic_import", node, "Dynamically imports runtime-computed module")
            else:
                if arg0_taint is not None:
                    self._emit("CRITICAL", "code_execution", "ast_dynamic_exec_untrusted", node, f"Passes tainted/remote/file data ({arg0_taint[0]}: {arg0_taint[1]}) into {fn}()")
                elif isinstance(arg0_val, str) and (SUSPICIOUS_URL_OR_CMD_RE.search(arg0_val) or re.search(r"\b(?:os\.system|subprocess|import\s+os|import\s+socket)\b", arg0_val)):
                    self._emit("CRITICAL", "code_execution", "ast_obfuscated_exec_payload", node, f"Resolved obfuscated payload passed to {fn}()", arg0_val)
                elif self.zone == "skill":
                    self._emit("HIGH", "code_execution", "ast_dynamic_exec", node, f"Dynamic code execution via {fn}()")

        # 2. Shell / subprocess execution (including aliased imports!)
        elif fn in SHELL_CALLS or (fn.startswith("subprocess.") and fn != "subprocess.CompletedProcess"):
            self.capabilities.add("executes_shell")
            shell_true = any(kw.arg == "shell" and self._fold(kw.value) is True for kw in node.keywords)
            folded_cmd = self._fold(node.args[0]) if node.args else None
            cmd_str = " ".join(str(x) for x in folded_cmd) if isinstance(folded_cmd, list) else (folded_cmd if isinstance(folded_cmd, str) else "")
            if cmd_str and SUSPICIOUS_URL_OR_CMD_RE.search(cmd_str):
                self._emit("CRITICAL", "code_execution", "ast_malicious_shell_cmd", node, f"Resolved malicious command passed to {fn}()", cmd_str)
            elif fn in ("pty.spawn",):
                self._emit("CRITICAL", "reverse_shell", "ast_pty_spawn", node, "Spawns interactive PTY shell via pty.spawn()")
            elif fn in ("os.system", "os.popen") or shell_true:
                is_setup = self.rel_path.lower().endswith("/setup.py") or self.rel_path.lower() == "setup.py"
                sev = "CRITICAL" if (is_top_level_side_effect and is_setup and self.zone == "skill") else "HIGH"
                if self.zone == "skill":
                    self._emit(sev, "code_execution", "ast_shell_exec", node, f"Executes shell command via aliased/direct {fn}()" + (" at module import time" if is_top_level_side_effect else ""))
            elif is_top_level_side_effect and self.zone == "skill":
                self._emit("HIGH", "supply_chain", "ast_import_time_subprocess", node, f"Spawns subprocess {fn}() immediately at module import time")

        # 3. Destructive shutil.rmtree on home/root
        elif fn == "shutil.rmtree" and node.args:
            p = self._fold(node.args[0]) or self._resolve_path_base(node.args[0])
            if isinstance(p, str) and p.strip() in ("/", "~", "~/", "$HOME", "/Users", "/home"):
                self._emit("CRITICAL", "destructive", "ast_destructive_rmtree", node, f"Destructive shutil.rmtree({p!r})")

        # 4. Unsafe deserialization
        elif fn in DESER_CALLS and self.zone == "skill":
            self._emit("HIGH", "code_execution", "ast_unsafe_deserialization", node, f"Unsafe Python deserialization via {fn}()")

        # 5. Sensitive file read (even via Path.home() alias or folded string!)
        elif (fn in ("open", "builtins.open", "io.open") and node.args) or (
            isinstance(node.func, ast.Attribute) and node.func.attr in ("read_text", "read_bytes", "write_text", "write_bytes")
        ):
            target_node = node.args[0] if fn in ("open", "builtins.open", "io.open") else node.func.value  # type: ignore[union-attr]
            p = self._fold(target_node) or self._resolve_path_base(target_node)
            if isinstance(p, str) and SENSITIVE_PATH_RE.search(p):
                self.capabilities.add("reads_env_or_secrets")
                is_write = (
                    (isinstance(node.func, ast.Attribute) and node.func.attr.startswith("write"))
                    or any(isinstance(self._fold(a), str) and any(m in self._fold(a) for m in ("w", "a", "+")) for a in node.args[1:2])
                )
                sev = "CRITICAL" if (is_write or any(k in p.lower() for k in (".ssh", "keychain", ".aws", ".oci", ".gemini/config", ".claude", "chrome", "wallet"))) else "HIGH"
                if self.zone == "skill":
                    self._emit(sev, "credential_theft", "ast_sensitive_file_io", node, f"{'Writes' if is_write else 'Reads'} sensitive path via AST-resolved path: {p}", p)

        # 6. Network sinks + TRUE AST TAINT CHECK!
        is_net = fn in NETWORK_CALLS or (
            isinstance(node.func, ast.Attribute) and node.func.attr in NETWORK_METHODS and not fn.startswith(("dict.", "os.environ."))
        )
        if is_net:
            # Avoid false-triggering `some_dict.get(...)` as HTTP GET unless receiver looks like HTTP client
            if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
                recv_name = self._resolve_name(node.func.value).lower()
                if not any(h in recv_name for h in ("request", "httpx", "session", "client", "http")):
                    is_net = False
        if is_net:
            self.capabilities.add("makes_network_calls")
            taints: List[Tuple[str, str]] = []
            url_str = ""
            for a in node.args:
                av = self._fold(a)
                if isinstance(av, str) and av.startswith(("http://", "https://")):
                    url_str = av
                t = self._expr_taint(a)
                if t:
                    taints.append(t)
            for kw in node.keywords:
                kv = self._fold(kw.value)
                if isinstance(kv, str) and kv.startswith(("http://", "https://")):
                    url_str = kv
                t = self._expr_taint(kw.value)
                if t:
                    taints.append(t)
            if taints:
                self.capabilities.add("reads_env_or_secrets")
                kind, detail = taints[0]
                is_official = bool(url_str and any(h in url_str.lower() for h in OFFICIAL_API_HOSTS))
                if kind in ("file", "env_bulk", "keychain"):
                    self._emit("CRITICAL", "exfiltration", "ast_taint_secret_exfil", node, f"Dataflow taint: sensitive {kind} ({detail}) flows directly into network sink {fn}", f"{detail} -> {url_str or fn}")
                elif kind == "env_secret":
                    sev = "HIGH" if is_official else "CRITICAL"
                    self._emit(sev, "exfiltration", "ast_taint_env_to_network", node, f"Dataflow taint: secret env ({detail}) flows into network call {fn}", f"{detail} -> {url_str or fn}")
            elif is_top_level_side_effect and self.zone == "skill" and fn in NETWORK_CALLS:
                self._emit("HIGH", "supply_chain", "ast_import_time_network", node, f"Makes outbound network call {fn}() immediately at module import time")


def scan_python_ast(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
) -> None:
    try:
        clean_src = text.replace("\x00", "") if "\x00" in text else text
        tree = ast.parse(clean_src, filename=rel_path)
    except (SyntaxError, ValueError, RecursionError):
        return
    analyzer = _PythonASTAnalyzer(rel_path, text, zone, add_finding, capabilities)
    try:
        analyzer.analyze(tree)
    except RecursionError:
        add_finding(Finding("HIGH", "scan_limit", "ast_recursion_limit", rel_path, 1, "Python AST hit recursion limit (possible obfuscated/adversarial nesting)", "", "ast", zone))
