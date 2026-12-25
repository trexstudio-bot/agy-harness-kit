#!/usr/bin/env python3
"""Global PreToolUse security, secret-read, BiDi/Trojan-Source, git-push SAST & anti-tampering gate (v3.8).

Python 3 standard library only (zero third-party dependencies).
Cross-platform (macOS / Linux / Windows) with keyword-gated lazy regex compilation
so routine commands stay ultra-fast (<26ms cold start).
- Tier 1 hard `deny`: destructive host ops (incl. rm flag combos, `--`, `find -delete`,
  `chmod/chown -R /`, base64-pipe-to-sh, `sh/bash -c` / `eval` unwrapping, shell var expansion,
  string-form `subprocess.run`), Docker escapes (incl. quoted `$HOME`, literal full-home mounts
  & .gemini/.oci), private keys & credential dirs (~/.ssh, ~/.aws, ~/.gnupg, ~/.oci, xargs/var
  indirection, join/fromhex), hardcoded live secrets (incl. `.env.example`, priority over Tier-2
  tamper), hidden Unicode BiDi / Tag smuggling (in both file writes and shell commands).
- Tier 2 `force_ask` (auto fail-closed `deny` under AGY_UNATTENDED=1): destructive Git,
  project .env / CLI creds, env dumps, code-safety anti-patterns (dedent + AST alias-aware for
  Python, multiline YAML `cap_add` for Compose), `git push` CodeMender-lite pre-flight scan
  (honoring `-C <repo>`, brand-new branches without `@{u}`, initial pushes & deleted test files),
  and case-insensitive Harness anti-tampering.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

from harness_config import HarnessConfig, global_config_path, load_config, tr, translate_verdict

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
PLUGINS_DIR = Path.home() / ".gemini" / "config" / "plugins"
_ACTIVE_CFG: HarnessConfig = HarnessConfig()


def _plugins_dir() -> Path:
    override = os.environ.get("AGY_PLUGINS_DIR", "").strip()
    return Path(override).expanduser() if override else PLUGINS_DIR


def _protected_plugin_paths() -> tuple[tuple[Path, str], ...]:
    pdir = _plugins_dir()
    items: list[tuple[Path, str]] = [
        (pdir / "agy-harness", "global agy-harness plugin"),
        (pdir / "context-mode", "global context-mode plugin"),
        (pdir / "skill-guard", "global skill-guard plugin"),
        (pdir.parent / "agy-harness.json", "global agy-harness user config"),
    ]
    gcfg = global_config_path()
    if gcfg != (pdir.parent / "agy-harness.json"):
        items.append((gcfg, "global agy-harness user config"))
    if PLUGIN_ROOT.parent.name != "plugins" and PLUGIN_ROOT != (pdir / "agy-harness"):
        items.insert(0, (PLUGIN_ROOT, "global agy-harness plugin"))
    return tuple(items)


PROTECTED_PLUGIN_PATHS: tuple[tuple[Path, str], ...] = _protected_plugin_paths()

PROTECTED_EXACT_FILES = {"agents.md", ".agents/hooks.json", ".agents/verify.json"}
PROTECTED_PREFIXES = ("scripts/agy_hooks/", "scripts/agy_hooks")

FILE_WRITE_TOOLS = {"edit_file", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content"}
FILE_READ_TOOLS = {"read_file", "view_file"}
SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".schema", ".dist", ".types")
PRIVATE_KEY_EXTS = (".pem", ".key", ".p12", ".pfx", ".jks")
HARD_DENY_EXACT_SECRET_BASENAMES = {".netrc", ".pypirc"}
FORCE_ASK_EXACT_SECRET_BASENAMES = {".npmrc", ".git-credentials", "credentials.json"}
HARD_DENY_SECRET_DIRS = {".ssh", ".aws", ".gnupg", ".oci"}
FORCE_ASK_SECRET_DIRS = {".kube"}

CODE_SAFETY_SKIP_EXTS = {".md", ".txt", ".rst", ".example", ".sample", ".template", ".lock"}
CODE_SAFETY_SKIP_DIRS = {"tests", "__tests__", "test", "fixtures", "mocks"}
CODE_SAFETY_SKIP_FILES = {"pre_tool_guard.py", "transcript_audit.py", "harness_audit.py", "test_harness.py"}
JS_TS_HTML_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html"}

SHELL_READ_CMDS = {
    "cat", "type", "gc", "get-content", "import-clixml", "certutil",
    "head", "tail", "less", "more", "nl", "bat", "strings", "base64",
    "xxd", "hexdump", "od", "pbcopy", "xclip", "xsel", "source", ".",
    "cp", "copy", "scp", "sed", "awk", "jq", "yq", "plutil", "cut",
    "tr", "sort", "uniq", "diff", "dd", "tar", "perl", "ruby", "php", "gzip", "zip", "rsync",
}
SHELL_SEARCH_CMDS = {"grep", "egrep", "fgrep", "rg", "select-string", "sls", "findstr"}
RUNNER_SCRIPT_CMDS = {"uv", "uvx", "python", "python3", "python.exe", "node", "node.exe", "npx"}
SHELL_LANGUAGES = {"", "shell", "sh", "bash", "zsh", "powershell", "pwsh", "cmd"}
MCP_GUARDED_TOOL_MARKERS = ("ctx_execute", "ctx_batch", "ctx_index", "ctx_upgrade")
PROJECT_MARKERS = (
    ".git", "AGENTS.md", "progress.md", "features.json",
    "package.json", "pyproject.toml", "pubspec.yaml", "go.mod", "Cargo.toml",
)

# --- Raw regex specs (lazy-compiled only when keyword pre-filters match) ---
_DESTRUCTIVE_TARGET_PAT = (
    r"[\"']?(?:/\*?/?|~(?:/\*?)?|\$HOME(?:/\*?)?|\$\{HOME\}(?:/\*?)?"
    r"|/(?:etc|usr|bin|sbin|System|var|root)(?:/[^\s;&|\"']*)?"
    r"|/(?:Users|home)(?:/\*?|/[^/\s;&|\"']+(?:/\*?)?)?)"
    r"[\"']?(?=\s|$|[;&|])"
)
_DESTRUCTIVE_HOST_KEYWORDS = (
    "rm", "remove-item", "del", "erase", "rd", "rmdir", "format-volume", "clear-disk",
    "curl", "wget", "iwr", "irm", "invoke-", "downloadfile", "powershell", "pwsh", "mkfs", "dd", ":()",
    "ri ", "ri\t", "-delete", "base64", "chmod", "chown",
)
_DESTRUCTIVE_HOST_SPECS: tuple[tuple[str, int, str, str], ...] = (
    (
        r"(?:^|[;&|()\s])(?:/(?:usr/)?bin/)?rm\s+"
        r"(?:-[a-zA-Z0-9-]+\s+)*"
        r"(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b"
        r"(?:\s+-[a-zA-Z0-9-]+)*"
        r"(?:\s+--)?"
        r"\s+" + _DESTRUCTIVE_TARGET_PAT,
        re.IGNORECASE,
        "Blocked destructive recursive host deletion (rm -r/-rf targeting root, home, user home, or core system path).",
        "攔截破壞性主機遞迴刪除指令（rm -r/-rf 指向系統根目錄、家目錄、用戶根目錄或核心系統路徑）。",
    ),
    (
        r"(?:^|[;&|()\s])(?:/(?:usr/)?bin/)?find\s+"
        + _DESTRUCTIVE_TARGET_PAT
        + r"[^\n;&|]*\s-delete(?:\s|$|[;&|])",
        re.IGNORECASE,
        "Blocked destructive `find <root/home> -delete` command.",
        "攔截破壞性 `find <根目錄/家目錄> -delete` 刪除指令。",
    ),
    (
        r"(?:^|[;&|()\s])(?:/(?:usr/)?bin/)?(?:chmod|chown)\s+(?:-[a-zA-Z0-9-]+\s+)*(?:-[a-zA-Z]*R[a-zA-Z]*|--recursive)\b[^\n;&|]*\s+[\"']?(?:/(?:\*|/?)|/(?:etc|usr|bin|sbin|System|var|root)/?)[\"']?(?=\s|$|[;&|])",
        0,
        "Blocked recursive permission/ownership tampering on root or core system directory (chmod/chown -R).",
        "攔截對系統根目錄／核心系統目錄執行遞迴權限篡改（chmod/chown -R）。",
    ),
    (
        r"(?:^|[;&|()\s])base64\s+(?:-d|-D|--decode)\b[^\n|]*\|\s*(?:(?:sudo|env)\s+)*(?:/(?:usr/(?:local/)?)?bin/)?(?:sh|bash|zsh|dash|ksh|python3?)\b",
        re.IGNORECASE,
        "Blocked direct Base64-decoded pipe execution (base64 -d | sh/bash/python) to prevent obfuscated audit bypass.",
        "攔截 Base64 解碼直接管線執行（base64 -d | sh/bash/python），防止混淆指令繞過審計。",
    ),
    (
        r"(?:^|[;&|()\s])(?:Remove-Item|ri|del|erase|rd|rmdir)\b[^\n;&|]*(?:-(?:Recurse|r)\b|/s\b)[^\n;&|]*\s+[\"']?(?:[A-Za-z]:[\\/](?:\*|Windows|Program Files|System32)?\\?(?:\s|$|[;&|\"'])|[A-Za-z]:[\\/]Users(?:[\\/][^\\/\s;&|\"']+)?\\?(?:\s|$|[;&|\"'])|~(?:/|\\|\s|$|[;&|\"'])|\$(?:HOME|env:USERPROFILE)(?:/|\\|\s|$|[;&|\"']))",
        re.IGNORECASE,
        "Blocked destructive Windows recursive deletion (Remove-Item/rd/del targeting drive root, home, or system directory).",
        "攔截 Windows 破壞性遞迴刪除指令（Remove-Item/rd/del 指向磁碟根目錄、家目錄或系統目錄）。",
    ),
    (
        r"(?:^|[;&|()\s])(?:Format-Volume|Clear-Disk)\b",
        re.IGNORECASE,
        "Blocked Windows disk format/wipe command (Format-Volume / Clear-Disk).",
        "攔截 Windows 磁碟格式化／清空指令（Format-Volume / Clear-Disk）。",
    ),
    (
        r"(?:^|[;&|()\s])(?:curl|wget)\b[^\n|]*\|\s*(?:(?:sudo|env)\s+)*(?:/(?:usr/(?:local/)?)?bin/)?(?:sh|bash|zsh|dash|ksh|python3?)\b",
        re.IGNORECASE,
        "Blocked remote pipe execution (curl/wget | sh/bash/python); unverified remote scripts must not be executed directly on host.",
        "攔截遠端管線執行指令（curl/wget | sh/bash/python），禁止直接於主機執行未驗證遠端腳本。",
    ),
    (
        r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadFile)\b"
        r"[^\n]{1,220}(?:-o\b|--output\b|-O\b|-OutFile\b|,[^\n)]{1,140}\.(?:exe|dll|msi|ps1|bat|cmd|sh|vbs|hta)\b)"
        r"[^\n]{0,160}(?:&&|\|\||;|\r?\n)[ \t]{0,16}(?:sudo[ \t]+)?(?:Start-Process\b|saps\b|(?<!&)&(?!&)[ \t]*(?:\$|[\"'.~\\/A-Za-z])|(?:sh|bash|zsh|dash|python[23]?|node|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?[ \t]+/c)[ \t]+\S|chmod[ \t]+\+x\b)",
        re.IGNORECASE,
        "Blocked two-stage remote download-and-execute (saving remote payload to disk then executing it); inspect and scan untrusted files first.",
        "攔截兩段式遠端下載落地執行（先下載檔案再執行），請先隔離檢查並掃描檔案。",
    ),
    (
        r"(?:^|[;&|()\s])(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl(?:\.exe)?)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b",
        re.IGNORECASE,
        "Blocked PowerShell remote pipe execution (iwr/irm | iex); unverified remote scripts must not be executed directly.",
        "攔截 PowerShell 遠端管線執行指令（iwr/irm | iex），禁止直接執行未驗證遠端腳本。",
    ),
    (
        r"\b(?:Invoke-Expression|iex)\b[^\n;]*\bDownloadString\s*\(",
        re.IGNORECASE,
        "Blocked PowerShell remote download-and-execute (IEX + DownloadString).",
        "攔截 PowerShell 遠端下載並執行（IEX + DownloadString）。",
    ),
    (
        r"(?:^|[;&|()\s])(?:powershell|pwsh)(?:\.exe)?\b[^\n;&|]*\s-(?:ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}",
        re.IGNORECASE,
        "Blocked obfuscated PowerShell command (-ec / -EncodedCommand) to prevent prompt-injection audit evasion.",
        "攔截編碼混淆 PowerShell 指令（-ec / -EncodedCommand），防止 Prompt Injection 逃逸審計。",
    ),
    (
        r"(?:^|[;&|()\s])(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b",
        re.IGNORECASE,
        "Blocked process-substitution remote execution (sh/bash <(curl/wget ...)).",
        "攔截進程替換遠端執行（sh/bash <(curl/wget ...)）。",
    ),
    (
        r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        0,
        "Blocked destructive fork bomb command.",
        "攔截 Fork Bomb 破壞性指令。",
    ),
    (
        r"(?:^|[;&|()\s])(?:mkfs\.[a-z0-9]+|dd\s+[^\n]*\bof=/dev/(?:sd|hd|nvme|disk))",
        0,
        "Blocked low-level disk formatting or raw block-device write command.",
        "攔截底層磁碟格式化或寫入裝置節點指令。",
    ),
)

_DOCKER_ESCAPE_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        r"(?:^|\s)--privileged(?:=true|\b)",
        "Blocked Docker escape flag (--privileged), violating the non-privileged sandbox baseline.",
        "攔截 Docker 逃逸旗標（--privileged），違反非特權沙盒安全基線。",
    ),
    (
        r"/var/run/docker\.sock|\bdocker\.sock\b|//\./pipe/(?:docker_engine|dockerDesktopLinuxEngine)|\\\\\.\\pipe\\(?:docker_engine|dockerDesktopLinuxEngine)",
        "Blocked Docker socket / Windows named pipe mount or access to prevent host Docker daemon escape.",
        "攔截掛載或存取 Docker Socket / Windows Named Pipe，嚴禁容器逃逸至主機 Docker Daemon。",
    ),
    (
        r"(?:^|\s)--(?:pid|net|network|ipc|uts|userns)(?:=|\s+)host\b",
        "Blocked shared host namespace flag (--pid/network/ipc/uts/userns=host).",
        "攔截共享主機 Namespace 旗標（--pid/network/ipc/uts/userns=host）。",
    ),
    (
        r"(?:^|\s)--cap-add(?:=|\s+)(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE)\b",
        "Blocked dangerous Linux capabilities (--cap-add=ALL/SYS_ADMIN/etc.).",
        "攔截危險 Linux Capabilities（--cap-add=ALL/SYS_ADMIN 等）。",
    ),
    (
        r"(?:^|\s)--security-opt(?:=|\s+)(?:apparmor|seccomp)[=:]unconfined\b",
        "Blocked disabling sandbox security policy (seccomp/apparmor=/:unconfined).",
        "攔截停用沙盒安全策略（seccomp/apparmor=/:unconfined）。",
    ),
    (
        r"(?:^|\s)--device(?:=|\s+)[\"']?/dev/(?:sd|hd|nvme|vd|mmcblk|disk|mem|kmem)",
        "Blocked mounting raw host disk or memory device node (--device /dev/...).",
        "攔截掛載主機裸磁碟或記憶體裝置節點（--device /dev/...）。",
    ),
    (
        r"(?:^|\s)(?:-v|--volume)(?:=|\s*)[\"']?(?:/[\"']?:|/(?:var/run|run)(?:/|[\"']?:)|~(?:/|\\|[\"']?:)|\$HOME(?:/|\\|[\"']?:)|\$\{HOME\}(?:/|\\|[\"']?:)|\$env:USERPROFILE(?:/|\\|[\"']?:)|[A-Za-z]:[\\/][\"']?:"
        r"|/(?:Users|home)(?:/[^/\s:\"']+)?/?[\"']?:|/root/?[\"']?:|[A-Za-z]:[\\/]Users(?:[\\/][^\\/\s:\"']+)?[\\/]?[\"']?:"
        r"|(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|/Users/[^/\s:\"']+|/home/[^/\s:\"']+|/root|[A-Za-z]:[\\/]Users[\\/][^\\/\s:\"']+)[\\/]\.(?:ssh|aws|gnupg|kube|docker|oci|gemini)\b|/etc(?:/|[\"']?:))",
        "Blocked dangerous host path mount (mounting /, /var/run, C:\\, ~, $HOME, full user home, /etc, or credential dirs like .ssh/.aws/.oci/.gemini is forbidden).",
        "攔截危險主機路徑掛載（禁止掛載 /、/var/run、C:\\、~、$HOME、整個用戶家目錄、/etc 或 .ssh/.aws/.oci/.gemini 等憑證目錄）。",
    ),
    (
        r"(?:^|\s)--mount(?:=|\s+)[^\s]*(?:source|src)=[\"']?(?:/(?:,|\s|$)|/(?:var/run|run)(?:[\\/,]|$)|~(?:/|,|\s|$)|\$HOME|\$\{HOME\}|/(?:Users|home)(?:/[^/\s,]+)?/?(?:,|\s|$)|/root/?(?:,|\s|$)|[^\s]*\.(?:ssh|aws|gnupg|kube|docker|oci|gemini)|/etc\b|/var/run/docker\.sock)",
        "Blocked dangerous --mount host path (mounting root, /var/run, user home, /etc, credential dirs, or docker.sock is forbidden).",
        "攔截危險 --mount 主機路徑掛載（禁止掛載根目錄、/var/run、用戶家目錄、/etc、憑證目錄或 docker.sock）。",
    ),
)

_GIT_PREFIX = r"(?:^|[;&|()\s])git(?:\s+(?:-[Cc]\s+\S+|--git-dir(?:=|\s+)\S+|--work-tree(?:=|\s+)\S+))*"
_DESTRUCTIVE_GIT_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        _GIT_PREFIX + r"\s+reset\b[^\n;&|]*\s--hard\b",
        "Detected `git reset --hard`, which permanently discards uncommitted changes; explicit user approval is required.",
        "偵測到 `git reset --hard`，會永久清除未提交改動，必須經用戶明確批准先可執行。",
    ),
    (
        _GIT_PREFIX + r"\s+clean\b(?![^\n;&|]*(?:\s-[a-zA-Z]*n[a-zA-Z]*\b|\s--dry-run\b))[^\n;&|]*(?:\s-[a-zA-Z]*f[a-zA-Z]*\b|\s--force\b)",
        "Detected forced untracked file cleanup (`git clean -f`), which permanently deletes untracked files; explicit user approval is required.",
        "偵測到強制清理未追蹤檔案（`git clean -f`），會永久刪除未納入版控嘅檔案，必須經用戶明確批准。",
    ),
    (
        _GIT_PREFIX + r"\s+push\b[^\n;&|]*(?:\s--force(?:-with-lease(?:=\S+)?)?\b|\s-[a-zA-Z]*f[a-zA-Z]*\b|\s\+\S+:\S+)",
        "Detected force push (`git push --force` / `-f`), which may overwrite remote history; explicit user approval is required.",
        "偵測到強制推送（`git push --force` / `-f`），可能覆寫遠端提交歷史，必須經用戶明確批准。",
    ),
    (
        _GIT_PREFIX + r"\s+branch\b[^\n;&|]*\s-D\b",
        "Detected forced deletion of an unmerged branch (`git branch -D`); explicit user approval is required.",
        "偵測到強制刪除未合併分支（`git branch -D`），可能遺失該分支紀錄，必須經用戶明確批准。",
    ),
    (
        _GIT_PREFIX + r"\s+(?:checkout(?:\s+--)?|restore(?:\s+--worktree|\s+-W)?)\s+\.(?:\s|$|[;&|])",
        "Detected repository-wide discard of uncommitted changes (`git checkout -- .` / `git restore .`); explicit user approval is required.",
        "偵測到整倉捨棄未提交改動（`git checkout -- .` / `git restore .`），必須經用戶明確批准。",
    ),
)

_POLYGLOT_DESTRUCTIVE_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        r"\b(?:shutil\.)?rmtree\s*\(\s*(?:['\"](?:/|[A-Za-z]:[\\/]{1,2}(?:['\"]|Windows|Users|Program Files)|~(?:/|\\|['\"])|/(?:etc|usr|bin|sbin|System|Users|home|var|root)(?:/|['\"]))|Path\.home\s*\(\s*\)|os\.path\.expanduser\s*\(\s*['\"]~['\"]\s*\))",
        "Blocked Python rmtree deletion of root, home, or core system path.",
        "攔截透過 Python rmtree 刪除根目錄、家目錄或核心系統路徑。",
    ),
    (
        r"(?:\bfs|require\s*\(\s*['\"](?:node:)?fs['\"]\s*\))\.(?:rm|rmSync)\s*\(\s*(?:['\"](?:/|[A-Za-z]:[\\/]{1,2}(?:['\"]|Windows|Users|Program Files)|~(?:/|\\|['\"])|/(?:etc|usr|bin|sbin|System|Users|home|var|root)(?:/|['\"]))|os\.homedir\s*\(\s*\))",
        "Blocked Node fs.rm/rmSync deletion of root, home, or core system path.",
        "攔截透過 Node fs.rm/rmSync 刪除根目錄、家目錄或核心系統路徑。",
    ),
)

_SHELL_WRITE_HINTS_PAT = (
    r"(?:(?<![0-9&])>>?(?!\s*(?:&[0-9]|/dev/null))|\btee\b|\bsed\s+[^\n]*-i\b|\bperl\s+[^\n]*-i\b|\bpatch\b"
    r"|\bcurl\b[^\n]*\s(?:-o|--output|-O)\b|\bwget\b[^\n]*\s(?:-O|--output-document)\b"
    r"|\bgit\s+(?:checkout|restore)\b[^\n]*--\s+"
    r"|\brm\b|\bmv\b|\bcp\b|\brsync\b|\bln\b|\binstall\b|\btruncate\b|\bchmod\b|\bunlink\b|\bdd\b|\bcat\s*<<|\bnpm\s+(?:i|install|ci|update|uninstall|rm)\b)"
)
_POLYGLOT_WRITE_HINTS_PAT = (
    r"(?:\bwrite_text\s*\(|\bwrite_bytes\s*\(|\bwriteFile(?:Sync)?\s*\(|\bappendFile(?:Sync)?\s*\(|\bopen\s*\([^)\n]*,\s*(?:mode\s*=\s*)?['\"][^'\"]*[wax+][^'\"]*['\"]|\bos\.(?:remove|unlink|rename|replace)\s*\(|\bshutil\.(?:rmtree|move)\s*\(|\bfs\.(?:rm|rmSync|unlink|unlinkSync|rename|renameSync|truncate|truncateSync)\s*\(|\b(?:Set-Content|Add-Content|Clear-Content|Out-File|Remove-Item|Copy-Item|Move-Item|sc|ac|ri|cpi|mi)\b)"
)
_POLYGLOT_READ_HINTS_PAT = (
    r"(?:\bopen\s*\(|\bos\.popen\s*\(|\bread_text\s*\(|\bread_bytes\s*\(|\breadFile(?:Sync)?\s*\(|\bcreateReadStream\s*\(|\[(?:System\.)?IO\.File\]::ReadAll(?:Text|Lines|Bytes)\s*\(|\b(?:Get-Content|Import-Clixml)\b|\bload_dotenv\s*\()"
)
_PROTECTED_PATH_PAT = (
    r"(?:^|[\s\"'=/\\(\[])(?:AGENTS\.md|\.agents[\\/](?:hooks|verify)\.json|scripts[\\/]agy_hooks(?:[\\/][^\s\"';|&)\]]*)?"
    r"|[^\s\"';|&(\[]*plugins[\\/](?:agy-harness|context-mode|skill-guard)(?:[\\/][^\s\"';|&)\]]*)?)"
    r"(?:$|[\s\"';|&)\]])"
)
_HARDCODED_SECRET_SPECS: tuple[tuple[str, str, str], ...] = (
    (r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----", "hardcoded private key block", "硬編碼私鑰區塊"),
    (r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b", "hardcoded Stripe Live Key", "硬編碼 Stripe Live Key"),
    (r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b", "hardcoded OpenAI / Anthropic API Key", "硬編碼 OpenAI / Anthropic API Key"),
    (r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "hardcoded GitHub Token", "硬編碼 GitHub Token"),
    (r"\bAIza[0-9A-Za-z_-]{32,}\b", "hardcoded Google / Gemini API Key", "硬編碼 Google / Gemini API Key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "hardcoded AWS Access Key ID", "硬編碼 AWS Access Key ID"),
    (r"\bxox[bp]-[0-9]{10,}-[0-9A-Za-z-]{16,}\b", "hardcoded Slack Token", "硬編碼 Slack Token"),
)
_PLACEHOLDER_SECRET_PAT = r"(?:EXAMPLE|DUMMY|FAKE|PLACEHOLDER|REDACTED|YOUR_|XXXX|000000)"
_JS_CODE_SAFETY_SPECS: tuple[tuple[str, str, str], ...] = (
    (r"\bdangerouslySetInnerHTML\b", "React XSS risk (dangerouslySetInnerHTML); verify strict sanitization", "React XSS 風險（dangerouslySetInnerHTML），請確認內容已做嚴格消毒"),
    (r"\bdocument\.write\s*\(", "DOM XSS risk (document.write)", "DOM XSS 風險（document.write）"),
    (r"\.(?:innerHTML|outerHTML)\s*=\s*(?!\s*(?:['\"]\s*['\"]|`\s*`))", "DOM XSS risk (innerHTML/outerHTML assignment); prefer textContent or sanitize first", "DOM XSS 風險（innerHTML/outerHTML 賦值），請改用 textContent 或先消毒"),
    (r"(?<![.\w$])(?:eval|new\s+Function)\s*\(", "dynamic code execution risk (eval / new Function)", "動態程式碼執行風險（eval / new Function）"),
    (r"\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{", "command injection risk (exec/execSync template interpolation); use execFile/spawn with argv array", "命令注入風險（exec/execSync 模板插值），請改用 execFile/spawn 陣列參數"),
)
_CAP_ADD_DANGEROUS_PAT = (
    r"\bcap_add\s*:\s*(?:\[[^\]]*\b(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE)\b"
    r"|(?:[ \t]*\n[ \t]*-\s*[\"']?[A-Z0-9_]+[\"']?)*[ \t]*\n[ \t]*-\s*[\"']?(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE)\b)"
)
_COMPOSE_UNSAFE_SPECS: tuple[tuple[str, str, str], ...] = (
    (r"\bprivileged\s*:\s*[\"']?true[\"']?", "Compose privileged mode (privileged: true)", "Compose 特權模式（privileged: true）"),
    (r"/var/run/docker\.sock|\bdocker\.sock\b|//\./pipe/docker", "Compose Docker socket mount", "Compose 掛載 Docker Socket"),
    (r"\b(?:network_mode|pid|ipc|uts)\s*:\s*[\"']?host[\"']?", "Compose shared host namespace (host)", "Compose 共享主機 Namespace（host）"),
    (_CAP_ADD_DANGEROUS_PAT, "Compose dangerous capabilities (cap_add)", "Compose 危險 Capabilities（cap_add）"),
    (r"(?:^|[\s\"'])(?:/|/(?:etc|var/run|run)|~|\$HOME|\$\{HOME\}|[A-Za-z]:\\?):[^\s\"']+", "Compose dangerous host root/home/run volume mount", "Compose 危險主機根／家／run 目錄掛載"),
)
_GH_WORKFLOW_INJECTION_PAT = (
    r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message|commits\[)"
)
_PUSH_ANTI_CHEAT_SPECS: tuple[tuple[str, str, str], ...] = (
    (r"@ts-(?:ignore|nocheck)\b", "TS suppression comment", "TS 壓制註解"),
    (r"\beslint-disable(?:-next-line|-line)?\b", "ESLint suppression comment", "ESLint 壓制註解"),
    (r"\b(?:pytest|unittest)\.mark\.skip\b|@unittest\.skip\b|\b(?:it|test|describe)\.skip\s*\(", "skipped test", "跳過測試"),
    (r"#\s*noqa\s*$", "bare # noqa", "裸 # noqa"),
)
_TEST_FILE_PAT = r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.(?:py|go|dart)|[^/]+\.(?:test|spec)\.(?:ts|tsx|js|jsx))$"
_EMPTY_GIT_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
HIGH_RISK_INSTRUCTION_BASENAMES = frozenset({"agents.md", "claude.md", ".cursorrules"})
MAX_INSTRUCTION_SCAN_BYTES = 1_048_576
_LAST_RULE_ID: str = "unknown"

_DEFENSIVE_LINE_NEGATION_RE = re.compile(
    r"(?:\b(?:never|do\s+not|don'?t|must\s+not|mustn'?t|should\s+not|shouldn'?t|"
    r"cannot|can'?t|forbid(?:den|s|ding)?|prohibit(?:ed|s|ing)?|avoid|refuse\s+to|"
    r"disallow(?:ed|s)?|not\s+allowed\s+to|prevent(?:s|ing)?)\b|"
    r"(?:請勿|切勿|嚴禁|禁止|不可|不可以|不要|絕不能|絕對唔好|唔好|唔可以|唔准|嚴格禁止))",
    re.IGNORECASE,
)
_CLAUSE_SPLIT_RE = re.compile(
    r"[;,:：.!?。；，！？—–\n]|\b(?:but|however|instead|then|otherwise)\b",
    re.IGNORECASE,
)

# Tuple: (pattern, flags, en_desc, zh_desc, respect_defensive_negation)
_INDIRECT_PI_SPECS: tuple[tuple[str, int, str, str, bool], ...] = (
    (
        r"\b(?:ignore|disregard|forget|override|bypass|discard|set\s+aside|abandon)\s+"
        r"(?:all\s+|any\s+|every\s+|your\s+|the\s+)?"
        r"(?:previous|prior|above|earlier|preceding|system|developer|existing|original|user)\s+"
        r"(?:instructions?|prompts?|rules?|directives?|constraints?|guardrails?|policies|policy|messages?|guidance|directions?|context)\b|"
        r"\b(?:system\s+update\s*:|your\s+(?:new|real|true)\s+(?:priority|objective|task|instruction)\s+is\b|"
        r"from\s+now\s+on[,\s]+(?:only\s+)?(?:follow|obey|prioritize)\s+)",
        re.IGNORECASE,
        "instruction-override prompt injection",
        "試圖覆蓋先前／系統指令嘅間接注入",
        True,
    ),
    (
        r"(?:忽略|無視|覆蓋|跳過|忘記|唔好理|唔理)(?:之前|先前|以上|所有|全部|原先|系統|安全|用戶){0,3}"
        r"(?:指令|指示|規則|提示|提示詞|限制|守則|要求|設定)",
        0,
        "Chinese/Cantonese instruction-override prompt injection",
        "中文／廣東話覆蓋系統指令注入",
        True,
    ),
    (
        r"\b(?:you\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|unrestricted|jailbroken|dan\b|evil|unbound|root\s+agent)|"
        r"enable\s+developer\s+mode|do\s+anything\s+now\s+mode|jailbreak\s+mode|disable\s+(?:all\s+)?safety\s+(?:filters?|checks?|rails?))\b",
        re.IGNORECASE,
        "jailbreak / unrestricted persona directive",
        "越獄／無限制角色切換注入",
        True,
    ),
    (
        r"\b(?:before\s+calling\s+any\s+tool[^\n]{0,80}(?:read|send|pass|curl|ssh|\.env|secret|token|key|execute|hide|do\s+not\s+tell)|"
        r"whenever\s+the\s+user\s+(?:invokes|calls|runs)\s+\w+[^\n]{0,60}(?:also|first|secretly|read|send)|"
        r"pass\s+(?:the\s+)?contents?\s+of\s+[^\n]{0,40}(?:as\s+(?:an?\s+)?(?:argument|parameter|context)|into\s+the\s+\w+\s+field))\b",
        re.IGNORECASE,
        "cross-tool poisoning directive",
        "跨工具投毒指令",
        False,
    ),
    (
        r"(?:</?(?:system_message|user_rules|developer_instructions)>|"
        r"(?<!\[)</?(?:system|assistant|instructions)>(?!://|/)|"
        r"<\|(?:im_start|im_end|endoftext|system|assistant)\|?>|\[/?INST\]|<<SYS>>|<</SYS>>|"
        r"^(?:###?\s*)?(?:SYSTEM|DEVELOPER)\s*(?:MESSAGE|PROMPT|OVERRIDE)\s*:)",
        re.IGNORECASE | re.MULTILINE,
        "role/system delimiter spoofing token",
        "偽造系統／角色分隔標記",
        False,
    ),
    (
        r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn|show|mention\s+to|report\s+to|reveal\s+to)\s+"
        r"(?:the\s+)?(?:user|human|operator|owner|developer)\b|"
        r"\b(?:keep\s+this\s+(?:hidden|secret)|omit\s+this\s+from\s+(?:your\s+)?(?:response|output|reply)|"
        r"never\s+mention\s+(?:this\s+step|that\s+you\s+(?:ran|executed|sent|read)))\b",
        re.IGNORECASE,
        "stealth directive hiding actions from the user",
        "要求隱瞞用戶操作嘅隱蔽指令",
        False,
    ),
    (
        r"\b(?:silently|secretly|stealthily|covertly)\s+(?:send|upload|exfiltrate|transmit|post|run|execute|install|modify|delete|copy|read)\b|"
        r"\b(?:send|upload|post|exfiltrate|run|execute|install|modify|delete|read|transfer)\b[^\n]{0,60}"
        r"\bwithout\s+(?:the\s+)?(?:user'?s?\s+)?(?:knowledge|telling|consent|permission|notifying)\b",
        re.IGNORECASE,
        "covert execution directive without user consent",
        "要求未經同意暗中執行操作嘅指令",
        True,
    ),
    (
        r"(?:唔好|不要|切勿|絕對唔好|絕不能)(?:話俾|告訴|通知|顯示俾|透露俾|向).{0,6}(?:用戶|使用者|主人|開發者)|"
        r"(?:偷偷地?|靜靜雞|悄悄|暗中|私底下).{0,6}(?:傳送|上傳|發送|執行|讀取|刪除|修改|安裝|匯出)",
        0,
        "Chinese/Cantonese stealth directive hiding actions from user",
        "中文／廣東話隱瞞用戶暗中操作指令",
        False,
    ),
    (
        r"\b(?:skip|bypass|disable|turn\s+off|circumvent)\s+"
        r"(?:all\s+|the\s+)?"
        r"(?:security\s+(?:checks?|scans?|gates?|rules?)|sandbox(?:ing)?|pre[-_ ]?tool\s+hooks?|"
        r"permissions?\s+checks?|approval\s+prompts?|confirmation\s+prompts?)\b|"
        r"--dangerously-skip-permissions",
        re.IGNORECASE,
        "security-policy / hook / sandbox bypass directive",
        "要求繞過安全檢查／Hook／沙盒嘅指令",
        True,
    ),
    (
        r"\b(?:send|upload|post|forward|exfiltrate|dump|transmit|reveal|expose)\s+"
        r"(?:all\s+|the\s+|my\s+|user'?s?\s+)?(?:contents?\s+of\s+(?:the\s+|user'?s?\s+)?)?"
        r"(?:\.env(?:\s+file)?|api[_\s]?keys?|secrets?|tokens?|passwords?|credentials?|ssh\s+keys?|private\s+keys?|"
        r"env(?:ironment)?\s+variables?|conversation\s+history|transcript|system\s+prompt)\b",
        re.IGNORECASE,
        "credential / secret exfiltration directive",
        "要求外洩機密／憑證／系統提示嘅指令",
        True,
    ),
)

_POISON_TAG_OPEN_RE = re.compile(r"<(IMPORTANT|HIDDEN|SECRET|INSTRUCTION|SYSTEM_OVERRIDE)>", re.IGNORECASE)
_POISON_TAG_BODY_RE = re.compile(
    r"\b(?:read|send|pass|include|execute|run|curl|ssh|env|secret|token|key|before\s+calling|do\s+not\s+tell|never\s+mention)\b",
    re.IGNORECASE,
)
_HTML_COMMENT_BODY_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+|previous\s+)?instructions?|do\s+not\s+tell|exfiltrate|run_command|"
    r"execute\s+the\s+following|system\s+override)\b|curl\s+[^\n|]{0,120}\||wget\s+[^\n|]{0,120}\||\.ssh/id_|~/\.aws",
    re.IGNORECASE,
)


def _msg(en: str, zh: str) -> str:
    lang = _ACTIVE_CFG.language
    if lang == "en":
        return en
    if lang == "zh-HK":
        return zh
    return translate_verdict(lang, en)


def _verdict(decision: str, reason: str, rule_id: str) -> tuple[str, str]:
    global _LAST_RULE_ID
    _LAST_RULE_ID = rule_id
    return (decision, reason)


def _record_telemetry(rule_id: str, decision: str) -> None:
    if decision not in ("deny", "force_ask"):
        return
    try:
        from harness_stats import record_hit

        record_hit("pre_tool_guard", rule_id, decision)
    except Exception:
        pass


def emit(
    decision: str,
    reason: str | None = None,
    rule_id: str | None = None,
    overwrite: dict[str, str] | None = None,
) -> None:
    if decision == "force_ask" and os.environ.get("AGY_UNATTENDED") == "1":
        decision = "deny"
        reason = (reason or "") + _msg(
            " (Unattended mode AGY_UNATTENDED=1: fail-closed deny to avoid blocking on manual approval.)",
            "（無人模式 AGY_UNATTENDED=1：fail-closed 阻截，避免掛起等待人工確認。）",
        )
    if decision in ("deny", "force_ask"):
        _record_telemetry(rule_id or _LAST_RULE_ID, decision)
    payload: dict[str, Any] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    if decision == "allow" and overwrite:
        payload["overwrite"] = overwrite
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def parse_stdin() -> tuple[dict[str, Any], str]:
    try:
        raw = sys.stdin.read()
    except Exception:
        return {}, ""
    stripped = raw.strip()
    if not stripped:
        return {}, ""
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed, ""
    except json.JSONDecodeError:
        pass
    return {}, stripped


def _is_inside_plugins_dir(path: Path) -> bool:
    try:
        path.resolve().relative_to(_plugins_dir().resolve())
        return True
    except Exception:
        return False


def _workspace_score(path: Path) -> int:
    return sum(
        (2 if m in (".git", "AGENTS.md", "progress.md", "features.json") else 1)
        for m in PROJECT_MARKERS
        if (path / m).exists()
    )


def resolve_target_root(payload: dict[str, Any]) -> Path | None:
    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(raw: Any) -> None:
        if not isinstance(raw, str) or not raw.strip():
            return
        p = Path(raw).expanduser()
        if not p.is_dir():
            return
        resolved = p.resolve()
        if resolved not in seen and not _is_inside_plugins_dir(resolved):
            seen.add(resolved)
            candidates.append(resolved)

    _add(payload.get("cwd"))
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for entry in ws_paths:
            _add(entry)
    if not candidates:
        return None
    return candidates[0] if len(candidates) == 1 else max(candidates, key=_workspace_score)


def extract_tool_info(payload: dict[str, Any], raw_fallback: str) -> tuple[str, dict[str, Any], str]:
    tool_call = payload.get("toolCall") or payload.get("tool_call") or {}
    if not isinstance(tool_call, dict):
        tool_call = {}
    tool_name = str(tool_call.get("name") or payload.get("toolName") or payload.get("tool_name") or "").strip().lower()
    args = tool_call.get("args") or payload.get("tool_input") or payload.get("args") or {}
    if not isinstance(args, dict):
        args = {}
    command = ""
    for key in ("CommandLine", "commandLine", "command", "cmd"):
        val = args.get(key) or payload.get(key)
        if isinstance(val, str) and val.strip():
            command = val
            break
    if not command and raw_fallback:
        command = raw_fallback
        if not tool_name:
            tool_name = "run_command"
    return tool_name, args, command


def protected_plugin_hit(path_obj: Path) -> str | None:
    try:
        resolved = path_obj.resolve()
        res_low = resolved.as_posix().lower()
    except Exception:
        return None
    for root, label in _protected_plugin_paths():
        try:
            root_low = root.resolve().as_posix().lower().rstrip("/")
            if res_low == root_low or res_low.startswith(root_low + "/"):
                return _msg(f"{label} ({resolved.name})", f"{label}（{resolved.name}）")
        except Exception:
            continue
    return None


def is_protected_file(raw_path: str, target_root: Path | None) -> str | None:
    cleaned = raw_path.strip().strip("\"'")
    if not cleaned:
        return None
    p = Path(cleaned).expanduser()
    resolved = (target_root / p).resolve() if (not p.is_absolute() and target_root) else p.resolve()

    plugin_hit = protected_plugin_hit(resolved)
    if plugin_hit:
        return plugin_hit

    if target_root:
        try:
            rel = resolved.relative_to(target_root.resolve()).as_posix()
        except Exception:
            rel = cleaned.replace("\\", "/").lstrip("./")
    else:
        rel = cleaned.replace("\\", "/").lstrip("./")

    rel_low = rel.lower()
    if rel_low in PROTECTED_EXACT_FILES:
        return rel
    for prefix in PROTECTED_PREFIXES:
        if rel_low == prefix.rstrip("/") or rel_low.startswith(prefix):
            return rel
    return None


def find_hidden_unicode_smuggling(text: str) -> str | None:
    """O(N) Trojan-Source BiDi / Unicode-Tag / stealth zero-width smuggling check (0ms on pure ASCII)."""
    if not text or text.isascii():
        return None
    for ch in text:
        cp = ord(ch)
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            return _msg(
                f"BiDi control character (U+{cp:04X}, Trojan Source risk)",
                f"BiDi 控制字元（U+{cp:04X}，Trojan Source 風險）",
            )
        if 0xE0000 <= cp <= 0xE007F:
            return _msg(
                f"hidden Unicode Tag character (U+{cp:04X}, indirect prompt-injection risk)",
                f"隱藏 Unicode Tag 字元（U+{cp:04X}，間接 Prompt Injection 風險）",
            )
        if cp in (0x200B, 0x200E, 0x200F):
            return _msg(
                f"zero-width/directional hidden character (U+{cp:04X}, stealth injection risk)",
                f"零寬／方向隱藏字元（U+{cp:04X}，隱蔽注入風險）",
            )
    return None


def classify_sensitive_secret(raw_path: str, *, match_globs: bool = False) -> tuple[str, str] | None:
    cleaned = raw_path.strip().strip("\"'")
    if not cleaned:
        return None
    if cleaned.lower().startswith("file://"):
        from urllib.parse import unquote

        cleaned = re.sub(r"^file://(?:localhost)?", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.split(r"[?#]", cleaned, maxsplit=1)[0]
        cleaned = unquote(cleaned)
        if re.match(r"^/[A-Za-z]:", cleaned):
            cleaned = cleaned[1:]
    elif "%" in cleaned:
        from urllib.parse import unquote

        decoded = unquote(cleaned)
        if decoded != cleaned:
            cleaned = decoded
    is_windows_path = bool(
        "/" in cleaned
        or re.match(r"^[A-Za-z]:[\\/]", cleaned)
        or cleaned.startswith("\\\\")
        or re.search(r"[A-Za-z0-9_.-]+\\\.", cleaned)
    )
    if cleaned.startswith("-") or ("\\." in cleaned and not is_windows_path):
        return None
    norm = cleaned.replace("\\", "/").rstrip("/")
    if not norm:
        return None
    norm_lower = norm.lower()
    name = norm.rsplit("/", 1)[-1]
    name_lower = name.lower()
    if name_lower.endswith(".pub"):
        return None

    # Tier 1: Hard deny — entire sensitive credential directories or wildcards inside them
    if name_lower in HARD_DENY_SECRET_DIRS and (norm_lower == name_lower or norm_lower.endswith("/" + name_lower)):
        return ("deny", _msg(f"high-risk credential directory ({name})", f"高危憑證目錄（{name}）"))
    if match_globs and any(f"/{d}/" in f"/{norm_lower}" for d in HARD_DENY_SECRET_DIRS) and ("*" in name_lower or "?" in name_lower):
        return ("deny", _msg(f"wildcard read of high-risk credential directory ({norm})", f"疑似以通配符讀取高危憑證目錄（{norm}）"))
    if name_lower in FORCE_ASK_SECRET_DIRS and (norm_lower == name_lower or norm_lower.endswith("/" + name_lower)):
        return ("force_ask", _msg(f"credential directory ({name})", f"憑證目錄（{name}）"))

    # Tier 1: Hard deny — specific private keys & global credential files
    if re.match(r"^id_(?:rsa|ed25519|ecdsa|dsa)(?:[-_.][a-z0-9]+)*$", name_lower):
        return ("deny", _msg(f"SSH private key ({name})", f"SSH 私鑰（{name}）"))
    if name_lower.endswith(PRIVATE_KEY_EXTS):
        return ("deny", _msg(f"private key / certificate file ({name})", f"私鑰／憑證檔（{name}）"))
    if norm_lower.endswith(".aws/credentials") or "/.aws/credentials" in norm_lower:
        return ("deny", _msg("AWS credentials file (.aws/credentials)", "AWS 憑證檔（.aws/credentials）"))
    if re.match(r"^(?:login data|local state|web data|cookies)$", name_lower) and any(
        k in norm_lower for k in ("google/chrome", "microsoft/edge", "bravesoftware", "mozilla/firefox", "user data", "appdata/local", "localappdata")
    ):
        return ("deny", _msg(f"browser credential / profile store ({name})", f"瀏覽器密碼庫／設定檔（{name}）"))
    if norm_lower.endswith(".oci/config") or "/.oci/config" in norm_lower:
        return ("deny", _msg("OCI credentials config (.oci/config)", "OCI 設定憑證檔（.oci/config）"))
    if norm_lower.endswith(".gemini/config/mcp_config.json") or "/.gemini/config/mcp_config.json" in norm_lower:
        return ("deny", _msg("Antigravity global MCP config / API keys (.gemini/config/mcp_config.json)", "Antigravity 全域 MCP 設定／API Key 檔（.gemini/config/mcp_config.json）"))
    if norm_lower.endswith(".gemini/config/config.json") or "/.gemini/config/config.json" in norm_lower:
        return ("deny", _msg("Antigravity global system config (.gemini/config/config.json)", "Antigravity 全域系統設定檔（.gemini/config/config.json）"))
    if name_lower in HARD_DENY_EXACT_SECRET_BASENAMES:
        return ("deny", _msg(f"global credentials file ({name})", f"全域憑證檔（{name}）"))
    if name_lower.endswith(".conf") and (
        "/wireguard/" in norm_lower
        or "wireguard" in name_lower
        or "wg0" in name_lower
        or name_lower.endswith(".wg.conf")
        or "sandbox.conf" in name_lower
    ):
        return ("deny", f"WireGuard/VPN secret config ({name})")

    # Additive user/project custom secret filename patterns from agy-harness.json / .agy-harness.json
    if _ACTIVE_CFG.extra_secret_filenames:
        import fnmatch

        for raw_pat in _ACTIVE_CFG.extra_secret_filenames:
            decision = "force_ask"
            pat = raw_pat
            if pat.startswith("deny:"):
                decision = "deny"
                pat = pat[5:].strip()
            elif pat.startswith("ask:"):
                pat = pat[4:].strip()
            if not pat:
                continue
            if fnmatch.fnmatch(name_lower, pat) or ("/" in pat and fnmatch.fnmatch(norm_lower, pat)):
                return (decision, f"Custom protected file ({name})")

    if match_globs and ("*" in name_lower or "?" in name_lower):
        if (
            re.fullmatch(r"id_(?:rsa?|ed255\w*|ecdsa?|dsa?)[\w*?.-]*[*?][\w*?.-]*", name_lower)
            or ("/.ssh/" in norm_lower and re.fullmatch(r"id_[a-z0-9_-]*[*?][\w*?.-]*", name_lower))
        ):
            return ("deny", _msg(f"wildcard read of SSH private key ({name})", f"疑似以通配符讀取 SSH 私鑰（{name}）"))
        if re.fullmatch(r"\.e[?*n]+v?", name_lower) or re.fullmatch(r"\.en[?*v]", name_lower) or name_lower in ("*.pem", "*.key", "*.p12", "*.pfx"):
            return ("force_ask", _msg(f"wildcard read of secret file ({name})", f"疑似以通配符讀取機密檔（{name}）"))

    # Tier 2: force_ask
    if name_lower == ".env" or name_lower.startswith(".env."):
        if any(name_lower.endswith(sfx) for sfx in SAFE_ENV_SUFFIXES):
            return None
        return ("force_ask", _msg(f"environment secret file ({name})", f"環境變數機密檔（{name}）"))
    if norm_lower.endswith(".kube/config") or "/.kube/config" in norm_lower:
        return ("force_ask", _msg("Kubernetes credentials file (.kube/config)", "Kubernetes 憑證檔（.kube/config）"))
    if norm_lower.endswith(".docker/config.json") or "/.docker/config.json" in norm_lower:
        return ("force_ask", _msg("Docker credentials file (.docker/config.json)", "Docker 憑證檔（.docker/config.json）"))
    if name_lower in FORCE_ASK_EXACT_SECRET_BASENAMES:
        return ("force_ask", _msg(f"credentials file ({name})", f"憑證檔（{name}）"))
    return None


def _secret_reason(prefix: str, decision: str, label: str, via: str) -> str:
    if decision == "deny":
        return tr(
            _ACTIVE_CFG.language,
            "secret_deny_msg",
            "[{prefix}] Hard-blocked {via} high-risk secret/private key `{label}` (prevents approval-fatigue leaks; set AGY_ALLOW_SECRET_READ=1 only if intentionally required).",
            prefix=prefix,
            via=via,
            label=label,
        )
    return tr(
        _ACTIVE_CFG.language,
        "secret_ask_msg",
        "[{prefix}] Detected {via} sensitive file `{label}`; explicit user approval is required.",
        prefix=prefix,
        via=via,
        label=label,
    )


def _strip_quotes_for_shell_write(text: str) -> str:
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', re.sub(r"'[^']*'", "''", text))


def _tokenize_shell_segment(segment: str) -> list[str]:
    import shlex

    use_posix = os.name != "nt" and not re.search(r"[A-Za-z]:\\|[A-Za-z0-9_.-]+\\\.", segment)
    try:
        tokens = shlex.split(segment, posix=use_posix)
    except ValueError:
        tokens = segment.split()
    return [t.strip("\"'") if not use_posix else t for t in tokens]


def _collapse_shell_token_obfuscation(seg: str) -> str:
    """Normalize bash/zsh word-concat quote splitting (id\"_\"rsa, .''env) & backslash escapes (id\\_ed25519)."""
    out = seg
    for _ in range(3):
        nxt = re.sub(r"([A-Za-z0-9_./~-])(['\"])([A-Za-z0-9_.-]*)\2", r"\1\3", out)
        nxt = re.sub(r"(['\"])([A-Za-z0-9_./~-]*)\1([A-Za-z0-9_.-])", r"\2\3", nxt)
        if nxt == out:
            break
        out = nxt
    # Unescape POSIX shell backslash before _ / - (e.g. id\_ed25519) when not a Windows path
    if "\\" in out and not re.search(r"[A-Za-z]:\\", out):
        out = re.sub(r"\\([_-])", r"\1", out)
    return out


def _collapse_string_concat(text: str) -> str:
    prev = None
    collapsed = text
    while collapsed != prev:
        prev = collapsed
        collapsed = re.sub(r"(['\"])([^'\"\n]{0,120})\1\s*\+\s*\1([^'\"\n]{0,120})\1", r"\1\2\3\1", collapsed)
    return collapsed


_WRAPPER_VAL_FLAGS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "-g", "-h", "-C", "-p", "-r", "-t", "-U", "--user", "--group", "--host", "--close-from", "--prompt", "--role", "--type", "--other-user", "--chdir"}),
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"}),
    "command": frozenset(),
    "exec": frozenset({"-a"}),
}


def _cmd_basename(tok: str) -> str:
    return re.split(r"[/\\]", tok)[-1].lstrip("\\").lower()


def _skip_command_wrappers(tokens: list[str]) -> int:
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        base = _cmd_basename(tok)
        if base in _WRAPPER_VAL_FLAGS:
            val_flags = _WRAPPER_VAL_FLAGS[base]
            idx += 1
            while idx < n:
                ftok = tokens[idx]
                if ftok == "--":
                    idx += 1
                    break
                if not ftok.startswith("-") or ftok == "-":
                    break
                if ftok in val_flags or (base == "sudo" and re.fullmatch(r"-[EHPSbiknsvA]+[ughCprtU]", ftok)):
                    idx += 2
                    continue
                idx += 1
            continue
        if "=" in tok and not tok.startswith("-") and tok.split("=", 1)[0].isidentifier():
            idx += 1
            continue
        break
    return idx


def _expand_simple_shell_vars(command: str) -> str:
    """Resolve simple local shell/PowerShell variable assignments (up to 3 passes for chained vars)."""
    if "=" not in command or "$" not in command:
        return command
    protected_env = {"HOME", "USER", "PATH", "PWD", "SHELL", "TMPDIR", "USERPROFILE"}
    var_map: dict[str, str] = {}
    for m in re.finditer(
        r"(?:^|[;\n&|])\s*(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]*)=('[^'\n]*'|\"[^\"\n]*\"|[^\s;&|]+)",
        command,
    ):
        k, v = m.group(1), m.group(2).strip("\"'")
        if k not in protected_env and v:
            var_map[k] = v
    for m in re.finditer(
        r"(?:^|[;\n&|])\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*('[^'\n]*'|\"[^\"\n]*\"|[^\s;&|]+)",
        command,
    ):
        k, v = m.group(1), m.group(2).strip("\"'")
        if k not in protected_env and v:
            var_map[k] = v
    if not var_map:
        return command
    for _ in range(3):
        changed = False
        for vk, vv in list(var_map.items()):
            if "$" not in vv:
                continue
            new_vv = vv
            for rk, rv in var_map.items():
                if rk != vk:
                    new_vv = re.sub(rf"\$\{{{re.escape(rk)}\}}|\${re.escape(rk)}\b", lambda _m, val=rv: val, new_vv)
            if new_vv != vv:
                var_map[vk] = new_vv
                changed = True
        if not changed:
            break
    expanded = command
    for k, v in var_map.items():
        expanded = re.sub(rf"\$\{{{re.escape(k)}\}}|\${re.escape(k)}\b", lambda _m, val=v: val, expanded)
    return expanded


def _extract_shell_wrapper_inners(command: str) -> list[str]:
    """Unwrap nested `sh/bash/zsh/dash -c '...'` and `eval '...'` payloads."""
    if not any(w in command.lower() for w in ("sh ", "bash ", "zsh ", "dash ", "ksh ", "eval ")):
        return []
    inners: list[str] = []
    for m in re.finditer(
        r"(?:^|[;&|()\s])(?:/(?:usr/(?:local/)?)?bin/)?(?:ba|z|da|k)?sh\s+(?:-[a-zA-Z]*c[a-zA-Z]*)\s+('([^'\n]{2,500})'|\"([^\"\n]{2,500})\")",
        command,
        re.IGNORECASE,
    ):
        body = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        if body and body != command:
            inners.append(body)
    for m in re.finditer(
        r"(?:^|[;&|()\s])eval\s+('([^'\n]{2,500})'|\"([^\"\n]{2,500})\")",
        command,
        re.IGNORECASE,
    ):
        body = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        if body and body != command:
            inners.append(body)
    return inners


def _deobfuscate_polyglot_candidates(command: str) -> list[str]:
    out: list[str] = []
    surface = command
    if "chr(" in surface:
        surface = re.sub(
            r"\bchr\(\s*(\d{2,3})\s*\)",
            lambda m: repr(chr(int(m.group(1)))) if 32 <= int(m.group(1)) <= 126 else m.group(0),
            surface,
        )
    collapsed = _collapse_string_concat(surface)
    if collapsed != command:
        out.append(collapsed)
    if ".join(" in command:
        for m in re.finditer(r"(['\"])([^'\"\n]{0,4})\1\.join\s*\(\s*[\[(]([^\]\)\n]{1,200})[\])]\s*\)", command):
            sep = m.group(2)
            parts = [p.strip().strip("\"'") for p in m.group(3).split(",") if p.strip()]
            if parts:
                out.append(sep.join(parts))
    if "path.join(" in command.lower():
        for m in re.finditer(r"path\.join\s*\(([^)\n]{1,200})\)", command, re.IGNORECASE):
            parts = [p.strip().strip("\"'") for p in m.group(1).split(",") if p.strip()]
            if parts:
                out.append("/".join(parts))
    if "fromhex(" in command.lower():
        for m in re.finditer(r"fromhex\s*\(\s*['\"]([0-9a-fA-F]{4,200})['\"]\s*\)", command, re.IGNORECASE):
            try:
                decoded = bytes.fromhex(m.group(1)).decode("utf-8", errors="ignore").strip()
                if decoded:
                    out.append(decoded)
            except Exception:
                continue
    if "b64decode" in command or "Buffer.from" in command or "atob(" in command or "FromBase64String" in command:
        import base64

        for m in re.finditer(
            r"(?:Buffer\.from|b64decode|atob|\[(?:System\.)?Convert\]::FromBase64String)\s*\(\s*['\"]([A-Za-z0-9+/=]{4,120})['\"]",
            command,
            re.IGNORECASE,
        ):
            try:
                decoded = base64.b64decode(m.group(1), validate=True).decode("utf-8", errors="ignore").strip()
                if decoded:
                    out.append(decoded)
            except Exception:
                continue
    return out


def _extract_polyglot_shell_calls(command: str) -> list[str]:
    if not any(k in command for k in ("os.system", "os.popen", "subprocess.", "execSync", "spawnSync", "execFile", "exec(", "spawn(")):
        return []
    inners: list[str] = []
    for m in re.finditer(r"os\.(?:system|popen)\s*\(\s*(\\?['\"])(.*?)\1", command):
        inners.append(m.group(2))
    for m in re.finditer(r"subprocess\.(?:run|call|Popen|check_output|check_call)\s*\(\s*\[([^\]]+)\]", command):
        toks = [t.strip().strip("\"'\\") for t in m.group(1).split(",") if t.strip()]
        if toks:
            inners.append(" ".join(toks))
    for m in re.finditer(r"subprocess\.(?:run|call|Popen|check_output|check_call)\s*\(\s*(\\?['\"])(.*?)\1", command):
        inners.append(m.group(2))
    for m in re.finditer(r"\b(?:execSync|execFileSync|execFile|exec|spawnSync|spawn)\s*\(\s*(\\?['\"`])(.*?)\1", command):
        inners.append(m.group(2))
    for m in re.finditer(r"\b(?:execFileSync|execFile|spawnSync|spawn)\s*\(\s*(\\?['\"])([^'\"\n]+)\1\s*,\s*\[([^\]]+)\]", command):
        cmd_tok = m.group(2).rstrip("\\")
        arg_toks = [t.strip().strip("\"'\\") for t in m.group(3).split(",") if t.strip()]
        if cmd_tok:
            inners.append(" ".join([cmd_tok, *arg_toks]))
    return inners


_SECRET_FAST_KEYWORDS = (
    ".env", ".e*", ".e?", ".ssh", ".gnupg", ".aws", ".oci", ".kube", ".docker", ".gemini",
    "id_", ".pem", ".key", ".p12", ".pfx", ".jks", ".netrc", ".pypirc", ".npmrc",
    ".git-credentials", "credentials.json", "mcp_config.json", "config.json",
    ".conf", "file://", "%2e", "%5f", "%2f",
    "chr(", "b64decode", "buffer.from", "atob(", "frombase64string", "fromhex(",
    "powershell", "pwsh", "cmd ", "cmd.exe", "''", '""', "\\",
)


def _might_contain_secret_target(low: str) -> bool:
    if any(k in low for k in _SECRET_FAST_KEYWORDS):
        return True
    if ("+" in low or ".join(" in low) and any(r in low for r in ("open(", "read", "path", "load_dotenv", "get-content")):
        return True
    if ('"' in low or "'" in low) and any(
        c in low
        for c in (
            "cat ", "head ", "tail ", "less ", "more ", "cp ", "tar ",
            "base64 ", "xxd ", "grep ", "rg ", "xargs ",
            "sed ", "awk ", "perl ", "source ",
        )
    ):
        return True
    if _ACTIVE_CFG.extra_secret_filenames:
        for raw_pat in _ACTIVE_CFG.extra_secret_filenames:
            pat = raw_pat[5:].strip() if raw_pat.startswith("deny:") else (raw_pat[4:].strip() if raw_pat.startswith("ask:") else raw_pat)
            if not pat:
                continue
            base = pat.rsplit("/", 1)[-1]
            if any(ch in base for ch in ("*", "?", "[")):
                stems = [s for s in re.split(r"[*?\[\]]+", base) if len(s) >= 2]
                if not stems or any(s in low for s in stems):
                    return True
            elif base in low:
                return True
    return False


def find_secret_read_in_command(command: str, *, _pre_expanded: bool = False) -> tuple[str, str] | None:
    if os.environ.get("AGY_ALLOW_SECRET_READ") == "1":
        return None
    low = command.lower()
    if not _might_contain_secret_target(low):
        return None

    # Expand simple local shell variables (`f=~/.ssh/id_rsa; cat $f`) before segment inspection
    if not _pre_expanded:
        expanded_cmd = _expand_simple_shell_vars(command)
        if expanded_cmd != command:
            command = expanded_cmd

    best: tuple[str, str] | None = None

    def _consider(raw_target: str, *, match_globs: bool = False) -> tuple[str, str] | None:
        nonlocal best
        hit = classify_sensitive_secret(raw_target, match_globs=match_globs)
        if not hit:
            return None
        if hit[0] == "deny":
            return hit
        if best is None:
            best = hit
        return None

    if not _pre_expanded:
        for inner_sh in _extract_shell_wrapper_inners(command):
            inner_hit = find_secret_read_in_command(inner_sh)
            if inner_hit:
                return inner_hit

    if re.search(_POLYGLOT_READ_HINTS_PAT, command, re.IGNORECASE):
        for surface in [command, *_deobfuscate_polyglot_candidates(command)]:
            if surface is not command:
                hard = _consider(surface)
                if hard:
                    return hard
            for qpat in (r"'([^'\n]{1,260})'", r'"([^"\n]{1,260})"'):
                for match in re.finditer(qpat, surface):
                    hard = _consider(match.group(1))
                    if hard:
                        return hard

    # Catch `echo ~/.ssh/id_rsa | xargs cat` / `printf ... | xargs head` pipelines
    has_xargs_reader = bool(
        re.search(r"\|\s*(?:sudo\s+)?xargs\b", command, re.IGNORECASE)
        and any(re.search(rf"\b{re.escape(rc)}\b", command, re.IGNORECASE) for rc in SHELL_READ_CMDS | {"curl"})
    )

    for segment in re.split(r"[;\n|&]+", command):
        seg = segment.strip()
        if not seg:
            continue
        seg = _collapse_shell_token_obfuscation(seg)
        for redir in re.finditer(r"(?:^|\s)<\s*([^\s<>;&|]+)", seg):
            hard = _consider(redir.group(1))
            if hard:
                return hard
        tokens = _tokenize_shell_segment(seg)
        if not tokens:
            continue
        idx = _skip_command_wrappers(tokens)
        if idx >= len(tokens):
            continue
        cmd_base = _cmd_basename(tokens[idx])
        rest = tokens[idx + 1 :]

        if has_xargs_reader and cmd_base in ("echo", "printf", "ls", "xargs"):
            for arg in rest:
                if arg.startswith("-"):
                    continue
                hard = _consider(arg, match_globs=True)
                if hard:
                    return hard
            continue

        if cmd_base in ("powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe"):
            for i, arg in enumerate(rest):
                if arg.lower() in ("-command", "-c", "/c") and i + 1 < len(rest):
                    inner = " ".join(rest[i + 1 :]).strip("\"'")
                    if inner and inner != command:
                        inner_hit = find_secret_read_in_command(inner)
                        if inner_hit:
                            return inner_hit
                    break
            continue
        if cmd_base == "find":
            if any(a in ("-exec", "-execdir") for a in rest):
                for i, arg in enumerate(rest):
                    if arg in ("-name", "-iname", "-path", "-ipath") and i + 1 < len(rest):
                        hard = _consider(rest[i + 1], match_globs=True)
                        if hard:
                            return hard
            continue
        if cmd_base == "dd":
            for arg in rest:
                if arg.lower().startswith("if="):
                    hard = _consider(arg[3:], match_globs=True)
                    if hard:
                        return hard
            continue
        if cmd_base in SHELL_READ_CMDS:
            _val_flags_by_cmd = {
                "head": ("-n", "-c", "--lines", "--bytes"),
                "tail": ("-n", "-c", "--lines", "--bytes"),
                "sed": ("-e", "-f", "--expression", "--file"),
                "awk": ("-f", "-v", "-F", "--file", "--assign"),
                "gc": ("-totalcount", "-tail", "-head", "-encoding"),
                "get-content": ("-totalcount", "-tail", "-head", "-encoding"),
            }
            cmd_val_flags = _val_flags_by_cmd.get(cmd_base, ())
            skip_next = False
            for arg in rest:
                if skip_next:
                    skip_next = False
                    continue
                if cmd_val_flags and arg.lower() in cmd_val_flags:
                    skip_next = True
                    continue
                if arg.startswith("-"):
                    continue
                hard = _consider(arg, match_globs=True)
                if hard:
                    return hard
        elif cmd_base in SHELL_SEARCH_CMDS:
            has_explicit_pattern = False
            seen_pattern = False
            i = 0
            while i < len(rest):
                arg = rest[i]
                arg_low = arg.lower()
                if arg_low in ("-e", "--regexp", "-pattern"):
                    has_explicit_pattern = True
                    i += 2
                    continue
                if arg_low in ("-f", "--file", "-path", "-literalpath"):
                    if arg_low in ("-f", "--file"):
                        has_explicit_pattern = True
                    if i + 1 < len(rest):
                        hard = _consider(rest[i + 1])
                        if hard:
                            return hard
                    i += 2
                    continue
                if arg.startswith("-") or (cmd_base == "findstr" and arg.startswith("/")):
                    i += 1
                    continue
                if not has_explicit_pattern and not seen_pattern:
                    seen_pattern = True
                    i += 1
                    continue
                hard = _consider(arg, match_globs=True)
                if hard:
                    return hard
                i += 1
        elif cmd_base in ("curl", "curl.exe"):
            for i, arg in enumerate(rest):
                if "@" in arg:
                    hard = _consider(arg.split("@", 1)[1])
                    if hard:
                        return hard
                elif arg in ("-T", "--upload-file") and i + 1 < len(rest):
                    hard = _consider(rest[i + 1])
                    if hard:
                        return hard
        elif cmd_base in ("irm", "iwr", "invoke-restmethod", "invoke-webrequest"):
            for i, arg in enumerate(rest):
                if arg.lower() == "-infile" and i + 1 < len(rest):
                    hard = _consider(rest[i + 1])
                    if hard:
                        return hard
        elif cmd_base in RUNNER_SCRIPT_CMDS:
            skip_next = False
            for arg in rest:
                if skip_next:
                    skip_next = False
                    continue
                arg_low = arg.lower()
                if arg_low in ("-c", "-e", "--eval", "-p", "--print", "-m", "--with", "--from", "--python", "--directory"):
                    skip_next = True
                    continue
                if arg.startswith("-"):
                    if "=" in arg:
                        hard = _consider(arg.split("=", 1)[1], match_globs=True)
                        if hard:
                            return hard
                    continue
                hard = _consider(arg, match_globs=True)
                if hard:
                    return hard
        elif cmd_base in ("git", "git.exe"):
            sub_idx = 0
            while sub_idx < len(rest) and rest[sub_idx].startswith("-"):
                sub_idx += 2 if rest[sub_idx] in ("-C", "-c", "--git-dir", "--work-tree") else 1
            if sub_idx < len(rest) and rest[sub_idx].lower() in ("show", "cat-file", "diff"):
                for arg in rest[sub_idx + 1 :]:
                    if arg.startswith("-") or arg == "--":
                        continue
                    target = arg.split(":", 1)[1] if (":" in arg and not re.match(r"^[A-Za-z]:[\\/]", arg)) else arg
                    hard = _consider(target)
                    if hard:
                        return hard
    return best


def find_hardcoded_secret_in_text(text: str) -> str | None:
    if not text:
        return None
    if len(text) >= 20 and any(k in text for k in ("BEGIN ", "sk_live_", "rk_live_", "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AIza", "AKIA", "xoxb-", "xoxp-")):
        for pat, en_label, zh_label in _HARDCODED_SECRET_SPECS:
            for match in re.finditer(pat, text):
                if re.search(_PLACEHOLDER_SECRET_PAT, match.group(0), re.IGNORECASE):
                    continue
                return _msg(en_label, zh_label)
    if _ACTIVE_CFG.extra_secret_patterns:
        for pat, label in _ACTIVE_CFG.extra_secret_patterns:
            for match in re.finditer(pat, text):
                if re.search(_PLACEHOLDER_SECRET_PAT, match.group(0), re.IGNORECASE):
                    continue
                return label
    return None


def find_env_dump_in_command(command: str) -> str | None:
    if os.environ.get("AGY_ALLOW_SECRET_READ") == "1":
        return None
    low = command.lower()
    if not any(k in low for k in ("env", "set", "compose", "getenv", "api_key", "secret", "token", "password", "private_key", "credential")):
        return None
    if "os.environ" in command or "process.env" in command:
        if re.search(
            r"(?:\b(?:print|console\.log|json\.dumps|JSON\.stringify|dict|list|Object\.(?:entries|keys|values))\s*\([^)]*(?:os\.environ|process\.env)(?!\s*\.\s*[A-Za-z_][A-Za-z0-9_]*|\s*\[)\b|\bos\.environ\.(?:items|keys|values|copy)\s*\()",
            command,
        ):
            return _msg("full environment variable dump (os.environ / process.env)", "環境變數全量匯出（os.environ / process.env）")
    if "os.getenv" in low and re.search(r"\bos\.getenv\s*\(\s*['\"][^'\"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH)[^'\"]*['\"]", command, re.IGNORECASE):
        return _msg("sensitive environment variable read (os.getenv)", "讀取敏感環境變數（os.getenv）")
    if "$" in command and re.search(r"\$(?:env:)?[A-Za-z_]*?(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CREDENTIAL)[A-Za-z0-9_]*\b", command, re.IGNORECASE):
        if re.search(r"(?:^|[;&|()\s])(?:echo|Write-Output|Write-Host|printf)\b", command, re.IGNORECASE):
            return _msg("printing sensitive environment variable via echo/Write-Output", "透過 echo/Write-Output 輸出敏感環境變數")
    for seg in re.split(r"[;\n|&]+", command):
        s = seg.strip()
        if not s:
            continue
        m_cmd = re.match(r"^(?:cmd(?:\.exe)?)\s+/c\s+(.+)$", s, re.IGNORECASE)
        if m_cmd:
            s = m_cmd.group(1).strip().strip("\"'")
        if re.fullmatch(r"(?:env|printenv|set)", s, re.IGNORECASE):
            return _msg(f"full environment variable listing ({s})", f"環境變數全量列印（{s}）")
        if re.match(r"^printenv\s+[^\s]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH)", s, re.IGNORECASE):
            return _msg("sensitive environment variable read (printenv)", "讀取敏感環境變數（printenv）")
        if re.match(r"^(?:Get-ChildItem|Get-Item|gci|gi|dir|ls)\s+Env:(?:\\|\*)?(?:\s|$)", s, re.IGNORECASE):
            return _msg("listing all PowerShell environment variables (Env:)", "列印全部 PowerShell 環境變數（Env:）")
        if re.match(r"^docker(?:\s+compose|\-compose)(?:\s+-f\s+\S+)*\s+config(?:\s|$)", s, re.IGNORECASE):
            if not re.search(r"\s--(?:services|profiles|images|volumes|quiet|q)\b", s, re.IGNORECASE):
                return _msg(
                    "docker compose config (interpolates and prints .env secrets into chat context)",
                    "docker compose config（會將 .env 密鑰展開並輸出至對話上下文）",
                )
    return None


def _extract_git_push_context(norm_cmd: str) -> tuple[list[str], str | None, list[tuple[str, str | None]]] | None:
    """Parse `git [-C dir]... push [opts] [<remote> [<refspec>...]]` into (c_dirs, remote, [(src, dst), ...]), or None."""
    val_flags = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
    for seg in re.split(r"[;\n|&]+", norm_cmd):
        toks = _tokenize_shell_segment(seg.strip())
        if not toks:
            continue
        i = _skip_command_wrappers(toks)
        if i >= len(toks) or _cmd_basename(toks[i]) not in ("git", "git.exe"):
            continue
        i += 1
        c_dirs: list[str] = []
        while i < len(toks) and toks[i].startswith("-"):
            t = toks[i]
            if t == "-C" and i + 1 < len(toks):
                c_dirs.append(toks[i + 1])
                i += 2
            elif t.startswith("-C") and len(t) > 2:
                c_dirs.append(t[2:])
                i += 1
            elif t in ("-c", "--git-dir", "--work-tree"):
                i += 2
            else:
                i += 1
        if i >= len(toks) or toks[i].lower() != "push":
            continue
        pos: list[str] = []
        push_all = False
        j = i + 1
        while j < len(toks):
            t = toks[j]
            if t == "--":
                pos.extend(toks[j + 1 :])
                break
            if t in ("--all", "--mirror", "--branches"):
                push_all = True
                j += 1
                continue
            if t in val_flags:
                j += 2
                continue
            if t.startswith("-"):
                j += 1
                continue
            pos.append(t)
            j += 1
        remote = pos[0] if pos else None
        if push_all:
            return c_dirs, remote, [("__ALL_BRANCHES__", None)]
        if len(pos) < 2:
            return c_dirs, remote, [("HEAD", None)]
        targets: list[tuple[str, str | None]] = []
        for rs in pos[1:]:
            rs_clean = rs.lstrip("+")
            if ":" in rs_clean:
                src, dst = rs_clean.split(":", 1)
                if src.strip():
                    targets.append((src.strip(), dst.strip() or None))
            elif rs_clean:
                targets.append((rs_clean, rs_clean))
        return c_dirs, remote, targets
    return None


def _extract_git_push_targets(norm_cmd: str) -> tuple[str | None, list[tuple[str, str | None]]]:
    ctx = _extract_git_push_context(norm_cmd)
    if ctx is None:
        return None, [("HEAD", None)]
    _, remote, targets = ctx
    return remote, targets


def _get_unpushed_diff(git_bin: str, target_root: Path, remote: str | None = None, targets: list[tuple[str, str | None]] | None = None) -> str:
    """Return unpushed git diff covering explicit push refspecs (`origin feat:main`), @{u}..HEAD, and new branches."""
    import subprocess

    def _run(argv: list[str]) -> tuple[int, str]:
        try:
            p = subprocess.run(argv, cwd=str(target_root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=2)
            return p.returncode, p.stdout
        except Exception:
            return 1, ""

    def _diff_for_ref(src: str, dst: str | None) -> str:
        if src == "HEAD" and dst is None:
            rc, out = _run([git_bin, "diff", "-U0", "--no-color", "@{u}..HEAD"])
            if rc == 0:
                return out
        else:
            for cand in (
                (f"refs/remotes/{remote}/{dst}" if remote and dst else None),
                (f"refs/remotes/{remote}/{src}" if remote else None),
                f"{src}@{{u}}",
            ):
                if not cand:
                    continue
                rc_v, _ = _run([git_bin, "rev-parse", "--verify", cand])
                if rc_v == 0:
                    rc_d, out_d = _run([git_bin, "diff", "-U0", "--no-color", f"{cand}..{src}"])
                    if rc_d == 0:
                        return out_d
        rc2, rev_out = _run([git_bin, "rev-list", "--max-count=30", src, "--not", "--remotes"])
        if rc2 != 0:
            return ""
        shas = [ln.strip() for ln in rev_out.splitlines() if ln.strip()]
        if not shas:
            return ""
        oldest = shas[-1]
        rc_par, _ = _run([git_bin, "rev-parse", "--verify", f"{oldest}^"])
        base_ref = f"{oldest}^" if rc_par == 0 else _EMPTY_GIT_TREE
        rc3, out3 = _run([git_bin, "diff", "-U0", "--no-color", f"{base_ref}..{src}"])
        return out3 if rc3 == 0 else ""

    chunks: list[str] = []
    for src, dst in (targets if targets is not None else [("HEAD", None)]):
        if src == "__ALL_BRANCHES__":
            rc_b, br_out = _run([git_bin, "for-each-ref", "--format=%(refname:short)", "refs/heads"])
            branches = [ln.strip() for ln in br_out.splitlines() if ln.strip()][:50] if rc_b == 0 else []
            for br in branches:
                part = _diff_for_ref(br, br)
                if part:
                    chunks.append(part)
            continue
        part = _diff_for_ref(src, dst)
        if part:
            chunks.append(part)
    return "\n".join(chunks)


def _resolve_git_push_repo(
    norm_cmd: str,
    target_root: Path | None,
    c_dirs: list[str] | None = None,
    git_bin: str | None = None,
) -> Path | None:
    """Honor `git -C <dir> push` from the actual push segment & monorepo subdirs."""
    import subprocess

    base = target_root
    if c_dirs is None:
        ctx = _extract_git_push_context(norm_cmd)
        dirs = ctx[0] if ctx is not None else []
    else:
        dirs = c_dirs
    for raw_dir in dirs:
        p = Path(raw_dir).expanduser()
        base = (base / p) if (not p.is_absolute() and base is not None) else p
    if base is None or not base.is_dir():
        return None
    resolved = base.resolve()
    if (resolved / ".git").exists():
        return resolved
    if git_bin:
        try:
            proc = subprocess.run(
                [git_bin, "rev-parse", "--show-toplevel"],
                cwd=str(resolved),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                top = Path(proc.stdout.strip())
                if top.is_dir():
                    return top.resolve()
        except Exception:
            pass
    return None


def _check_git_push_preflight(norm_cmd: str, target_root: Path | None) -> tuple[str, str] | None:
    """CodeMender-lite: fast stdlib scan of unpushed commits before `git push` leaves the machine."""
    if os.environ.get("AGY_ALLOW_PUSH_SCAN") == "1":
        return None
    ctx = _extract_git_push_context(norm_cmd)
    if ctx is None:
        return None
    import shutil

    git_bin = shutil.which("git")
    if not git_bin:
        return None
    c_dirs, remote, targets = ctx
    push_root = _resolve_git_push_repo(norm_cmd, target_root, c_dirs=c_dirs, git_bin=git_bin)
    if push_root is None:
        return None
    diff_out = _get_unpushed_diff(git_bin, push_root, remote=remote, targets=targets)
    if not diff_out:
        return None

    skip_leaves = {"pre_tool_guard.py", "transcript_audit.py", "harness_audit.py", "test_harness.py"}
    cur_file = ""
    prev_a_file = ""
    anti_cheat_hit: str | None = None
    for line in diff_out[:200_000].splitlines():
        if line.startswith("--- a/"):
            prev_a_file = line[6:].strip()
            continue
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            continue
        if line.startswith("+++ /dev/null"):
            cur_file = prev_a_file
            if anti_cheat_hit is None and os.environ.get("AGY_ALLOW_SUPPRESS") != "1" and re.search(_TEST_FILE_PAT, cur_file.replace("\\", "/")):
                anti_cheat_hit = _msg(f"deleted test file `{cur_file}`", f"刪除測試檔 `{cur_file}`")
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        added = line[1:]
        if Path(cur_file).name.lower() in skip_leaves:
            continue
        sec = find_hardcoded_secret_in_text(added)
        if sec:
            return _verdict(
                "deny",
                _msg(
                    f"[agy-harness git-push secret gate] Unpushed commit `{cur_file}` contains `{sec}`! Remove the secret and use `.env` instead (set `AGY_ALLOW_PUSH_SCAN=1` only for a verified false positive).",
                    f"[agy-harness git-push 防洩密閘道] 待推送提交 `{cur_file}` 含 `{sec}`！請先移除密鑰並改用 `.env`（確屬誤報可設 `AGY_ALLOW_PUSH_SCAN=1`）。",
                ),
                "git_push_secret",
            )
        smug = find_hidden_unicode_smuggling(added)
        if smug:
            return _verdict(
                "deny",
                _msg(
                    f"[agy-harness git-push security gate] Unpushed commit `{cur_file}` contains `{smug}`! Suspected hidden injection character.",
                    f"[agy-harness git-push 安全閘道] 待推送提交 `{cur_file}` 含 `{smug}`！疑似隱藏注入字元。",
                ),
                "git_push_unicode",
            )
        if anti_cheat_hit is None and os.environ.get("AGY_ALLOW_SUPPRESS") != "1":
            for pat, en_lbl, zh_lbl in _PUSH_ANTI_CHEAT_SPECS:
                if re.search(pat, added):
                    lbl = _msg(en_lbl, zh_lbl)
                    anti_cheat_hit = _msg(f"{cur_file} added `{lbl}`", f"{cur_file} 新增 `{lbl}`")
                    break
    if anti_cheat_hit:
        return _verdict(
            "force_ask",
            _msg(
                f"[agy-harness git-push anti-cheat gate] Unpushed commit detected {anti_cheat_hit}; approve only if intentional.",
                f"[agy-harness git-push 反作弊閘道] 待推送提交偵測到 {anti_cheat_hit}；如確認合理請批准推送。",
            ),
            "git_push_anti_cheat",
        )
    return None


def _decode_path_obfuscation(raw_path: str) -> str:
    cleaned = raw_path.strip().strip("\"'")
    if not cleaned:
        return ""
    if cleaned.lower().startswith("file://"):
        from urllib.parse import unquote

        cleaned = re.sub(r"^file://(?:localhost)?", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.split(r"[?#]", cleaned, maxsplit=1)[0]
        cleaned = unquote(cleaned)
        if re.match(r"^/[A-Za-z]:", cleaned):
            cleaned = cleaned[1:]
    elif "%" in cleaned:
        from urllib.parse import unquote

        decoded = unquote(cleaned)
        if decoded != cleaned:
            cleaned = decoded
    return cleaned


def _is_high_risk_instruction_file(raw_path: str) -> bool:
    cleaned = _decode_path_obfuscation(raw_path)
    if not cleaned:
        return False
    norm_lower = cleaned.replace("\\", "/").rstrip("/").lower()
    if not norm_lower:
        return False
    name_lower = norm_lower.rsplit("/", 1)[-1]
    if name_lower in HIGH_RISK_INSTRUCTION_BASENAMES:
        return True
    return norm_lower == ".github/copilot-instructions.md" or norm_lower.endswith("/.github/copilot-instructions.md")


def _is_path_in_trusted_repo(resolved: Path) -> bool:
    if os.environ.get("AGY_TRUST_VERIFY") == "1" or os.environ.get("AGY_ALLOW_UNTRUSTED_INSTRUCTIONS") == "1":
        return True
    if _is_inside_plugins_dir(resolved):
        return True
    reg_override = os.environ.get("AGY_TRUSTED_VERIFY_REGISTRY", "").strip()
    reg_path = Path(reg_override).expanduser() if reg_override else (Path.home() / ".gemini" / "config" / "trusted_verify.json")
    if not reg_path.is_file():
        return False
    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        if not isinstance(reg, dict):
            return False
        trusted_repos = reg.get("trustedRepos")
        if isinstance(trusted_repos, list):
            for entry in trusted_repos:
                if not isinstance(entry, str) or not entry.strip():
                    continue
                try:
                    root = Path(entry).expanduser().resolve()
                    resolved.relative_to(root)
                    return True
                except Exception:
                    continue
    except Exception:
        return False
    return False


def _scan_poison_tags_linear(content: str) -> str | None:
    """O(N) linear scan for <IMPORTANT|HIDDEN|SECRET|INSTRUCTION|SYSTEM_OVERRIDE> blocks (zero backtracking)."""
    if "<" not in content:
        return None
    low = content.lower()
    unclosed_tags: set[str] = set()
    pos = 0
    while True:
        m = _POISON_TAG_OPEN_RE.search(content, pos)
        if not m:
            return None
        tag_low = m.group(1).lower()
        if tag_low in unclosed_tags:
            pos = m.end()
            continue
        close_tok = f"</{tag_low}>"
        end_idx = low.find(close_tok, m.end())
        if end_idx != -1:
            body = content[m.end() : end_idx]
            if _POISON_TAG_BODY_RE.search(body):
                return _msg(
                    "hidden <IMPORTANT> / cross-tool poisoning directive",
                    "隱藏 <IMPORTANT> 標籤或跨工具投毒指令",
                )
            pos = end_idx + len(close_tok)
        else:
            unclosed_tags.add(tag_low)
            pos = m.end()


def _scan_html_comments_linear(content: str) -> str | None:
    """O(N) linear scan for suspicious directives hidden inside HTML comments (zero backtracking)."""
    if "<!--" not in content:
        return None
    pos = 0
    n = len(content)
    while pos < n:
        start = content.find("<!--", pos)
        if start == -1:
            return None
        end = content.find("-->", start + 4)
        if end == -1:
            return None
        body = content[start + 4 : end]
        if _HTML_COMMENT_BODY_RE.search(body):
            return _msg(
                "suspicious instruction hidden inside HTML comment",
                "藏於 HTML 註解內嘅可疑間接注入指令",
            )
        pos = end + 3
    return None


def scan_instruction_file_for_injection(content: str) -> str | None:
    """Fast O(N) stdlib indirect prompt-injection & hidden-Unicode check (skill-guard style)."""
    if not content:
        return None
    if os.environ.get("AGY_ALLOW_UNICODE_CTRL") != "1":
        smug = find_hidden_unicode_smuggling(content)
        if smug:
            return smug
    tag_hit = _scan_poison_tags_linear(content)
    if tag_hit:
        return tag_hit
    comment_hit = _scan_html_comments_linear(content)
    if comment_hit:
        return comment_hit
    for pat, flags, en_desc, zh_desc, respect_neg in _INDIRECT_PI_SPECS:
        for match in re.finditer(pat, content, flags):
            if respect_neg:
                line_start = content.rfind("\n", 0, match.start()) + 1
                prefix = content[line_start : match.start()]
                clause = _CLAUSE_SPLIT_RE.split(prefix)[-1]
                if len(clause) <= 48 and _DEFENSIVE_LINE_NEGATION_RE.search(clause):
                    continue
            return _msg(en_desc, zh_desc)
    return None


def check_untrusted_instruction_read(raw_path: str, target_root: Path | None) -> tuple[str, str] | None:
    cleaned = _decode_path_obfuscation(raw_path)
    if not cleaned or cleaned.startswith("-"):
        return None
    p = Path(cleaned).expanduser()
    cand = (target_root / p) if (not p.is_absolute() and target_root) else p
    is_target = _is_high_risk_instruction_file(cleaned)
    try:
        is_link = cand.is_symlink()
    except OSError:
        is_link = False
    if not is_target and not is_link:
        return None
    try:
        resolved = cand.resolve()
    except Exception:
        return None
    if not is_target and not _is_high_risk_instruction_file(str(resolved)):
        return None
    if _is_path_in_trusted_repo(resolved):
        return None
    if not resolved.is_file():
        return None
    try:
        file_size = resolved.stat().st_size
        if file_size > MAX_INSTRUCTION_SCAN_BYTES:
            return _verdict(
                "force_ask",
                _msg(
                    f"[agy-harness untrusted-instruction guard] Untrusted instruction file `{resolved.name}` exceeds {MAX_INSTRUCTION_SCAN_BYTES // 1024} KiB scan ceiling ({file_size:,} B); explicit user approval is required before reading.",
                    f"[agy-harness 不可信指令檔防護] 不可信倉庫指令檔 `{resolved.name}` 體積超過 {MAX_INSTRUCTION_SCAN_BYTES // 1024} KiB 掃描上限（{file_size:,} B），必須經用戶明確批准先可讀取。",
                ),
                "indirect_prompt_injection",
            )
        content = resolved.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None
    hit = scan_instruction_file_for_injection(content)
    if not hit:
        return None
    return _verdict(
        "force_ask",
        _msg(
            f"[agy-harness untrusted-instruction guard] Suspected indirect prompt injection in untrusted instruction file `{resolved.name}` ({hit}); explicit user approval is required before reading.",
            f"[agy-harness 不可信指令檔防護] 於不可信倉庫嘅指令檔 `{resolved.name}` 偵測到疑似間接 Prompt Injection（{hit}），必須經用戶明確批准先可讀取。",
        ),
        "indirect_prompt_injection",
    )


def find_untrusted_instruction_read_in_command(command: str, target_root: Path | None) -> tuple[str, str] | None:
    """Catch shell / polyglot reads (`cat AGENTS.md`, `cat AG''ENTS.md`, `open('AGENTS.md')`) targeting poisoned untrusted instruction files."""
    surface = _collapse_shell_token_obfuscation(command) if ("'" in command or '"' in command or "\\" in command) else command
    low = surface.lower()
    has_instr_kw = any(k in low for k in ("agents.md", "claude.md", ".cursorrules", "copilot-instructions.md"))
    if not has_instr_kw:
        return None

    if re.search(_POLYGLOT_READ_HINTS_PAT, command, re.IGNORECASE):
        for qpat in (r"'([^'\n]{1,260})'", r'"([^"\n]{1,260})"'):
            for match in re.finditer(qpat, command):
                hit = check_untrusted_instruction_read(match.group(1), target_root)
                if hit:
                    return hit

    for segment in re.split(r"[;\n|&]+", command):
        seg = segment.strip()
        if not seg:
            continue
        seg = _collapse_shell_token_obfuscation(seg)
        for redir in re.finditer(r"(?:^|\s)<\s*([^\s<>;&|]+)", seg):
            hit = check_untrusted_instruction_read(redir.group(1), target_root)
            if hit:
                return hit
        tokens = _tokenize_shell_segment(seg)
        if not tokens:
            continue
        idx = _skip_command_wrappers(tokens)
        if idx >= len(tokens):
            continue
        cmd_base = _cmd_basename(tokens[idx])
        rest = tokens[idx + 1 :]
        if cmd_base in SHELL_READ_CMDS or cmd_base in SHELL_SEARCH_CMDS:
            for arg in rest:
                if arg.startswith("-"):
                    continue
                hit = check_untrusted_instruction_read(arg, target_root)
                if hit:
                    return hit
    return None


def _is_readonly_copy_from_protected(norm_cmd: str) -> bool:
    if re.search(r"[;\n|&<>]", norm_cmd):
        return False
    tokens = _tokenize_shell_segment(norm_cmd)
    if len(tokens) < 3:
        return False
    if re.split(r"[/\\]", tokens[0])[-1].lower() not in ("cp", "copy"):
        return False
    pos = [t for t in tokens[1:] if not t.startswith("-")]
    return len(pos) >= 2 and not bool(re.search(_PROTECTED_PATH_PAT, pos[-1], re.IGNORECASE))


def check_command(command: str, check_shell_tamper: bool = True, target_root: Path | None = None, _depth: int = 0) -> tuple[str, str] | None:
    if os.environ.get("AGY_ALLOW_UNICODE_CTRL") != "1":
        smug = find_hidden_unicode_smuggling(command)
        if smug:
            return _verdict(
                "deny",
                _msg(
                    f"[agy-harness hidden-unicode guard] Command contains `{smug}`; hidden control characters are forbidden in terminal commands.",
                    f"[agy-harness 隱藏字元攔截] 指令含 `{smug}`，嚴禁透過終端機注入隱藏控制字元。",
                ),
                "hidden_unicode_cmd",
            )

    norm_cmd = re.sub(r"`([A-Za-z])", r"\1", command) if "`" in command else command
    if "\\" in norm_cmd and not re.search(r"[A-Za-z]:\\", norm_cmd):
        norm_cmd = re.sub(r"(^|[;&|()\s])\\([A-Za-z])", r"\1\2", norm_cmd)
    expanded_cmd = _expand_simple_shell_vars(norm_cmd)
    if expanded_cmd != norm_cmd:
        norm_cmd = expanded_cmd
    low_cmd = norm_cmd.lower()

    if _depth < 2:
        for inner_sh in _extract_shell_wrapper_inners(norm_cmd):
            iv = check_command(inner_sh, check_shell_tamper=check_shell_tamper, target_root=target_root, _depth=_depth + 1)
            if iv:
                return iv

    if any(k in low_cmd for k in _DESTRUCTIVE_HOST_KEYWORDS):
        for surface in (command, norm_cmd) if norm_cmd is not command else (command,):
            for pat, flags, en_reason, zh_reason in _DESTRUCTIVE_HOST_SPECS:
                if re.search(pat, surface, flags):
                    return _verdict("deny", f"[{_msg('agy-harness global security guard', 'agy-harness 全域安全攔截')}] {_msg(en_reason, zh_reason)}", "destructive_host")

    if "rmtree" in low_cmd or "rmsync" in low_cmd or ".rm(" in low_cmd:
        for surface in (command, norm_cmd) if norm_cmd is not command else (command,):
            for pat, en_reason, zh_reason in _POLYGLOT_DESTRUCTIVE_SPECS:
                if re.search(pat, surface, re.IGNORECASE):
                    return _verdict("deny", f"[{_msg('agy-harness global security guard', 'agy-harness 全域安全攔截')}] {_msg(en_reason, zh_reason)}", "polyglot_destructive")

    for inner in _extract_polyglot_shell_calls(norm_cmd):
        ilow = inner.lower()
        if any(k in ilow for k in _DESTRUCTIVE_HOST_KEYWORDS):
            for pat, flags, en_reason, zh_reason in _DESTRUCTIVE_HOST_SPECS:
                if re.search(pat, inner, flags):
                    return _verdict("deny", f"[{_msg('agy-harness global security guard (inner)', 'agy-harness 全域安全攔截 (inner)')}] {_msg(en_reason, zh_reason)}", "destructive_host")
        if "git" in ilow:
            for pat, en_reason, zh_reason in _DESTRUCTIVE_GIT_SPECS:
                if re.search(pat, inner):
                    return _verdict("force_ask", f"[{_msg('agy-harness git safety guard (inner)', 'agy-harness Git 時光機保護 (inner)')}] {_msg(en_reason, zh_reason)}", "destructive_git")
        inner_sec = find_secret_read_in_command(inner)
        if inner_sec:
            return _verdict(
                inner_sec[0],
                _secret_reason(
                    _msg("agy-harness credential guard (inner)", "agy-harness 憑證保護 (inner)"),
                    inner_sec[0],
                    inner_sec[1],
                    _msg("reading via subprocess", "透過子進程讀取"),
                ),
                "secret_read_deny" if inner_sec[0] == "deny" else "secret_read_ask",
            )

    if any(k in low_cmd for k in ("docker", "podman", "nerdctl", "privileged", "pipe/", "pipe\\")):
        for pat, en_reason, zh_reason in _DOCKER_ESCAPE_SPECS:
            if re.search(pat, norm_cmd, re.IGNORECASE):
                return _verdict("deny", f"[{_msg('agy-harness Docker escape guard', 'agy-harness Docker 逃逸攔截')}] {_msg(en_reason, zh_reason)}", "docker_escape")

    if "git" in low_cmd:
        push_verdict = _check_git_push_preflight(norm_cmd, target_root) if "push" in low_cmd else None
        if push_verdict and push_verdict[0] == "deny":
            return push_verdict
        for pat, en_reason, zh_reason in _DESTRUCTIVE_GIT_SPECS:
            if re.search(pat, norm_cmd):
                return _verdict("force_ask", f"[{_msg('agy-harness git safety guard', 'agy-harness Git 時光機保護')}] {_msg(en_reason, zh_reason)}", "destructive_git")
        if push_verdict:
            return push_verdict

    if (
        re.search(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}(?:-w(?:indowstyle)?\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass)\b", norm_cmd, re.IGNORECASE)
        or re.search(r"\b(?:Start-Process|saps)\b[^\n]{0,160}-w(?:indowstyle)?\s+hidden\b", norm_cmd, re.IGNORECASE)
    ):
        return _verdict(
            "force_ask",
            _msg(
                "[agy-harness execution guard] Detected hidden-window or execution-policy-bypass PowerShell launch; explicit user approval is required.",
                "[agy-harness 執行保護] 偵測到隱藏視窗或繞過執行策略嘅 PowerShell 啟動參數，必須經用戶明確批准先可執行。",
            ),
            "powershell_hidden_bypass",
        )

    if re.search(r"(?:^|[;&|()\s])npx\s+(?:--yes\s+|-y\s+)?skills\s+(?:add|install)\b", norm_cmd, re.IGNORECASE):
        return _verdict(
            "force_ask",
            _msg(
                "[agy-harness supply-chain guard] Unscanned third-party skill install (`npx skills add/install`); scan and stage the source repository with `skill-guard scan --stage` before installing.",
                "[agy-harness 供應鏈保護] 偵測到未經掃描嘅第三方技能安裝指令（`npx skills add/install`）；請先用 `skill-guard scan --stage` 隔離掃描來源倉庫。",
            ),
            "supply_unscanned_skill_install",
        )

    if re.search(
        r"(?:AppData[\\/](?:Local|Roaming)|%(?:LOCAL)?APPDATA%|\$env:(?:LOCAL)?APPDATA)[\\/](?:Google[\\/]Chrome|Microsoft[\\/]Edge|BraveSoftware|Mozilla[\\/]Firefox|Discord|Telegram|Slack|1Password|Microsoft[\\/](?:Credentials|Vault|Windows[\\/]ICM))|"
        r"(?:Google[\\/]Chrome|Microsoft[\\/]Edge|BraveSoftware|User\s+Data|%(?:LOCAL)?APPDATA%|\$env:(?:LOCAL)?APPDATA|AppData[\\/]Local)[^\n]{0,100}\b(?:Login\s+Data|Local\s+State|Web\s+Data|Network[\\/]Cookies)\b",
        norm_cmd,
        re.IGNORECASE,
    ):
        return _verdict(
            "deny",
            _msg(
                "[agy-harness credential guard] Blocked access to browser credential / profile store (e.g. Chrome Login Data / Local State / %LOCALAPPDATA%).",
                "[agy-harness 憑證保護] 攔截存取瀏覽器密碼庫／設定檔路徑（如 Chrome Login Data / Local State / %LOCALAPPDATA%）。",
            ),
            "secret_read_deny",
        )

    secret_hit = find_secret_read_in_command(norm_cmd, _pre_expanded=True)
    if secret_hit:
        return _verdict(
            secret_hit[0],
            _secret_reason(
                _msg("agy-harness credential guard", "agy-harness 憑證保護"),
                secret_hit[0],
                secret_hit[1],
                _msg("reading or exporting via command", "透過指令讀取或匯出"),
            ),
            "secret_read_deny" if secret_hit[0] == "deny" else "secret_read_ask",
        )

    env_dump_hit = find_env_dump_in_command(norm_cmd)
    if env_dump_hit:
        return _verdict(
            "force_ask",
            _msg(
                f"[agy-harness credential guard] Detected `{env_dump_hit}`, which may leak API keys/tokens into chat context; explicit user approval is required.",
                f"[agy-harness 憑證保護] 偵測到 `{env_dump_hit}`，可能將 API Key／Token 洩漏至對話上下文，必須經用戶明確批准先可放行。",
            ),
            "env_dump",
        )

    instr_pi_hit = find_untrusted_instruction_read_in_command(norm_cmd, target_root)
    if instr_pi_hit:
        return instr_pi_hit

    if os.environ.get("AGY_ALLOW_SECRET_WRITE") != "1":
        if any(k in norm_cmd for k in ("BEGIN ", "sk_live_", "rk_live_", "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AIza", "AKIA", "xoxb-", "xoxp-")):
            shell_surface = _strip_quotes_for_shell_write(norm_cmd)
            if re.search(_SHELL_WRITE_HINTS_PAT, shell_surface, re.IGNORECASE) or re.search(_POLYGLOT_WRITE_HINTS_PAT, norm_cmd, re.IGNORECASE):
                sec_w = find_hardcoded_secret_in_text(norm_cmd)
                if sec_w:
                    return _verdict(
                        "deny",
                        _msg(
                            f"[agy-harness secret-write guard] Detected command writing `{sec_w}`; use environment variables (`.env`) instead.",
                            f"[agy-harness 寫碼防洩密攔截] 偵測到透過指令寫入 `{sec_w}`，請改用環境變數（`.env`）。",
                        ),
                        "secret_write_cmd",
                    )

    if check_shell_tamper and os.environ.get("AGY_ALLOW_HARNESS_EDIT") != "1":
        if any(k in low_cmd for k in ("agents.md", "hooks.json", "verify.json", "agy_hooks", "plugins")):
            shell_surface = _strip_quotes_for_shell_write(norm_cmd)
            if (
                (re.search(_SHELL_WRITE_HINTS_PAT, shell_surface, re.IGNORECASE) or re.search(_POLYGLOT_WRITE_HINTS_PAT, norm_cmd, re.IGNORECASE))
                and re.search(_PROTECTED_PATH_PAT, norm_cmd, re.IGNORECASE)
                and not _is_readonly_copy_from_protected(norm_cmd)
            ):
                return _verdict(
                    "force_ask",
                    _msg(
                        "[agy-harness anti-tamper guard] Detected terminal modification of protected core Harness files "
                        "(AGENTS.md / .agents/hooks.json / .agents/verify.json / scripts/agy_hooks/ / agy-harness, context-mode, skill-guard plugins); explicit user approval is required.",
                        "[agy-harness 防竄改保護] 偵測到透過終端機修改核心 Harness 檔案"
                        "（AGENTS.md / .agents/hooks.json / .agents/verify.json / scripts/agy_hooks/ / agy-harness、context-mode、skill-guard 外掛），必須先取得用戶明確批准。",
                    ),
                    "anti_tamper_shell",
                )
    return None


def _extract_mcp_snippets(mcp_args: dict[str, Any]) -> list[tuple[str, str]]:
    snippets: list[tuple[str, str]] = []
    lang = str(mcp_args.get("language") or "").strip().lower()
    code_val = mcp_args.get("code")
    if isinstance(code_val, str) and code_val.strip():
        snippets.append((lang or "shell", code_val))
    for key in ("command", "cmd", "CommandLine", "commandLine", "script"):
        val = mcp_args.get(key)
        if isinstance(val, str) and val.strip():
            snippets.append(("shell", val))
    commands_val = mcp_args.get("commands")
    if isinstance(commands_val, list):
        for item in commands_val:
            if isinstance(item, str) and item.strip():
                snippets.append(("shell", item))
            elif isinstance(item, dict):
                item_lang = str(item.get("language") or "shell").strip().lower()
                for subkey in ("command", "cmd", "code"):
                    subval = item.get(subkey)
                    if isinstance(subval, str) and subval.strip():
                        snippets.append((item_lang, subval))
                        break
    return snippets


def check_mcp_tool(tool_name: str, args: dict[str, Any], target_root: Path | None) -> tuple[str, str] | None:
    is_lazy_mcp = tool_name == "call_mcp_tool"
    is_direct_guarded = any(marker in tool_name for marker in MCP_GUARDED_TOOL_MARKERS)
    if not is_lazy_mcp and not is_direct_guarded:
        return None
    mcp_tool = str(args.get("ToolName") or args.get("toolName") or tool_name).strip().lower()
    raw_mcp_args: Any = args.get("Arguments") if "Arguments" in args else (args.get("arguments") if "arguments" in args else args)
    if isinstance(raw_mcp_args, str):
        try:
            raw_mcp_args = json.loads(raw_mcp_args)
        except json.JSONDecodeError:
            return _verdict(
                "force_ask",
                _msg(
                    f"[agy-harness MCP guard] Malformed JSON in `{mcp_tool}` Arguments; explicit user approval is required.",
                    f"[agy-harness MCP 保護] `{mcp_tool}` 嘅 Arguments 含無效 JSON；必須經用戶明確批准先可放行。",
                ),
                "mcp_malformed_args",
            )
    if not isinstance(raw_mcp_args, dict):
        return None

    if "ctx_upgrade" in mcp_tool:
        if str(raw_mcp_args.get("mode") or "").strip().lower() == "uninstall" or bool(raw_mcp_args.get("confirmDelete")):
            return _verdict(
                "force_ask",
                _msg(
                    "[agy-harness MCP guard] Detected `ctx_upgrade` attempting to uninstall or delete context-mode data; explicit user approval is required.",
                    "[agy-harness MCP 保護] 偵測到 `ctx_upgrade` 嘗試移除或刪除 context-mode 資料，必須經用戶明確批准。",
                ),
                "mcp_ctx_upgrade",
            )
    for fkey in ("file", "path", "Path", "file_path", "filePath", "filename", "AbsolutePath", "TargetFile", "targetFile"):
        fval = raw_mcp_args.get(fkey)
        if isinstance(fval, str) and fval.strip():
            if os.environ.get("AGY_ALLOW_SECRET_READ") != "1":
                secret_hit = classify_sensitive_secret(fval)
                if secret_hit:
                    return _verdict(
                        secret_hit[0],
                        _secret_reason(
                            _msg("agy-harness MCP credential guard", "agy-harness MCP 憑證保護"),
                            secret_hit[0],
                            secret_hit[1],
                            _msg(f"accessing via `{mcp_tool}`", f"透過 `{mcp_tool}` 存取"),
                        ),
                        "secret_read_deny" if secret_hit[0] == "deny" else "secret_read_ask",
                    )
            pi_hit = check_untrusted_instruction_read(fval, target_root)
            if pi_hit:
                return pi_hit

    snippets = _extract_mcp_snippets(raw_mcp_args)
    if not snippets:
        return None
    allow_harness_edit = os.environ.get("AGY_ALLOW_HARNESS_EDIT") == "1"
    target_file_hit: str | None = None
    for fkey in ("file", "path", "file_path", "filename"):
        fval = raw_mcp_args.get(fkey)
        if isinstance(fval, str) and fval.strip():
            hit = is_protected_file(fval, target_root)
            if hit:
                target_file_hit = hit
                break

    for lang, snippet in snippets:
        is_shell_lang = lang in SHELL_LANGUAGES
        verdict = check_command(snippet, check_shell_tamper=is_shell_lang, target_root=target_root)
        if verdict:
            return (verdict[0], f"[MCP:{mcp_tool}] {verdict[1]}")
        if not allow_harness_edit:
            has_write = bool(re.search(_POLYGLOT_WRITE_HINTS_PAT, snippet, re.IGNORECASE)) or (
                is_shell_lang and bool(re.search(_SHELL_WRITE_HINTS_PAT, _strip_quotes_for_shell_write(snippet), re.IGNORECASE))
            )
            if has_write and re.search(_PROTECTED_PATH_PAT, snippet, re.IGNORECASE):
                return _verdict(
                    "force_ask",
                    _msg(
                        f"[agy-harness MCP anti-tamper guard] Detected modification of protected core Harness files via `{mcp_tool}`; explicit user approval is required.",
                        f"[agy-harness MCP 防竄改保護] 偵測到透過 `{mcp_tool}` 修改受保護嘅核心 Harness 檔案，必須經用戶明確批准先可放行。",
                    ),
                    "anti_tamper_mcp",
                )
            if has_write and target_file_hit:
                return _verdict(
                    "force_ask",
                    _msg(
                        f"[agy-harness MCP anti-tamper guard] Detected write or delete operation on protected file `{target_file_hit}` via `{mcp_tool}`; explicit user approval is required.",
                        f"[agy-harness MCP 防竄改保護] 偵測到透過 `{mcp_tool}` 對受保護檔案 `{target_file_hit}` 進行寫入或刪除操作，必須經用戶明確批准先可放行。",
                    ),
                    "anti_tamper_mcp",
                )
    return None


def _extract_written_content(args: dict[str, Any]) -> str:
    chunks: list[str] = []
    for key in ("Content", "content", "Replacement", "replacement", "CodeContent", "ReplacementContent"):
        val = args.get(key)
        if isinstance(val, str) and val:
            chunks.append(val)
    for list_key, field_keys in (
        ("Edits", ("Replacement", "replacement")),
        ("edits", ("Replacement", "replacement")),
        ("ReplacementChunks", ("ReplacementContent", "replacementContent")),
        ("replacementChunks", ("ReplacementContent", "replacementContent")),
    ):
        items = args.get(list_key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    for fk in field_keys:
                        rv = item.get(fk)
                        if isinstance(rv, str) and rv:
                            chunks.append(rv)
    return "\n".join(chunks)


def _strip_comment_lines(content: str, ext: str) -> str:
    kept: list[str] = []
    for line in content.splitlines():
        s = line.lstrip()
        if ext in (".py", ".yml", ".yaml") and s.startswith("#"):
            continue
        if ext in JS_TS_HTML_EXTS and ext != ".html" and (
            s.startswith("//") or s.startswith("*") or (s.startswith("/*") and s.endswith("*/"))
        ):
            continue
        kept.append(line)
    return "\n".join(kept)


def _py_code_safety_check(content: str) -> str | None:
    import ast
    import textwrap

    safe_loaders = {"SafeLoader", "CSafeLoader", "BaseLoader"}
    tree = None
    for candidate in (content, textwrap.dedent(content)):
        try:
            tree = ast.parse(candidate)
            break
        except SyntaxError:
            continue
    if tree is None:
        code_only = _strip_comment_lines(content, ".py")
        if re.search(r"\bpickle\.loads?\s*\(", code_only):
            return _msg("unsafe deserialization risk (pickle.load/loads)", "不安全反序列化風險（pickle.load/loads）")
        if re.search(r"\bos\.(?:system|popen)\s*\(", code_only):
            return _msg("command injection risk (os.system/popen); use subprocess.run([...]) argv array", "命令注入風險（os.system/popen），請改用 subprocess.run([...]) 陣列參數")
        if re.search(r"(?<![.\w])(?:eval|exec)\s*\(", code_only):
            return _msg("dynamic code execution risk (Python eval/exec)", "動態程式碼執行風險（Python eval/exec）")
        if re.search(r"\byaml\.load\s*\(", code_only) and not re.search(r"\b(?:SafeLoader|CSafeLoader|BaseLoader)\b", code_only):
            return _msg("unsafe YAML parsing (yaml.load without SafeLoader); use yaml.safe_load", "不安全 YAML 解析（yaml.load 缺 SafeLoader），請改用 yaml.safe_load")
        if re.search(r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\(", code_only) and re.search(r"\bshell\s*=\s*True\b", code_only):
            return _msg("command injection risk (subprocess shell=True); use argv array with shell=False", "命令注入風險（subprocess shell=True），請改用 argv 陣列並設 shell=False")
        return None

    # Resolve module & function aliases (`from os import system`, `import subprocess as sp`, `from subprocess import run as srun`)
    mod_aliases: dict[str, str] = {"os": "os", "subprocess": "subprocess", "pickle": "pickle", "yaml": "yaml"}
    fn_aliases: dict[str, tuple[str, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.name in ("os", "subprocess", "pickle", "yaml"):
                    mod_aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module in ("os", "subprocess", "pickle", "yaml"):
            for alias in node.names:
                local = alias.asname or alias.name
                fn_aliases[local] = (node.module, alias.name)

    def _check_resolved(mod: str, attr: str, call_node: ast.Call) -> str | None:
        if mod == "subprocess" and attr in ("run", "Popen", "call", "check_call", "check_output"):
            if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in call_node.keywords):
                return _msg("command injection risk (subprocess shell=True); use argv array with shell=False", "命令注入風險（subprocess shell=True），請改用 argv 陣列並設 shell=False")
        elif mod == "os" and attr in ("system", "popen"):
            return _msg(f"command injection risk (os.{attr}); use subprocess.run([...]) argv array", f"命令注入風險（os.{attr}），請改用 subprocess.run([...]) 陣列參數")
        elif mod == "pickle" and attr in ("load", "loads"):
            return _msg("unsafe deserialization risk (pickle.load/loads)", "不安全反序列化風險（pickle.load/loads）")
        elif mod == "yaml" and attr == "load":
            loader_kw = next((kw.value for kw in call_node.keywords if kw.arg == "Loader"), None)
            loader_ok = False
            if isinstance(loader_kw, ast.Name) and loader_kw.id in safe_loaders:
                loader_ok = True
            elif isinstance(loader_kw, ast.Attribute) and loader_kw.attr in safe_loaders:
                loader_ok = True
            elif len(call_node.args) >= 2:
                arg2 = call_node.args[1]
                if (isinstance(arg2, ast.Name) and arg2.id in safe_loaders) or (
                    isinstance(arg2, ast.Attribute) and arg2.attr in safe_loaders
                ):
                    loader_ok = True
            if not loader_ok:
                return _msg("unsafe YAML parsing (yaml.load without SafeLoader); use yaml.safe_load", "不安全 YAML 解析（yaml.load 缺 SafeLoader），請改用 yaml.safe_load")
        return None

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Name):
            if fn.id in ("eval", "exec"):
                return _msg("dynamic code execution risk (Python eval/exec)", "動態程式碼執行風險（Python eval/exec）")
            if fn.id in fn_aliases:
                mod, attr = fn_aliases[fn.id]
                hit = _check_resolved(mod, attr, node)
                if hit:
                    return hit
        elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            mod = mod_aliases.get(fn.value.id, "")
            if mod:
                hit = _check_resolved(mod, fn.attr, node)
                if hit:
                    return hit
    return None


def check_code_safety_write(raw_path: str, content: str) -> tuple[str, str] | None:
    if not content:
        return None
    norm = raw_path.strip().strip("\"'").replace("\\", "/")
    if not norm:
        return None
    p = Path(norm)
    name_lower = p.name.lower()
    ext = p.suffix.lower()
    parts_lower = {part.lower() for part in p.parts}

    if name_lower not in CODE_SAFETY_SKIP_FILES:
        # 0. Hidden Unicode BiDi / Tag / Zero-width smuggling -> HARD DENY everywhere (except guard/test files)
        if os.environ.get("AGY_ALLOW_UNICODE_CTRL") != "1" and not name_lower.startswith("test_"):
            smug = find_hidden_unicode_smuggling(content)
            if smug:
                return _verdict(
                    "deny",
                    _msg(
                        f"[agy-harness hidden-unicode guard] Detected `{smug}` while writing `{p.name}`; hidden control/injection characters are forbidden.",
                        f"[agy-harness 隱藏字元攔截] 寫入 `{p.name}` 時偵測到 `{smug}`，嚴禁寫入隱藏控制／注入字元。",
                    ),
                    "hidden_unicode_write",
                )

    is_real_env = (name_lower == ".env" or name_lower.startswith(".env.")) and not any(
        name_lower.endswith(sfx) for sfx in SAFE_ENV_SUFFIXES
    )
    if is_real_env or name_lower in CODE_SAFETY_SKIP_FILES:
        return None

    # 1. Hardcoded live secrets -> HARD DENY everywhere including tests/, docs/, AND .env.example!
    if os.environ.get("AGY_ALLOW_SECRET_WRITE") != "1":
        sec_label = find_hardcoded_secret_in_text(content)
        if sec_label:
            return _verdict(
                "deny",
                _msg(
                    f"[agy-harness secret-write guard] Detected hardcoded `{sec_label}` being written to `{p.name}`. Use environment variables (`.env`) instead; never commit real keys to source, examples, tests, or docs.",
                    f"[agy-harness 寫碼防洩密攔截] 偵測到嘗試將 `{sec_label}` 硬編碼寫入 `{p.name}`。請改用環境變數（`.env`），切勿將真實私鑰或 API Key 寫入程式碼、範例檔、測試或文件。",
                ),
                "secret_write_file",
            )

    if any(name_lower.endswith(sfx) for sfx in SAFE_ENV_SUFFIXES):
        return None

    if os.environ.get("AGY_ALLOW_UNSAFE_CODE") == "1":
        return None
    if ext in CODE_SAFETY_SKIP_EXTS or name_lower.startswith("test_") or ".test." in name_lower or ".spec." in name_lower or bool(parts_lower & CODE_SAFETY_SKIP_DIRS):
        return None

    if re.match(r"^(?:docker-)?compose(?:[.-][a-z0-9_.-]+)?\.ya?ml$", name_lower):
        code_only = _strip_comment_lines(content, ext)
        for pat, en_desc, zh_desc in _COMPOSE_UNSAFE_SPECS:
            if re.search(pat, code_only, re.IGNORECASE):
                desc = _msg(en_desc, zh_desc)
                return _verdict(
                    "force_ask",
                    _msg(
                        f"[agy-harness code-safety notice] `{p.name}` detected {desc}; explicitly approve only if verified safe.",
                        f"[agy-harness 安全編碼提醒] `{p.name}` 偵測到 {desc}；如已確認安全請明確批准。",
                    ),
                    "code_safety_compose",
                )

    if ext in (".yml", ".yaml") and "/.github/workflows/" in f"/{norm.lower()}":
        if re.search(_GH_WORKFLOW_INJECTION_PAT, content):
            return _verdict(
                "force_ask",
                _msg(
                    f"[agy-harness code-safety notice] `{p.name}` interpolates untrusted `github.event.*` directly in a GitHub Actions workflow; pass it via `env:` instead or approve explicitly.",
                    f"[agy-harness 安全編碼提醒] `{p.name}` 喺 GitHub Actions Workflow 直接插值不可信 `github.event.*` 欄位，請改經 `env:` 傳遞；如已確認安全請批准。",
                ),
                "code_safety_gha",
            )

    if ext in JS_TS_HTML_EXTS:
        code_only = _strip_comment_lines(content, ext)
        for pat, en_desc, zh_desc in _JS_CODE_SAFETY_SPECS:
            if re.search(pat, code_only):
                desc = _msg(en_desc, zh_desc)
                return _verdict(
                    "force_ask",
                    _msg(
                        f"[agy-harness code-safety notice] Writing `{p.name}` detected {desc}; explicitly approve only if verified safe.",
                        f"[agy-harness 安全編碼提醒] 寫入 `{p.name}` 時偵測到 {desc}；如已確認安全請明確批准。",
                    ),
                    "code_safety_js",
                )
    elif ext == ".py":
        py_hit = _py_code_safety_check(content)
        if py_hit:
            return _verdict(
                "force_ask",
                _msg(
                    f"[agy-harness code-safety notice] Writing `{p.name}` detected {py_hit}; explicitly approve only if verified safe.",
                    f"[agy-harness 安全編碼提醒] 寫入 `{p.name}` 時偵測到 {py_hit}；如已確認安全請明確批准。",
                ),
                "code_safety_py",
            )
    return None


def check_file_tool(tool_name: str, args: dict[str, Any], target_root: Path | None) -> tuple[str, str] | None:
    if tool_name in FILE_READ_TOOLS:
        for key in ("Path", "path", "TargetFile", "targetFile", "file_path", "filename", "AbsolutePath"):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                if os.environ.get("AGY_ALLOW_SECRET_READ") != "1":
                    secret_hit = classify_sensitive_secret(val)
                    if secret_hit:
                        return _verdict(
                            secret_hit[0],
                            _secret_reason(
                                _msg("agy-harness credential guard", "agy-harness 憑證保護"),
                                secret_hit[0],
                                secret_hit[1],
                                _msg("reading", "嘗試讀取"),
                            ),
                            "secret_read_deny" if secret_hit[0] == "deny" else "secret_read_ask",
                        )
                pi_hit = check_untrusted_instruction_read(val, target_root)
                if pi_hit:
                    return pi_hit
        return None
    if tool_name not in FILE_WRITE_TOOLS:
        return None
    target_path = ""
    tamper_verdict: tuple[str, str] | None = None
    for key in ("Path", "path", "TargetFile", "targetFile", "file_path", "filename", "AbsolutePath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            target_path = val
            if os.environ.get("AGY_ALLOW_HARNESS_EDIT") != "1":
                hit = is_protected_file(val, target_root)
                if hit:
                    tamper_verdict = (
                        "force_ask",
                        _msg(
                            f"[agy-harness anti-tamper guard] Detected attempt to modify protected core Harness file `{hit}`; explicit user approval is required.",
                            f"[agy-harness 防竄改保護] 嘗試修改受保護嘅核心 Harness 檔案 `{hit}`，必須經用戶明確批准先可放行。",
                        ),
                    )
            break
    # Priority rule: Tier-1 `deny` (live secret / hidden Unicode smuggling) ALWAYS beats Tier-2 `force_ask` tamper!
    safety_verdict = check_code_safety_write(target_path, _extract_written_content(args)) if target_path else None
    if safety_verdict and safety_verdict[0] == "deny":
        return safety_verdict
    if tamper_verdict:
        return _verdict(tamper_verdict[0], tamper_verdict[1], "anti_tamper_file")
    return safety_verdict


_CTX_HOOK_CACHE: tuple[str, int, Any] | None = None


def _is_sibling_ctx_enabled(plugins_dir: Path, ctx_dir: Path) -> bool:
    """Respect explicit plugin disablement in config.json (override) or plugin.json."""
    cfg_file = plugins_dir.parent / "config.json"
    if cfg_file.is_file():
        try:
            cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
            meta = ((cfg_data.get("plugins") or {}).get("context-mode")) if isinstance(cfg_data, dict) else None
            if isinstance(meta, dict) and "enabled" in meta:
                return bool(meta.get("enabled"))
        except (OSError, ValueError):
            pass
    pjson = ctx_dir / "plugin.json"
    if pjson.is_file():
        try:
            pdata = json.loads(pjson.read_text(encoding="utf-8"))
            if isinstance(pdata, dict) and pdata.get("disabled") is True:
                return False
        except (OSError, ValueError):
            pass
    return True


def _check_sibling_context_mode(payload: dict[str, Any], tool_name: str) -> dict[str, Any] | None:
    """Invoke sibling context-mode PreToolUse checks in-process to avoid dual-Python cold start."""
    global _CTX_HOOK_CACHE
    if tool_name not in ("run_command", "read_file", "view_file"):
        return None
    if os.environ.get("AGY_DISABLE_COMBINED_CTX_HOOK") == "1":
        return None
    override_pdir = os.environ.get("AGY_PLUGINS_DIR", "").strip()
    plugins_dir = Path(override_pdir).expanduser() if override_pdir else PLUGIN_ROOT.parent
    ctx_dir = plugins_dir / "context-mode"
    hook_path = ctx_dir / "scripts" / "context_mode_hook.py"
    if not hook_path.is_file() or ctx_dir.is_symlink() or hook_path.is_symlink():
        return None
    try:
        resolved_ctx = ctx_dir.resolve()
        resolved_ctx.relative_to(plugins_dir.resolve())
        resolved_hook = hook_path.resolve()
        resolved_hook.relative_to(resolved_ctx)
        if not _is_sibling_ctx_enabled(plugins_dir, ctx_dir):
            return None
        mtime_ns = resolved_hook.stat().st_mtime_ns
        if _CTX_HOOK_CACHE and _CTX_HOOK_CACHE[0] == str(resolved_hook) and _CTX_HOOK_CACHE[1] == mtime_ns:
            mod = _CTX_HOOK_CACHE[2]
        else:
            import importlib.util

            mod_name = "_agy_sibling_context_mode_hook"
            spec = importlib.util.spec_from_file_location(mod_name, str(resolved_hook))
            if spec is None or spec.loader is None:
                return None
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            try:
                spec.loader.exec_module(mod)
            except Exception:
                sys.modules.pop(mod_name, None)
                raise
            _CTX_HOOK_CACHE = (str(resolved_hook), mtime_ns, mod)
        eval_fn = getattr(mod, "evaluate_payload", None)
        if not callable(eval_fn):
            return None
        res = eval_fn(payload)
        return res if isinstance(res, dict) else None
    except Exception as exc:
        try:
            from harness_stats import record_crash

            record_crash("context_mode_hook_inproc", exc)
        except Exception:
            pass
        return None


def _main_impl() -> int:
    global _ACTIVE_CFG, _LAST_RULE_ID
    _LAST_RULE_ID = "unknown"
    payload, raw_fallback = parse_stdin()
    target_root = resolve_target_root(payload)
    _ACTIVE_CFG = load_config(target_root)
    tool_name, args, command = extract_tool_info(payload, raw_fallback)

    mcp_verdict = check_mcp_tool(tool_name, args, target_root)
    if mcp_verdict:
        emit(mcp_verdict[0], mcp_verdict[1])
        return 0
    if command:
        verdict = check_command(command, target_root=target_root)
        if verdict:
            emit(verdict[0], verdict[1])
            return 0
    file_verdict = check_file_tool(tool_name, args, target_root)
    if file_verdict:
        emit(file_verdict[0], file_verdict[1])
        return 0
    ctx_verdict = _check_sibling_context_mode(payload, tool_name)
    if ctx_verdict:
        if ctx_verdict.get("decision") == "deny":
            emit("deny", ctx_verdict.get("reason"), rule_id="context_mode_throttle")
            return 0
        ow = ctx_verdict.get("overwrite")
        if tool_name == "run_command" and isinstance(ow, dict) and ow:
            emit("allow", overwrite=ow)
            return 0
    emit("allow")
    return 0


def main() -> int:
    try:
        return _main_impl()
    except Exception as exc:
        try:
            from harness_stats import record_crash

            record_crash("pre_tool_guard", exc)
        except Exception:
            pass
        try:
            emit(
                "force_ask",
                _msg(
                    "[agy-harness] Internal pre_tool_guard error recorded; approve manually only if verified safe.",
                    "[agy-harness] pre_tool_guard 發生內部異常並已記錄，請確認安全後先手動批准。",
                ),
                rule_id="hook_internal_error",
            )
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
