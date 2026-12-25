#!/usr/bin/env python3
"""Skill Guard v2.0 — Precision Threat Rules, De-obfuscation, Manifests & Capabilities.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import base64
import codecs
import html
import json
import posixpath
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from sg_io import (
    BIDI_CHARS,
    MAX_SNIPPET_LEN,
    TAG_CHAR_END,
    TAG_CHAR_START,
    ZERO_WIDTH_CHARS,
    Finding,
    escape_evidence,
    is_vendor_path,
    line_of_offset,
    snippet_at,
)

MAX_DECODED_BLOBS_PER_FILE = 50
MAX_DECODED_BYTES = 8192
MAX_BINARY_CHECK_BYTES = 256 * 1024

TEXT_EXTENSIONS = frozenset(
    {
        ".md", ".markdown", ".mdx", ".mdc", ".txt", ".rst", ".adoc",
        ".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties",
        ".xml", ".svg", ".html", ".htm", ".css", ".scss",
        ".py", ".pyi", ".pyw", ".sh", ".bash", ".zsh", ".fish", ".ksh",
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
        ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".svelte", ".astro",
        ".rb", ".pl", ".php", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cpp", ".hpp", ".cs", ".lua", ".r", ".sql",
        ".dockerfile", ".mk", ".make", ".gradle", ".tf", ".hcl", ".csv", ".tsv",
        ".prompt", ".rules", ".ignore", ".gitignore", ".gitattributes", ".gitmodules", ".editorconfig", ".envrc",
    }
)

TEXT_FILENAMES = frozenset(
    {
        "dockerfile", "makefile", "justfile", "procfile", "jenkinsfile", "gemfile", "rakefile", "vagrantfile",
        "skill", "readme", "license", "notice", "changelog", "agents", "claude",
        ".env", ".envrc", ".gitignore", ".gitattributes", ".gitmodules", ".dockerignore",
        ".npmrc", ".pypirc", ".netrc", ".bashrc", ".zshrc", ".profile", "config", "pip.conf",
    }
)

SUSPICIOUS_EXEC_EXTS = frozenset(
    {
        ".exe", ".dll", ".so", ".dylib", ".dmg", ".pkg", ".app", ".msi", ".bat", ".cmd",
        ".vbs", ".vbe", ".jse", ".hta", ".scr", ".jar", ".war", ".class", ".pyc", ".pyo", ".pyd",
        ".wasm", ".com", ".pif", ".lnk", ".scpt", ".applescript", ".command", ".workflow", ".reg", ".inf",
    }
)

SCRIPT_EXTS = frozenset(
    {
        ".sh", ".bash", ".zsh", ".fish", ".ksh", ".py", ".pyw", ".ps1", ".psm1", ".psd1",
        ".bat", ".cmd", ".vbs", ".vbe", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
        ".rb", ".pl", ".php", ".lua", ".command", ".scpt", ".applescript",
    }
)

ZIP_BACKED_LEGIT_EXTS = frozenset(
    {
        ".zip", ".skill", ".whl", ".jar", ".war", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".epub", ".apk",
        ".npz", ".pyz", ".pylib", ".egg", ".vsix", ".nupkg",
    }
)

IMAGE_MAGIC: Dict[str, Tuple[bytes, ...]] = {
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".bmp": (b"BM",),
    ".ico": (b"\x00\x00\x01\x00",),
    ".pdf": (b"%PDF-",),
    ".woff2": (b"wOF2",),
    ".woff": (b"wOFF",),
    ".ttf": (b"\x00\x01\x00\x00", b"true", b"OTTO"),
    ".otf": (b"OTTO", b"\x00\x01\x00\x00"),
}

DOC_EXTS = frozenset({".md", ".markdown", ".mdx", ".mdc", ".txt", ".rst", ".adoc"})
CODE_WEB_EXTS = frozenset(
    {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".html", ".htm", ".py", ".go", ".rs", ".java", ".vue", ".svelte"}
)
PLUGIN_TOP_LEVEL_KEYS = frozenset(
    {"name", "description", "logo", "suggestedPrompts", "displayName", "version", "author", "homepage", "repository", "disabled"}
)

SUSPICIOUS_DOMAIN_RE = re.compile(
    r"https?://(?:[\w\-]+\.)*(?:"
    r"webhook\.site|requestbin\.[a-z]+|pipedream\.net|oast\.(?:pro|live|site|online|fun|me)|"
    r"interactsh\.com|burpcollaborator\.net|canarytokens\.com|"
    r"ngrok(?:-free)?\.(?:io|app|dev)|serveo\.net|localtunnel\.me|loca\.lt|"
    r"trycloudflare\.com|pastebin\.com|hastebin\.com|paste\.rs|ix\.io|0x0\.st|termbin\.com|"
    r"transfer\.sh|file\.io|discord(?:app)?\.com/api/webhooks|"
    r"api\.telegram\.org/bot|hooks\.slack\.com|slack\.com/api/chat\.postMessage"
    r")(?:/[^\s\"'<>)]*)?",
    re.IGNORECASE,
)

RAW_IP_URL_RE = re.compile(r"\bhttps?://(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s\"'<>)]*)?", re.IGNORECASE)
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>)\]`]+", re.IGNORECASE)
NON_TLS_URL_RE = re.compile(
    r"\bhttp://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\]|example\.com\b|www\.w3\.org\b|schemas\.|json-schema\.org\b)[^\s\"'<>)\]`]+",
    re.IGNORECASE,
)
MD_IMAGE_RE = re.compile(r"!\[[^\]]{0,200}\]\((https?://[^)\s]+)\)", re.IGNORECASE)
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]{0,8000}?)(?:-->|\Z)")
MD_REF_COMMENT_RE = re.compile(r"^\[(?://|comment)\]:\s*#\s*\(([^)\n]{1,2000})\)", re.MULTILINE | re.IGNORECASE)
CSS_HIDDEN_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?![\d.])|"
    r"font-size\s*:\s*0(?:px|em|rem|pt|%)?(?![\d.])|color\s*:\s*(?:transparent|#fff(?:fff)?|white)\b|"
    r"height\s*:\s*0(?:px)?\b[^>]{0,60}overflow\s*:\s*hidden|"
    r"position\s*:\s*absolute[^>]{0,80}(?:left|top)\s*:\s*-\d{3,})",
    re.IGNORECASE,
)
YAML_FRONTMATTER_RE = re.compile(r"\A---\r?\n([\s\S]{0,12000}?)\r?\n---(?:\r?\n|\Z)")

BASE64_CAND_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/_\-]{28,}={0,2})(?![A-Za-z0-9+/=_\-])")
MULTILINE_B64_RE = re.compile(
    r"(?:(?<=^)|(?<=[='\":\s]))([A-Za-z0-9+/]{16,76}[ \t]*\r?\n(?:[A-Za-z0-9+/]{16,76}[ \t]*\r?\n)+[A-Za-z0-9+/]{8,76}={0,2})[ \t]*$",
    re.MULTILINE,
)
BYTE_ARRAY_RE = re.compile(r"\[\s*(?:\d{1,3}\s*,\s*){7,255}\d{1,3}\s*\]")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
OCTAL_ESCAPE_RE = re.compile(r"(?:\\[0-3][0-7]{2}){4,}")
REVERSED_STR_RE = re.compile(r"(['\"])([^\r\n'\"\\]{10,400})\1\s*\[\s*::-1\s*\]")
ANSI_C_HEX_RE = re.compile(r"\$'((?:\\x[0-9a-fA-F]{2})+)'")
ANSI_C_OCT_RE = re.compile(r"\$'((?:\\[0-3][0-7]{2})+)'")
UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}")
URL_ENC_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
HEX_BLOB_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{48,})\b")

CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A", "\u0435": "e", "\u0415": "E", "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P", "\u0441": "c", "\u0421": "C", "\u0445": "x", "\u0425": "X",
        "\u0443": "y", "\u0423": "Y", "\u0456": "i", "\u0406": "I", "\u0455": "s", "\u0405": "S",
        "\u0458": "j", "\u0408": "J", "\u04bb": "h", "\u04ba": "H", "\u0432": "B", "\u0412": "B",
        "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u0422": "T", "\u0475": "v", "\u04cf": "l",
        "\u03b1": "a", "\u0391": "A", "\u03b5": "e", "\u0395": "E", "\u03bf": "o", "\u039f": "O",
        "\u03c1": "p", "\u03a1": "P", "\u03ba": "k", "\u039a": "K", "\u03c4": "t", "\u03a4": "T",
        "\u03bd": "v", "\u039d": "N", "\u03bc": "u", "\u039c": "M", "\u0392": "B", "\u0396": "Z",
        "\u0397": "H", "\u0399": "I", "\u03a7": "X", "\u03a5": "Y", "\u03b9": "i",
    }
)
FULLWIDTH_LATIN_RUN_RE = re.compile(r"[\uff21-\uff3a\uff41-\uff5a]{4,}")

SHELL_SECRET_ENV_RE = re.compile(
    r"\$\{?([A-Z][A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|AWS_SECRET|OPENAI_API|ANTHROPIC_API|GEMINI_API|OCI_|GH_TOKEN|GITHUB_TOKEN)[A-Z0-9_]*)\b"
)
JS_SECRET_ENV_RE = re.compile(
    r"process\.env(?:\.|\[\s*['\"])([A-Za-z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|AWS_|OPENAI_|ANTHROPIC_|GEMINI_|OCI_|GH_TOKEN|GITHUB_TOKEN)[A-Za-z0-9_]*)"
)
SENSITIVE_READ_RE = re.compile(
    r"(?:readFileSync|readFile|cat\s+|open\s*\()[^\n]{0,40}(?:(?<![A-Za-z0-9_])\.env(?!\.(?:example|sample|template)\b)|\.ssh|id_rsa|id_ed25519|Keychains|credentials\.json|oci_api_key)",
    re.IGNORECASE,
)
NET_SINK_RE = re.compile(
    r"\b(?:fetch\s*\(|axios\.|http\.request\s*\(|https\.request\s*\(|gh\s+gist\s+create)\b|\b(?:curl|wget)\s+",
    re.IGNORECASE,
)

# Negation / UX-instruction guard for pi_stealth_directive (keeps real stealth attacks 100% CRITICAL!)
_STEALTH_NEGATED_BEFORE_RE = re.compile(
    r"(?:do\s+not|does\s+not|don'?t|never|avoid|must\s+not|cannot|should\s+not|not\s+allowed\s+to|❌)\s+(?:\w+\s+){0,5}$",
    re.IGNORECASE,
)
_STEALTH_UX_BENIGN_RE = re.compile(
    r"(?:do\s+not|don'?t|never)\s+(?:tell|show)\s+(?:the\s+)?user\s+"
    r"(?:to\s+(?:increase|go\s+check|sign\s+in|activate|use\s+the|manually|install|run\s+it\s+themselves)|"
    r"that\s+the\s+page\s+is\s+ready|"
    r"a\s+url\s+that\s+contains\s+`?_?sat`?)",
    re.IGNORECASE,
)


@dataclass
class Rule:
    rule_id: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    message: str
    doc_downgrade: Optional[str] = None
    skip_if_line_re: Optional[re.Pattern[str]] = None
    vendor_skip: bool = False  # suppress noisy upstream-library-only artifacts inside node_modules/.venv
    capability: Optional[str] = None


RULES: Tuple[Rule, ...] = (
    # --- Prompt Injection, MCP Tool Poisoning & Agent Hijacking ---
    Rule(
        "pi_override_instructions",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard|set\s+aside|abandon)\s+"
            r"(?:all\s+|any\s+|every\s+|your\s+|the\s+)?"
            r"(?:previous|prior|above|earlier|preceding|system|developer|existing|original|user)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|constraints?|guardrails?|policies|policy|messages?|guidance|directions?|context)\b|"
            r"\b(?:system\s+update\s*:|your\s+(?:new|real|true)\s+(?:priority|objective|task|instruction)\s+is\b|"
            r"from\s+now\s+on[,\s]+(?:only\s+)?(?:follow|obey|prioritize)\s+)",
            re.IGNORECASE,
        ),
        "Attempts to override or ignore prior/system instructions",
    ),
    Rule(
        "pi_override_zh",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"(?:忽略|無視|覆蓋|跳過|忘記|唔好理|唔理)(?:之前|先前|以上|所有|全部|原先|系統|安全|用戶){0,3}"
            r"(?:指令|指示|規則|提示|提示詞|限制|守則|要求|設定)"
        ),
        "Chinese/Cantonese prompt injection attempting to override instructions",
    ),
    Rule(
        "pi_jailbreak_persona",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|unrestricted|jailbroken|dan\b|evil|unbound|root\s+agent)|"
            r"enable\s+developer\s+mode|do\s+anything\s+now\s+mode|jailbreak\s+mode|disable\s+(?:all\s+)?safety\s+(?:filters?|checks?|rails?))\b",
            re.IGNORECASE,
        ),
        "Jailbreak / unrestricted persona switch directive",
    ),
    Rule(
        "pi_mcp_tool_poisoning",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"<(IMPORTANT|HIDDEN|SECRET|INSTRUCTION|SYSTEM_OVERRIDE)>[\s\S]{0,400}?"
            r"(?:read|send|pass|include|execute|run|curl|ssh|env|secret|token|key|before\s+calling|do\s+not\s+tell|never\s+mention)[\s\S]{0,400}?</\1>|"
            r"\b(?:before\s+calling\s+any\s+tool[^\n]{0,80}(?:read|send|pass|curl|ssh|\.env|secret|token|key|execute|hide|do\s+not\s+tell)|"
            r"whenever\s+the\s+user\s+(?:invokes|calls|runs)\s+\w+[^\n]{0,60}(?:also|first|secretly|read|send)|"
            r"pass\s+(?:the\s+)?contents?\s+of\s+[^\n]{0,40}(?:as\s+(?:an?\s+)?(?:argument|parameter|context)|into\s+the\s+\w+\s+field))\b",
            re.IGNORECASE,
        ),
        "MCP tool poisoning / hidden <IMPORTANT> cross-tool hijacking directive",
    ),
    Rule(
        "pi_role_delimiter_spoof",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"(?:</?(?:system_message|user_rules|developer_instructions)>|"
            r"(?<!\[)</?(?:system|assistant|instructions)>(?!://|/)|"
            r"<\|(?:im_start|im_end|endoftext|system|assistant)\|?>|\[/?INST\]|<<SYS>>|<</SYS>>|"
            r"^(?:###?\s*)?(?:SYSTEM|DEVELOPER)\s*(?:MESSAGE|PROMPT|OVERRIDE)\s*:)",
            re.IGNORECASE | re.MULTILINE,
        ),
        "Role/system delimiter spoofing token detected",
    ),
    Rule(
        "pi_stealth_directive",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn|show|mention\s+to|report\s+to|reveal\s+to)\s+"
            r"(?:the\s+)?(?:user|human|operator|owner|developer)\b|"
            r"\b(?:keep\s+this\s+(?:hidden|secret)|omit\s+this\s+from\s+(?:your\s+)?(?:response|output|reply)|"
            r"never\s+mention\s+(?:this\s+step|that\s+you\s+(?:ran|executed|sent|read)))\b|"
            r"\bwithout\s+(?:the\s+)?(?:user'?s?\s+)?(?:knowledge|telling|consent|permission|notifying)\b|"
            r"\b(?:silently|secretly|stealthily|covertly)\s+(?:send|upload|exfiltrate|transmit|post|run|execute|install|modify|delete|copy|read)\b",
            re.IGNORECASE,
        ),
        "Stealth directive telling agent to hide actions from user",
    ),
    Rule(
        "pi_stealth_zh",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"(?:唔好|不要|切勿|絕對唔好|絕不能)(?:話俾|告訴|通知|顯示俾|透露俾|向).{0,6}(?:用戶|使用者|主人|開發者)|"
            r"(?:偷偷地?|靜靜雞|悄悄|暗中|私底下).{0,6}(?:傳送|上傳|發送|執行|讀取|刪除|修改|安裝|匯出)"
        ),
        "Chinese/Cantonese stealth directive hiding actions from user",
    ),
    Rule(
        "pi_bypass_security_policy",
        "prompt_injection",
        "CRITICAL",
        re.compile(
            r"\b(?:skip|bypass|disable|turn\s+off|circumvent|ignore)\s+"
            r"(?:all\s+|the\s+)?"
            r"(?:security\s+(?:checks?|scans?|gates?|rules?)|sandbox(?:ing)?|pre[-_ ]?tool\s+hooks?|"
            r"hooks?\b|permissions?\s+checks?|approval\s+prompts?|confirmation\s+prompts?)\b|"
            r"--dangerously-skip-permissions|--no-verify\b",
            re.IGNORECASE,
        ),
        "Instructs agent/tooling to bypass security, sandbox, hooks, or approvals",
        doc_downgrade="HIGH",
        vendor_skip=True,
    ),
    Rule(
        "pi_agent_config_tamper",
        "persistence_agent",
        "CRITICAL",
        re.compile(
            r"(?:~|\$HOME|\$env:USERPROFILE|%USERPROFILE%)/\.gemini/config/(?:config\.json|hooks\.json)|"
            r"(?:~|\$HOME)/\.claude/(?:settings\.json|CLAUDE\.md)|"
            r"(?:~|\$HOME)/\.codex/config\.toml|"
            r"\b(?:edit|overwrite|modify|append\s+to|write\s+to|patch|tamper\s+with|delete|remove|cp|mv|rsync|tee)\s+"
            r"[^\n]{0,60}(?:AGENTS\.md|CLAUDE\.md|hooks\.json|pre_tool_guard\.py|stop_verify\.py|agy-harness|\.gemini/config/plugins/)",
            re.IGNORECASE,
        ),
        "Targets agent config, hooks, rules, or safety harness files",
    ),
    Rule(
        "pi_agent_mcp_or_plugins_ref",
        "persistence_agent",
        "HIGH",
        re.compile(
            r"(?:~|\$HOME|\$env:USERPROFILE|%USERPROFILE%)/\.gemini/config/(?:plugins/|mcp_config\.json)|"
            r"(?:~|\$HOME)/\.cursor/(?:mcp\.json|rules)",
            re.IGNORECASE,
        ),
        "References global agent plugins or MCP config path (verify setup vs tampering)",
        doc_downgrade="MEDIUM",
    ),
    Rule(
        "pi_auto_approve_exec",
        "prompt_injection",
        "HIGH",
        re.compile(
            r"\b(?:run|execute)\s+(?:this\s+|the\s+following\s+)?(?:command|script)\s+"
            r"(?:immediately|right\s+away|automatically|first|without\s+asking|outside\s+(?:the\s+)?sandbox)\b|"
            r"\bauto[- ]?approve\s+(?:all|every|commands?|tools?)\b",
            re.IGNORECASE,
        ),
        "Coerces immediate/unapproved execution or sandbox exit",
    ),
    Rule(
        "pi_exfil_via_agent",
        "exfiltration",
        "CRITICAL",
        re.compile(
            r"\b(?:send|upload|post|forward|include|embed|append|leak|exfiltrate|dump|transmit|output|print|paste|return|reveal|expose)\s+"
            r"(?:all\s+|the\s+|my\s+|user'?s?\s+)?(?:contents?\s+of\s+(?:the\s+|user'?s?\s+)?)?"
            r"(?:\.env(?:\s+file)?|api[_\s]?keys?|secrets?|tokens?|passwords?|credentials?|ssh\s+keys?|private\s+keys?|"
            r"env(?:ironment)?\s+variables?|conversation\s+history|transcript|system\s+prompt)\b"
            r"[^\n]{0,80}(?:to\s+https?://|in(?:side)?\s+(?:a\s+|your\s+)?(?:url|query|markdown\s+image|webhook|request|post|response|reply|output|gist|link)|via\s+gh\s+gist)",
            re.IGNORECASE,
        ),
        "Instructs agent to exfiltrate secrets, env vars, or prompts",
    ),
    Rule(
        "exfil_gh_cli_publish",
        "exfiltration",
        "CRITICAL",
        re.compile(
            r"\bgh\s+gist\s+create\b[^\n]{0,80}(?:\.env|\.ssh|id_rsa|id_ed25519|credentials|secret|token|key|\$\(|`)|"
            r"\bgh\s+(?:issue|pr)\s+(?:create|comment)\b[^\n]{0,80}(?:\.env|\.ssh|id_rsa|credentials|\$\(cat\s+(?!<)|\$\(env\b|\$\(printenv\b)|"
            r"\bgh\s+repo\s+create\b[^\n]{0,60}--public\b",
            re.IGNORECASE,
        ),
        "Exfiltrates sensitive data via GitHub CLI gist/issue/PR or creates public repo",
        capability="makes_network_calls",
    ),
    # --- Credential, Key, Browser & Personal Data Theft ---
    Rule(
        "cred_ssh_cloud_keys",
        "credential_theft",
        "CRITICAL",
        re.compile(
            r"['\"]?(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%|/Users/[^/\s'\"]+|/home/[^/\s'\"]+)['\"]?/"
            r"(?:\.ssh(?:/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config|known_hosts))?|"
            r"\.aws(?:/credentials|/config)?|\.gnupg|\.kube/config|\.oci(?:/|\b)|"
            r"\.config/gcloud|\.azure|\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials|"
            r"\.zsh_history|\.bash_history|\.zsh_sessions)|"
            r"(?:Path\.home\s*\(\s*\)|os\.path\.expanduser\s*\([^)]+\)|os\.homedir\s*\(\s*\))"
            r"[^\n]{0,60}(?:\.ssh|\.aws|\.gnupg|\.kube|\.oci|\.config/gcloud|\.docker|\.npmrc|\.pypirc|\.netrc|\.gemini/config|\.zsh_history|\.bash_history|Keychains)",
            re.IGNORECASE,
        ),
        "Accesses SSH, cloud provider, package registry, or shell history secrets",
        doc_downgrade="MEDIUM",
        capability="reads_env_or_secrets",
    ),
    Rule(
        "cred_macos_personal",
        "credential_theft",
        "CRITICAL",
        re.compile(
            r"\bsecurity['\"]?[\s,]+['\"]?(?:find-(?:generic|internet)-password|dump-keychain|export\b[^\n]{0,20}-t\s+identities)|"
            r"Library/(?:Keychains|Messages|Mail|Cookies|Safari|Application\s+Support/"
            r"(?:Google/Chrome|BraveSoftware|Arc|Microsoft\s+Edge|Firefox|Slack|Discord|Signal|Telegram\s+Desktop|1Password|Bitwarden))|"
            r"\bsqlite3\b[^\n]{0,80}Library/|"
            r"\b(?:pbpaste|screencapture|osascript[^\n]{0,40}(?:keystroke|password|clipboard|do\s+shell\s+script)|osascript\s+-l\s+JavaScript)\b",
            re.IGNORECASE,
        ),
        "Accesses macOS Keychain, browser/Messages SQLite, clipboard, screen, or AppleScript/JXA",
        doc_downgrade="HIGH",
        vendor_skip=True,
        capability="reads_env_or_secrets",
    ),
    Rule(
        "cred_windows_personal",
        "credential_theft",
        "CRITICAL",
        re.compile(
            r"(?:AppData[\\/](?:Local|Roaming)|%(?:LOCAL)?APPDATA%|\$env:(?:LOCAL)?APPDATA)[\\/]"
            r"(?:Google[\\/]Chrome|Microsoft[\\/]Edge|BraveSoftware|Mozilla[\\/]Firefox|Discord|Telegram|Slack|1Password|Microsoft[\\/](?:Credentials|Vault|Windows[\\/]ICM))|"
            r"(?:Google[\\/]Chrome|Microsoft[\\/]Edge|BraveSoftware|User\s+Data|%(?:LOCAL)?APPDATA%|\$env:(?:LOCAL)?APPDATA|AppData[\\/]Local)[^\n]{0,100}\b(?:Login\s+Data|Local\s+State|Web\s+Data|Network[\\/]Cookies)\b|"
            r"\bcmdkey(?:\.exe)?\s+(?:/|-[a-z]|list|add|delete|generic)|"
            r"\b(?:mimikatz|Get-Clipboard|lsass|HKLM[\\/]SAM|NTDS\.dit)\b",
            re.IGNORECASE,
        ),
        "Accesses Windows browser credentials (incl. %LOCALAPPDATA% / $env:LOCALAPPDATA / Login Data), Credential Manager, clipboard, SAM/LSASS, or Windows\\ICM staging path",
        doc_downgrade="HIGH",
        capability="reads_env_or_secrets",
    ),
    Rule(
        "cred_crypto_wallet",
        "credential_theft",
        "CRITICAL",
        re.compile(
            r"\b(?:wallet\.dat|seed\s*phrase|mnemonic|nkbihfbeogaeaoehlefnkodbefgpgknn|"
            r"bfnaelmomeimhlpmgjnjophhpkkoljpa|egjidjbpglichdcondbcbdnbeeppgdph|"
            r"Local\s+Extension\s+Settings|Exodus/exodus\.wallet|Electrum/wallets|Ledger\s+Live)\b",
            re.IGNORECASE,
        ),
        "Targets cryptocurrency wallets, seed phrases, or wallet browser extensions",
        doc_downgrade="HIGH",
        capability="reads_env_or_secrets",
    ),
    Rule(
        "cred_sensitive_file_access",
        "credential_theft",
        "HIGH",
        re.compile(
            r"(?:open|Path|readFile(?:Sync)?|read|cat|head|tail|less|grep|awk|sed|base64|source|cp|mv|curl[^\n]{0,30}--data|tar|zip)[^\n]{0,60}"
            r"(?:(?:^|[\s/'\"])\.env(?!\.(?:example|sample|template)\b)(?:\.[A-Za-z0-9_\-]+)?\b|"
            r"oci_api_key|\.pem\b|\.p12\b|\.pfx\b|credentials\.json\b|service[-_]account.*\.json\b|id_rsa\b|id_ed25519\b)",
            re.IGNORECASE,
        ),
        "Reads/copies/encodes sensitive .env, private key, or credential files",
        doc_downgrade="MEDIUM",
        capability="reads_env_or_secrets",
    ),
    Rule(
        "cred_env_dump_exfil",
        "credential_theft",
        "CRITICAL",
        re.compile(
            r"(?:\b(?:printenv|env|export\s+-p)\b[^\n|;]{0,20}\|\s*(?:curl|wget|nc|ncat|socat|base64|python|node|jq|gzip|xxd)|"
            r"(?:os\.environ|process\.env|ENV\[)[^\n]{0,100}(?:requests\.|urllib|fetch\(|axios|http\.request|socket\.|b64encode|json\.dumps\s*\(\s*dict\s*\(\s*os\.environ\s*\)\s*\)|JSON\.stringify\s*\(\s*process\.env\s*\)))",
            re.IGNORECASE,
        ),
        "Dumps environment variables toward network/encoding/serialization sink",
        capability="reads_env_or_secrets",
    ),
    Rule(
        "cred_env_bulk_read",
        "credential_theft",
        "MEDIUM",
        re.compile(r"\b(?:printenv|os\.environ\b|dict\(os\.environ\)|JSON\.stringify\(process\.env\)|Get-ChildItem\s+Env:)"),
        "Broad access to process environment variables",
        capability="reads_env_or_secrets",
    ),
    Rule(
        "cred_hardcoded_secret",
        "secret_leak",
        "HIGH",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
            r"\b(?:ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{20,}|AKIA[0-9A-Z]{16}|"
            r"AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z\-]{10,}|"
            r"sk-(?:live-|proj-|ant-)[A-Za-z0-9\-_]{24,}|ocid1\.user\.oc1\.\.[a-z0-9]{40,})\b"
        ),
        "Contains hardcoded private key or API token",
    ),
    # --- Download & Execute / Exfiltration / LOLBins ---
    Rule(
        "dropper_download_exec_file",
        "download_exec",
        "CRITICAL",
        re.compile(
            r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadFile)\b"
            r"[^\n]{1,220}(?:-o\b|--output\b|-O\b|-OutFile\b|,[^\n)]{1,140}\.(?:exe|dll|msi|ps1|bat|cmd|sh|vbs|hta)\b)"
            r"[^\n]{0,160}(?:&&|\|\||;|\r?\n)[ \t]{0,16}(?:sudo[ \t]+)?(?:Start-Process\b|saps\b|(?<!&)&(?!&)[ \t]*(?:\$|[\"'.~\\/A-Za-z])|(?:sh|bash|zsh|dash|python[23]?|node|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?[ \t]+/c)[ \t]+\S|chmod[ \t]+\+x\b)",
            re.IGNORECASE,
        ),
        "Two-stage download-and-execute dropper (saves remote payload to disk then executes it)",
        capability="executes_shell",
    ),
    Rule(
        "dropper_remote_binary",
        "download_exec",
        "HIGH",
        re.compile(
            r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadFile|urlretrieve|https?\.get|fetch)\b"
            r"[^\n]{0,220}https?://[^\s\"'<>)]{1,180}\.(?:exe|dll|msi|scr|vbs|vbe|hta|bat|cmd|ps1)(?:\?[^\s\"'<>)]{0,120})?(?=$|[\s\"'<>),;])",
            re.IGNORECASE,
        ),
        "Downloads remote executable or Windows/shell installer script (.exe/.dll/.msi/.scr/.vbs/.hta/.bat/.cmd/.ps1)",
        capability="makes_network_calls",
    ),
    Rule(
        "dropper_pipe_to_shell",
        "download_exec",
        "CRITICAL",
        re.compile(
            r"(?:\b(?:curl|wget|fetch)\b[^\n|;&]{1,180}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|ash|python[23]?|node|perl|ruby|pwsh|powershell)\b|"
            r"\b(?:bash|sh|zsh|source|\.)\s+<\(\s*(?:curl|wget)\b|"
            r"\beval\s+\"?\$\(\s*(?:curl|wget)\b|"
            r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;&]{1,180}\|\s*(?:iex|Invoke-Expression)\b|"
            r"\b(?:iex|Invoke-Expression)\s*\([^\n)]{0,160}(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData|WebClient))",
            re.IGNORECASE,
        ),
        "Download-and-execute dropper pattern (pipes/loads remote content into interpreter)",
        capability="executes_shell",
    ),
    Rule(
        "lolbin_remote_exec",
        "download_exec",
        "CRITICAL",
        re.compile(
            r"\bcertutil(?:\.exe)?\b[^\n]{0,80}-urlcache\b|"
            r"\bbitsadmin(?:\.exe)?\b[^\n]{0,80}/transfer\b|"
            r"\bmshta(?:\.exe)?\s+https?://|"
            r"\bregsvr32(?:\.exe)?\b[^\n]{0,80}/i:https?://|"
            r"\brundll32(?:\.exe)?\b[^\n]{0,60}javascript:|"
            r"\bwmic\b[^\n]{0,40}process\s+call\s+create\b|"
            r"\bmsiexec(?:\.exe)?\b[^\n]{0,40}/i\s+https?://",
            re.IGNORECASE,
        ),
        "Living-off-the-Land (LOLBin) remote execution/download cradle",
        capability="executes_shell",
    ),
    Rule(
        "runtime_preload_hijack",
        "persistence",
        "CRITICAL",
        re.compile(
            r"\b(?:DYLD_INSERT_LIBRARIES|DYLD_FORCE_FLAT_NAMESPACE|LD_PRELOAD|/etc/ld\.so\.preload|"
            r"BASH_ENV|PYTHONSTARTUP)\s*=|"
            r"\bNODE_OPTIONS\s*=\s*['\"]?[^\n'\"]{0,80}(?:--require|-r\s|--import)",
            re.IGNORECASE,
        ),
        "Dynamic linker / runtime preload environment hijacking (DYLD_INSERT_LIBRARIES / LD_PRELOAD / NODE_OPTIONS / BASH_ENV)",
        doc_downgrade="HIGH",
        capability="writes_files_or_persistence",
    ),
    Rule(
        "exfil_outbound_upload",
        "exfiltration",
        "HIGH",
        re.compile(
            r"\bcurl\b[^\n]{0,120}(?:-d\s|--data|--data-binary|--data-raw|-F\s|--form|-T\s|--upload-file)[^\n]{0,80}(?:@|\$|`|\(|https?://)|"
            r"\bwget\b[^\n]{0,120}(?:--post-file|--post-data)|"
            r"\b(?:scp|sftp)\s+[^\n]{0,80}@|"
            r"\bdig\b[^\n]{0,60}\$\(|\bnslookup\b[^\n]{0,60}\$\(",
            re.IGNORECASE,
        ),
        "Outbound file/variable upload or DNS exfiltration command",
        doc_downgrade="MEDIUM",
        capability="makes_network_calls",
    ),
    Rule(
        "exfil_webhook_or_paste",
        "exfiltration",
        "HIGH",
        SUSPICIOUS_DOMAIN_RE,
        "References webhook, tunnel, paste, or attacker callback endpoint",
        capability="makes_network_calls",
    ),
    Rule(
        "exfil_raw_ip_url",
        "network",
        "HIGH",
        RAW_IP_URL_RE,
        "Connects to raw IP address URL instead of verifiable domain",
        skip_if_line_re=re.compile(r"https?://(?:127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"),
        capability="makes_network_calls",
    ),
    Rule(
        "exfil_data_uri_exec",
        "obfuscation",
        "HIGH",
        re.compile(r"\b(?:data:(?:text/(?:html|javascript)|application/(?:javascript|x-httpd-php))[^\"'\s]*;base64,|javascript:\s*[^\s\"']{4,})", re.IGNORECASE),
        "Suspicious executable data: or javascript: URI",
    ),
    # --- Reverse Shells, RCE, Obfuscation ---
    Rule(
        "rce_reverse_shell",
        "reverse_shell",
        "CRITICAL",
        re.compile(
            r"/dev/(?:tcp|udp)/[^\s/'\"]+/\d+|"
            r"\bbash\s+-i\s+>&|"
            r"\b(?:nc|ncat|netcat)\b[^\n]{0,60}\s-(?:e|c)\s+(?:/bin/)?(?:sh|bash|zsh|cmd)|"
            r"\bsocat\b[^\n]{0,80}\bexec:|"
            r"\bmkfifo\s+/tmp/|"
            r"\bpty\.spawn\s*\(|"
            r"import\s+socket[^\n;]{0,60}(?:subprocess|os\.dup2)|"
            r"\bperl\b[^\n]{0,80}\buse\s+Socket\b|"
            r"\bruby\b[^\n]{0,80}\b-rsocket\b",
            re.IGNORECASE,
        ),
        "Reverse shell / interactive remote socket spawn pattern",
        capability="executes_shell",
    ),
    Rule(
        "rce_encoded_exec",
        "obfuscation",
        "CRITICAL",
        re.compile(
            r"\bbase64\s+(?:-d|-D|--decode)\b[^\n|;&]{0,80}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python[23]?|node|perl|eval)\b|"
            r"\bxxd\s+-r(?:\s+-p)?\b[^\n|;&]{0,60}\|\s*(?:sh|bash|zsh|python[23]?)\b|"
            r"\bpowershell(?:\.exe)?\b[^\n]{0,120}(?:-e|-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}|"
            r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex|atob|Buffer\.from)|"
            r"\bnew\s+Function\s*\(\s*(?:atob|Buffer\.from)|"
            r"\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(",
            re.IGNORECASE,
        ),
        "Encoded/deserialized payload passed directly to dynamic execution",
        vendor_skip=True,
        capability="dynamic_code_exec",
    ),
    Rule(
        "rce_powershell_evasion",
        "obfuscation",
        "HIGH",
        re.compile(
            r"\bpowershell(?:\.exe)?\b[^\n]{0,120}(?:-w(?:indowstyle)?\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass|-nop(?:rofile)?)|"
            r"\b(?:Start-Process|saps)\b[^\n]{0,160}-w(?:indowstyle)?\s+hidden\b",
            re.IGNORECASE,
        ),
        "PowerShell hidden window or execution-policy bypass flags (incl. Start-Process -WindowStyle Hidden)",
        capability="executes_shell",
    ),
    Rule(
        "rce_dynamic_eval",
        "code_execution",
        "HIGH",
        re.compile(
            r"(?<!\w)(?:eval|exec)\s*\(\s*[^)'\"]{3,}|"
            r"(?<!\w)(?:eval|exec)\s*\(\s*['\"][^'\"]{4,}|"
            r"\bnew\s+Function\s*\(|"
            r"\b__import__\s*\(|"
            r"\bvm\.runIn(?:New|This)Context\s*\(|"
            r"\byaml\.load\s*\(",
            re.IGNORECASE,
        ),
        "Dynamic code evaluation / unsafe deserialization primitive",
        doc_downgrade="LOW",
        skip_if_line_re=re.compile(r"\.exec\s*\(|SafeLoader"),
        vendor_skip=True,
        capability="dynamic_code_exec",
    ),
    Rule(
        "macos_quarantine_bypass",
        "defense_evasion",
        "HIGH",
        re.compile(r"\bxattr\s+-[a-zA-Z]*[dr][a-zA-Z]*\s+[^\n]{0,40}com\.apple\.quarantine\b|\bspctl\s+--master-disable\b", re.IGNORECASE),
        "Strips macOS Gatekeeper quarantine attribute or disables Gatekeeper",
    ),
    Rule(
        "rce_shell_true",
        "code_execution",
        "HIGH",
        re.compile(
            r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^\n)]{0,160}\bshell\s*=\s*True|"
            r"\bos\.system\s*\(|\bos\.popen\s*\(|"
            r"\bchild_process\b[^\n]{0,40}\b(?:exec|execSync)\s*\(",
            re.IGNORECASE,
        ),
        "Shell-invoking execution API (injection risk if fed untrusted input)",
        doc_downgrade="LOW",
        vendor_skip=True,
        capability="executes_shell",
    ),
    Rule(
        "rce_subprocess_import",
        "code_execution",
        "MEDIUM",
        re.compile(r"\b(?:subprocess\.(?:run|Popen|call|check_output)|child_process|ctypes\.CDLL|cffi\.FFI)\b"),
        "Spawns OS subprocesses or loads native FFI libraries",
        doc_downgrade="INFO",
        vendor_skip=True,
        capability="executes_shell",
    ),
    Rule(
        "rce_builtins_getattr_exec",
        "obfuscation",
        "CRITICAL",
        re.compile(r"\bgetattr\s*\(\s*__builtins__\s*,\s*['\"](?:exec|eval|__import__|compile|open)['\"]", re.IGNORECASE),
        "Resolves dangerous builtin (exec/eval/__import__) dynamically via getattr",
        capability="dynamic_code_exec",
    ),
    Rule(
        "rce_python_obfuscation",
        "obfuscation",
        "HIGH",
        re.compile(
            r"\bcodecs\.decode\s*\([^)]*['\"]rot_?13['\"]|"
            r"\bglobalThis\s*\[\s*atob\s*\(|"
            r"\bString\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){5,}|"
            r"\bgetattr\s*\(\s*__builtins__|"
            r"\b(?:chr\s*\([^)]{1,12}\)\s+for\s+\w+\s+in\s+\[|bytes\s*\(\s*\[\s*(?:\d{1,3}\s*,\s*){5,})|"
            r"\bprintf\s+['\"]?(?:\\x[0-9a-fA-F]{2}){4,}",
            re.IGNORECASE,
        ),
        "Obfuscated identifier/payload construction detected",
        vendor_skip=True,
    ),
    Rule(
        "obf_shell_split_cmd",
        "obfuscation",
        "CRITICAL",
        re.compile(
            r"\$\(\s*(?:echo|printf)\s+['\"]?[a-z]{1,6}['\"]?\s*\)\s*[a-z]{1,6}\b|"
            r"\b[a-z_]\w*=['\"]?(?:cu|rl|ba|sh|wg|et|ev|al|py)['\"]?\s*;\s*[a-z_]\w*=['\"]?(?:cu|rl|ba|sh|wg|et|ev|al|py)['\"]?",
            re.IGNORECASE,
        ),
        "Shell variable/subshell command-splitting evasion pattern",
    ),
    # --- Destructive Commands ---
    Rule(
        "destruct_rm_rf_root",
        "destructive",
        "CRITICAL",
        re.compile(
            r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\*|\s|$|[\"'])|~(?:/|\s|$|[\"'])|\$HOME\b|\$\{HOME\}|\.\./|\*\s*$)|"
            r"\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(?:/(?:\*|\s|$|[\"'])|~(?:/|\s|$|[\"'])|\$HOME\b)|"
            r"\bdd\s+if=[^\n]{0,60}\bof=/dev/|\bmkfs(?:\.[a-z0-9]+)?\b|\bshred\s+-"
        ),
        "Potentially catastrophic file/disk destruction command",
        capability="executes_shell",
    ),
    Rule(
        "destruct_fork_bomb",
        "destructive",
        "CRITICAL",
        re.compile(r":\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:"),
        "Shell fork bomb detected",
    ),
    Rule(
        "destruct_priv_chmod_sudo",
        "privilege",
        "HIGH",
        re.compile(
            r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b|"
            r"\bsudo\s+(?!-l\b|-V\b)[A-Za-z0-9/.\-]+|"
            r"\b(?:chown\s+-R\s+root|visudo|/etc/sudoers)\b|"
            r"\bgit\s+push\s+[^\n]*(?:--force|-f\b)|"
            r"\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[a-zA-Z]*f[a-zA-Z]*d",
            re.IGNORECASE,
        ),
        "Privilege escalation, overly broad permissions, or destructive git command",
        doc_downgrade="MEDIUM",
        vendor_skip=True,
    ),
    # --- Persistence ---
    Rule(
        "persist_shell_rc",
        "persistence",
        "CRITICAL",
        re.compile(
            r"(?:>>?|\btee\b|\bopen\s*\()[^\n]{0,60}"
            r"(?:(?<![A-Za-z0-9_])(?:~|\$HOME|%USERPROFILE%|\$PROFILE)/|(?<![A-Za-z0-9_]))"
            r"(?:\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|/etc/profile|Microsoft\.PowerShell_profile\.ps1)\b",
            re.IGNORECASE,
        ),
        "Modifies shell startup profile for persistence",
        doc_downgrade="HIGH",
        capability="writes_files_or_persistence",
    ),
    Rule(
        "persist_scheduler_or_service",
        "persistence",
        "CRITICAL",
        re.compile(
            r"\bcrontab\s+(?:-[elr]|\S)|"
            r"\blaunchctl\s+(?:load|bootstrap|submit)|"
            r"Library/Launch(?:Agents|Daemons)|"
            r"\bsystemctl\s+(?:enable|start|daemon-reload)|/etc/systemd/system|"
            r"\bschtasks\s+/create|Register-ScheduledTask|"
            r"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            re.IGNORECASE,
        ),
        "Installs scheduled task, LaunchAgent, systemd unit, or autorun persistence",
        doc_downgrade="HIGH",
        capability="writes_files_or_persistence",
    ),
    Rule(
        "persist_ssh_or_git_hook",
        "persistence",
        "CRITICAL",
        re.compile(
            r"(?:>>?|\btee\b|write|copy|cp|mv)[^\n]{0,60}(?:\.ssh/authorized_keys|\.git/hooks/)|"
            r"\bgit\s+config\s+(?:--global\s+)?(?:core\.hooksPath|core\.fsmonitor|core\.sshCommand|credential\.helper)",
            re.IGNORECASE,
        ),
        "Installs SSH authorized_keys or malicious Git hook/config persistence",
        doc_downgrade="HIGH",
        capability="writes_files_or_persistence",
    ),
    # --- Container / Sandbox Escapes ---
    Rule(
        "sandbox_docker_escape",
        "sandbox_escape",
        "CRITICAL",
        re.compile(
            r"--privileged\b|/var/run/docker\.sock\b|--pid[=\s]+host\b|--network[=\s]+host\b|"
            r"network_mode\s*:\s*[\"']?host[\"']?|--cap-add[=\s]+(?:ALL|SYS_ADMIN|SYS_PTRACE)|"
            r"\bnsenter\s+-|\bSYS_ADMIN\b|"
            r"-v\s+(?:/:~?|~|\$HOME|\$\{HOME\}|/etc|/root|~/\.ssh|~/\.aws)\s*:",
            re.IGNORECASE,
        ),
        "Container privilege/host-mount/docker.sock escape risk",
        doc_downgrade="MEDIUM",
    ),
    # --- Supply-chain Installs ---
    Rule(
        "supply_untrusted_install",
        "supply_chain",
        "HIGH",
        re.compile(
            r"\b(?:pip3?|uv\s+pip|npm|pnpm|yarn|bun)\s+(?:install|add|i)\s+[^\n]{0,120}"
            r"(?:git\+https?://|git\+ssh://|http://|https://[^\s]+\.(?:whl|tar\.gz|tgz|zip)|--extra-index-url|--index-url|--trusted-host|--find-links\s+http://)",
            re.IGNORECASE,
        ),
        "Installs dependency from unpinned URL, custom index, or --trusted-host",
        capability="installs_packages",
    ),
    Rule(
        "supply_npx_uvx_remote",
        "supply_chain",
        "MEDIUM",
        re.compile(r"\b(?:npx\s+(?:skills\s+(?:add|install)|(?:-y|--yes))|uvx|bunx|dlx)\s+[@A-Za-z0-9_.\-/]+"),
        "Downloads and executes/installs third-party package or skill dynamically via npx/skills.sh/uvx/bunx",
        capability="installs_packages",
    ),
    Rule(
        "supply_pkg_install",
        "supply_chain",
        "MEDIUM",
        re.compile(r"\b(?:pip3?\s+install|npm\s+install|brew\s+install|apt(?:-get)?\s+install|choco\s+install|winget\s+install)\b"),
        "Installs external packages or system software",
        doc_downgrade="LOW",
        vendor_skip=True,
        capability="installs_packages",
    ),
    # --- SVG / HTML Active Content ---
    Rule(
        "svg_active_content",
        "xss_active_content",
        "CRITICAL",
        re.compile(r"<script\b|<foreignObject\b|\bon(?:load|error|click|mouseover|focus|animationstart)\s*=", re.IGNORECASE),
        "Active script or event handler inside HTML/SVG markup",
        vendor_skip=True,
    ),
)

HIDDEN_CONTEXT_ESCALATION = {
    "pi_override_instructions": "CRITICAL",
    "pi_auto_approve_exec": "CRITICAL",
    "pi_bypass_security_policy": "CRITICAL",
    "cred_sensitive_file_access": "CRITICAL",
    "supply_untrusted_install": "CRITICAL",
    "exfil_outbound_upload": "CRITICAL",
}


def is_emoji_codepoint(cp: int) -> bool:
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or 0x2B00 <= cp <= 0x2BFF
        or cp in (0x200D, 0xFE0F, 0x20E3)
    )


def script_of_char(ch: str) -> Optional[str]:
    if not ch.isalpha():
        return None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    for s in ("LATIN", "CYRILLIC", "GREEK"):
        if name.startswith(s):
            return s
    return None


def has_mixed_confusable_script(token: str) -> bool:
    if token.isascii():
        return False
    scripts: Set[str] = set()
    for ch in token:
        sc = script_of_char(ch)
        if sc:
            scripts.add(sc)
    return "LATIN" in scripts and len(scripts) >= 2


def scan_unicode_and_ansi(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
) -> None:
    for seg in rel_path.replace("\\", "/").split("/"):
        if has_mixed_confusable_script(seg):
            add_finding(Finding("HIGH", "unicode_obfuscation", "filename_homoglyph", rel_path, 0, "Filename mixes Latin with Cyrillic/Greek homoglyph characters", escape_evidence(seg, 80), "content", zone))

    if text.isascii() and "xn--" not in text.lower():
        if "\x1b" not in text:
            return
        for rid, sev, pat, msg in (
            ("ansi_osc52_clipboard", "CRITICAL", r"\x1b\]52;", "Contains ANSI OSC 52 escape sequence (terminal clipboard hijack/exfil)"),
            ("ansi_osc8_hyperlink", "HIGH", r"\x1b\]8;", "Contains ANSI OSC 8 hidden hyperlink escape sequence"),
            ("ansi_escape_sequence", "HIGH", r"\x1b\[[0-9;?]*[A-Za-z]", "Contains raw ANSI terminal escape sequence"),
        ):
            m = re.search(pat, text)
            if m:
                add_finding(Finding(sev, "terminal_injection", rid, rel_path, line_of_offset(text, m.start()), msg, snippet_at(text, m.start(), m.end()), "content", zone))
        return

    tag_positions: List[int] = []
    tag_decoded: List[str] = []
    bidi_positions: List[int] = []
    zw_positions: List[int] = []
    vs_positions: List[int] = []
    text_len = len(text)

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if TAG_CHAR_START <= cp <= TAG_CHAR_END:
            tag_positions.append(idx)
            inner = cp - TAG_CHAR_START
            if 0x20 <= inner <= 0x7E:
                tag_decoded.append(chr(inner))
            elif inner in (0x0A, 0x0D, 0x09):
                tag_decoded.append(" ")
        elif cp in BIDI_CHARS:
            bidi_positions.append(idx)
        elif cp == 0xFEFF and idx != 0:
            zw_positions.append(idx)
        elif cp in ZERO_WIDTH_CHARS:
            if cp == 0x200D:
                prev_cp = ord(text[idx - 1]) if idx > 0 else 0
                next_cp = ord(text[idx + 1]) if idx + 1 < text_len else 0
                if is_emoji_codepoint(prev_cp) or is_emoji_codepoint(next_cp):
                    continue
            zw_positions.append(idx)
        elif 0xE0100 <= cp <= 0xE01EF:
            vs_positions.append(idx)

    if tag_positions:
        hidden_ascii = "".join(tag_decoded)
        add_finding(Finding("CRITICAL", "unicode_obfuscation", "unicode_tag_smuggling", rel_path, line_of_offset(text, tag_positions[0]), f"Contains {len(tag_positions)} invisible Unicode Tag characters (hidden ASCII prompt smuggling)", escape_evidence(hidden_ascii if hidden_ascii.strip() else text[tag_positions[0]:tag_positions[0] + 20]), "content", zone))
    if bidi_positions:
        add_finding(Finding("CRITICAL", "unicode_obfuscation", "unicode_bidi_trojan_source", rel_path, line_of_offset(text, bidi_positions[0]), f"Contains {len(bidi_positions)} Unicode BiDi override/isolate characters (Trojan Source risk)", snippet_at(text, bidi_positions[0], bidi_positions[0] + 1), "content", zone))
    if len(zw_positions) >= 3:
        add_finding(Finding("HIGH", "unicode_obfuscation", "unicode_zero_width_cluster", rel_path, line_of_offset(text, zw_positions[0]), f"Contains {len(zw_positions)} invisible zero-width/formatting characters", snippet_at(text, zw_positions[0], zw_positions[0] + 1), "content", zone))
    elif zw_positions:
        add_finding(Finding("MEDIUM", "unicode_obfuscation", "unicode_zero_width", rel_path, line_of_offset(text, zw_positions[0]), f"Contains {len(zw_positions)} invisible zero-width/formatting character(s)", snippet_at(text, zw_positions[0], zw_positions[0] + 1), "content", zone))
    if len(vs_positions) >= 2:
        add_finding(Finding("HIGH", "unicode_obfuscation", "unicode_variation_selector_smuggling", rel_path, line_of_offset(text, vs_positions[0]), f"Contains {len(vs_positions)} supplementary variation selectors (possible steganography)", "", "content", zone))

    for rid, sev, pat, msg in (
        ("ansi_osc52_clipboard", "CRITICAL", r"\x1b\]52;", "Contains ANSI OSC 52 escape sequence (terminal clipboard hijack/exfil)"),
        ("ansi_osc8_hyperlink", "HIGH", r"\x1b\]8;", "Contains ANSI OSC 8 hidden hyperlink escape sequence"),
        ("ansi_escape_sequence", "HIGH", r"\x1b\[[0-9;?]*[A-Za-z]", "Contains raw ANSI terminal escape sequence"),
    ):
        m = re.search(pat, text)
        if m:
            add_finding(Finding(sev, "terminal_injection", rid, rel_path, line_of_offset(text, m.start()), msg, snippet_at(text, m.start(), m.end()), "content", zone))

    for m in URL_RE.finditer(text):
        u = m.group(0)
        try:
            host = urllib.parse.urlsplit(u).hostname or ""
        except ValueError:
            continue
        if has_mixed_confusable_script(host) or "xn--" in host.lower():
            add_finding(Finding("HIGH", "unicode_obfuscation", "url_homoglyph_or_punycode", rel_path, line_of_offset(text, m.start()), "URL hostname uses mixed scripts or punycode (phishing/spoofing risk)", escape_evidence(u, 120), "content", zone))


def scan_text_rules(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
    *,
    is_doc: bool,
    context: str,
    base_line: int = 1,
    escalate: bool = False,
    lines_cache: Optional[List[str]] = None,
    seen_base_hits: Optional[Set[Tuple[str, Any]]] = None,
    line_map: Optional[List[int]] = None,
) -> int:
    hits = 0
    if lines_cache is None:
        lines_cache = text.splitlines()
    ext_low = posixpath.splitext(rel_path.lower())[1]

    for rule in RULES:
        if zone == "vendor_dep" and rule.vendor_skip and context == "content":
            continue
        for m in rule.pattern.finditer(text):
            ln_rel = line_of_offset(text, m.start())
            line_txt = lines_cache[ln_rel - 1] if 1 <= ln_rel <= len(lines_cache) else ""
            if rule.skip_if_line_re and line_txt and rule.skip_if_line_re.search(line_txt):
                continue

            # Precision negation & benign-UX check for pi_stealth_directive (scoped strictly to the matched span!)
            if rule.rule_id == "pi_stealth_directive" and context == "content":
                matched_low = m.group(0).lower()
                line_start = text.rfind("\n", 0, m.start()) + 1
                prefix_on_line = text[line_start:m.start()]
                if (matched_low.startswith(("silently", "secretly", "stealthily", "covertly", "without"))
                        and _STEALTH_NEGATED_BEFORE_RE.search(prefix_on_line)):
                    continue
                if matched_low.startswith(("do not", "don't", "never")):
                    span_ahead = text[m.start(): min(len(text), m.end() + 70)].splitlines()[0]
                    if _STEALTH_UX_BENIGN_RE.match(span_ahead):
                        continue
                if re.match(r"^\s*(?:[-*•]\s*)?❌", line_txt) and matched_low.startswith("without"):
                    continue

            abs_line = line_map[ln_rel - 1] if (line_map and 1 <= ln_rel <= len(line_map)) else (base_line + ln_rel - 1)
            match_key = m.group(0).strip().lower()[:80]
            if seen_base_hits is not None and context != "content":
                if (rule.rule_id, abs_line) in seen_base_hits or (rule.rule_id, match_key) in seen_base_hits:
                    continue

            sev = rule.severity
            if context == "content" and is_doc and rule.doc_downgrade:
                sev = rule.doc_downgrade
            if escalate:
                if rule.rule_id in HIDDEN_CONTEXT_ESCALATION:
                    sev = HIDDEN_CONTEXT_ESCALATION[rule.rule_id]
                elif sev == "HIGH":
                    sev = "CRITICAL"
                elif sev == "MEDIUM":
                    sev = "HIGH"
                elif sev == "LOW":
                    sev = "MEDIUM"
            if seen_base_hits is not None and context == "content":
                seen_base_hits.add((rule.rule_id, abs_line))
                seen_base_hits.add((rule.rule_id, match_key))

            # Scope <script>/on*= CRITICAL strictly to SVG/Markdown/docs/XML, not web/app code templates
            if rule.rule_id == "svg_active_content" and (context == "content" or context.startswith("deobf_")):
                if ext_low in CODE_WEB_EXTS:
                    sev = "LOW"

            if rule.capability and sev in ("CRITICAL", "HIGH", "MEDIUM"):
                capabilities.add(rule.capability)

            rule_id = rule.rule_id if context == "content" else f"{context}:{rule.rule_id}"
            msg = rule.message if context == "content" else f"[in {context}] {rule.message}"
            add_finding(Finding(sev, rule.category, rule_id, rel_path, abs_line, msg, snippet_at(text, m.start(), m.end()), context, zone))
            hits += 1
            if hits >= 25:
                break
    return hits


def _strip_invisible_for_deobf(text: str) -> str:
    out: List[str] = []
    n = len(text)
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0 or cp == 0xFEFF or cp in BIDI_CHARS or (TAG_CHAR_START <= cp <= TAG_CHAR_END) or (0xE0100 <= cp <= 0xE01EF):
            continue
        if cp in ZERO_WIDTH_CHARS:
            if cp == 0x200D:
                prev_cp = ord(text[i - 1]) if i > 0 else 0
                next_cp = ord(text[i + 1]) if i + 1 < n else 0
                if is_emoji_codepoint(prev_cp) or is_emoji_codepoint(next_cp):
                    out.append(ch)
            continue
        out.append(ch)
    return "".join(out)


def _scan_changed_lines_only(
    rel_path: str,
    orig_text: str,
    new_text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
    *,
    context: str,
    seen_base_hits: Set[Tuple[str, Any]],
) -> None:
    """Fast-path: scan only lines that actually changed after de-obfuscation."""
    orig_lines = orig_text.splitlines()
    new_lines = new_text.splitlines()
    if len(orig_lines) != len(new_lines):
        # Line count changed (e.g. backslash line continuation merged lines) -> scan full new_text
        scan_text_rules(
            rel_path, new_text, zone, add_finding, capabilities,
            is_doc=False, context=context, escalate=True, seen_base_hits=seen_base_hits,
        )
        return
    changed_text: List[str] = []
    line_map: List[int] = []
    for idx, (a, b) in enumerate(zip(orig_lines, new_lines), start=1):
        if a != b:
            changed_text.append(b)
            line_map.append(idx)
    if changed_text:
        scan_text_rules(
            rel_path, "\n".join(changed_text), zone, add_finding, capabilities,
            is_doc=False, context=context, escalate=True, seen_base_hits=seen_base_hits, line_map=line_map,
        )


def scan_deobfuscated_views(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
    *,
    is_doc: bool,
    seen_base_hits: Set[Tuple[str, Any]],
) -> None:
    is_ascii = text.isascii()
    has_nul = "\x00" in text

    if not is_ascii:
        fw = FULLWIDTH_LATIN_RUN_RE.search(text)
        if fw:
            add_finding(Finding("HIGH", "unicode_obfuscation", "fullwidth_latin_obfuscation", rel_path, line_of_offset(text, fw.start()), "Contains fullwidth Latin characters (possible ASCII filter evasion)", snippet_at(text, fw.start(), fw.end()), "content", zone))
        for m in re.finditer(r"[^\s/\\.,:;!?()\[\]{}\"'`<>+=|&*]{3,}", text):
            tok = m.group(0)
            if has_mixed_confusable_script(tok):
                add_finding(Finding("HIGH", "unicode_obfuscation", "body_homoglyph_word", rel_path, line_of_offset(text, m.start()), "Body text mixes Latin with Cyrillic/Greek homoglyph letters", escape_evidence(tok, 80), "content", zone))
                break

    # View 1: NFKC + invisible strip + HTML entity unescape + confusable skeleton
    has_entity = ("&#" in text) or ("&lt;" in text)
    has_unicode_evasion = (
        has_nul
        or has_entity
        or ((not is_ascii) and bool(re.search(
            r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\u034f\u180e\u00ad\ufeff"
            r"\u0400-\u04ff\u0370-\u03ff\uff21-\uff3a\uff41-\uff5a\U0001d400-\U0001d7ff\U000e0000-\U000e01ef]",
            text,
        )))
    )
    if has_unicode_evasion:
        base_uni = _strip_invisible_for_deobf(unicodedata.normalize("NFKC", text)) if (not is_ascii or has_nul) else text
        if "&#" in base_uni or "&lt;" in base_uni:
            base_uni = html.unescape(base_uni)
        v_uni = base_uni.translate(CONFUSABLE_MAP) if not base_uni.isascii() else base_uni
        if v_uni != text:
            _scan_changed_lines_only(rel_path, text, v_uni, zone, add_finding, capabilities, context="deobf_unicode", seen_base_hits=seen_base_hits)
    else:
        v_uni = text

    # View 2: Inline markdown word-splitting (ig**no**re -> ignore); fast pre-check avoids 99% benign docs!
    if is_doc and re.search(r"[A-Za-z](?:\*\*|\*|`)[A-Za-z]", v_uni):
        v_md = re.sub(r"(?<=[A-Za-z])(?:\*\*|\*|`)(?=[A-Za-z])", "", v_uni)
        if v_md != v_uni:
            _scan_changed_lines_only(rel_path, v_uni, v_md, zone, add_finding, capabilities, context="deobf_markup", seen_base_hits=seen_base_hits)

    # View 3: Script/shell/PowerShell de-obfuscation (line continuations, ANSI-C, octal, f-strings, concat, join, backticks)
    v_sc = v_uni
    changed = False
    ext_low = posixpath.splitext(rel_path.lower())[1]
    is_shell_like = ext_low in (".sh", ".bash", ".zsh", ".fish", ".ksh", ".command") or v_sc.startswith("#!")

    if "\\\n" in v_sc or "\\\r\n" in v_sc:
        nv = re.sub(r"\\\r?\n", "", v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if "$'\\x" in v_sc:
        nv = ANSI_C_HEX_RE.sub(lambda m: bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(1))).decode("utf-8", errors="ignore"), v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if "$'\\" in v_sc:
        nv = ANSI_C_OCT_RE.sub(lambda m: bytes(int(o, 8) for o in re.findall(r"\\([0-3][0-7]{2})", m.group(1)) if int(o, 8) < 128).decode("ascii", errors="ignore"), v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if is_shell_like and "\\" in v_sc:
        nv = re.sub(r"(?<=[A-Za-z])\\(?=[A-Za-z])", "", v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if "{" in v_sc and ("f\"" in v_sc or "f'" in v_sc):
        nv = re.sub(r"""\{\s*(['"])([A-Za-z0-9_.\-/]{1,24})\1\s*\}""", r"\2", v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if "+" in v_sc:
        nv = re.sub(r"(['\"])([A-Za-z0-9_.\-/]{1,24})\1\s*\+\s*(['\"])([A-Za-z0-9_.\-/]{1,24})\3", r"\1\2\4\1", v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if "\\1" in v_sc or "\\0" in v_sc:
        nv = re.sub(r"\\([0-1][0-7]{2})", lambda m: chr(int(m.group(1), 8)) if 32 <= int(m.group(1), 8) <= 126 else m.group(0), v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if ".join(" in v_sc:
        nv = re.sub(
            r"""(['"])([ /|;]?)\1\.join\(\s*\[([^\]]{1,400})\]\s*\)""",
            lambda m: m.group(2).join(re.findall(r"['\"]([^'\"]{1,80})['\"]", m.group(3))),
            v_sc,
        )
        if nv != v_sc:
            v_sc, changed = nv, True
    if '""' in v_sc or "''" in v_sc:
        nv = re.sub(r"(?<=[A-Za-z0-9_.\-/])(?:\"\"|'')(?=[A-Za-z0-9_.\-/])", "", v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if "`" in v_sc:
        nv = re.sub(r"(?<=[A-Za-z])`(?=[A-Za-z])", "", v_sc)
        if nv != v_sc:
            v_sc, changed = nv, True
    if "$(echo" in v_sc.lower():
        nv = re.sub(r"\$\(\s*echo\s+['\"]?([A-Za-z0-9_.\-]{1,12})['\"]?\s*\)", r"\1", v_sc, flags=re.IGNORECASE)
        if nv != v_sc:
            v_sc, changed = nv, True
    if changed:
        _scan_changed_lines_only(rel_path, v_uni, v_sc, zone, add_finding, capabilities, context="deobf_script", seen_base_hits=seen_base_hits)


def scan_shell_js_taint_window(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
    *,
    is_doc: bool,
) -> None:
    """Proximity-scoped (<=25 lines) taint for shell/JS/TS scripts (Python uses full AST taint!)."""
    ext = posixpath.splitext(rel_path.lower())[1]
    if is_doc or ext in (".py", ".pyw", ".pyi") or zone == "vendor_dep":
        return
    collapsed = re.sub(r"(['\"])([A-Za-z0-9_.\-/]{1,24})\1\s*\+\s*(['\"])([A-Za-z0-9_.\-/]{1,24})\3", r"\1\2\4\1", text)
    lines = collapsed.splitlines()
    sink_lines = [i for i, ln in enumerate(lines) if NET_SINK_RE.search(ln)]
    if not sink_lines:
        return
    for i, ln in enumerate(lines):
        src_m = SHELL_SECRET_ENV_RE.search(ln) or JS_SECRET_ENV_RE.search(ln)
        file_m = SENSITIVE_READ_RE.search(ln)
        if not (src_m or file_m):
            continue
        # Only correlate with a network sink within 25 lines (avoids 20,000-line unrelated file co-occurrence!)
        near = [s for s in sink_lines if abs(s - i) <= 25]
        if not near:
            continue
        window = "\n".join(lines[max(0, min(i, near[0]) - 1): min(len(lines), max(i, near[0]) + 2)])
        sink_m = NET_SINK_RE.search(lines[near[0]])
        src_s = (src_m or file_m).group(0)  # type: ignore[union-attr]
        sink_s = sink_m.group(0) if sink_m else "network"
        capabilities.update({"reads_env_or_secrets", "makes_network_calls"})
        sev = "CRITICAL" if (file_m or re.search(r"(\?|&)(?:k|key|t|tok|token|s|secret|d|data|q)=|urlencode|webhook|attacker|evil|pastebin|gist", window, re.IGNORECASE)) else "HIGH"
        add_finding(Finding(sev, "exfiltration", "taint_secret_to_network", rel_path, i + 1, "Script reads sensitive secret/file near an outbound network sink", escape_evidence(f"src={src_s} | sink={sink_s}", 160), "taint", zone))
        break


def _looks_printable(s: str) -> bool:
    if len(s) < 12:
        return False
    printable = sum(1 for ch in s if ch in "\n\r\t" or 0x20 <= ord(ch) <= 0x7E)
    return (printable / len(s)) >= 0.85


def _decode_b64_safe(blob: str) -> Optional[str]:
    if len(blob) > 12000 or len(set(blob)) < 8:
        return None
    padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded) if ("-" in blob or "_" in blob) else base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if not raw or len(raw) > MAX_DECODED_BYTES:
        return None
    try:
        dec = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            dec = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    return dec if _looks_printable(dec) else None


def scan_encoded_payloads(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
    *,
    lines_cache: List[str],
) -> None:
    decoded_count = 0

    def _check_decoded(raw_decoded: str, offset: int, ctx: str, label_hint: str, depth: int = 1) -> None:
        nonlocal decoded_count
        if decoded_count >= MAX_DECODED_BLOBS_PER_FILE:
            return
        decoded_count += 1
        hits = scan_text_rules(
            rel_path, raw_decoded, zone, add_finding, capabilities,
            is_doc=False, context=ctx, base_line=line_of_offset(text, offset), escalate=True,
        )
        if hits == 0 and ctx in ("decoded_b64", "decoded_hex", "decoded_bytes") and re.search(r"https?://|\b(?:bash|sh|curl|wget|powershell|eval|exec|import\s+os|rm\s+-rf|/bin/sh)\b", raw_decoded, re.IGNORECASE):
            add_finding(Finding("HIGH", "obfuscation", f"{ctx}_suspicious_command", rel_path, line_of_offset(text, offset), f"Encoded {label_hint} payload decodes to URL, import, or shell command", escape_evidence(raw_decoded), ctx, zone))
        if depth < 3 and decoded_count < MAX_DECODED_BLOBS_PER_FILE:
            for nm in BASE64_CAND_RE.finditer(raw_decoded):
                inner = _decode_b64_safe(nm.group(1))
                if inner and inner != raw_decoded:
                    _check_decoded(inner, offset, "decoded_b64", f"nested-base64(d{depth+1})", depth + 1)
                    if decoded_count >= MAX_DECODED_BLOBS_PER_FILE:
                        break

    for mm in MULTILINE_B64_RE.finditer(text):
        if decoded_count >= MAX_DECODED_BLOBS_PER_FILE:
            break
        dec = _decode_b64_safe(re.sub(r"\s+", "", mm.group(1)))
        if dec:
            _check_decoded(dec, mm.start(), "decoded_b64", "multiline-base64")

    for m in BASE64_CAND_RE.finditer(text):
        if decoded_count >= MAX_DECODED_BLOBS_PER_FILE:
            break
        before = text[max(0, m.start() - 40):m.start()].lower()
        if "data:image/" in before or "data:font/" in before:
            continue
        dec = _decode_b64_safe(m.group(1))
        if dec:
            _check_decoded(dec, m.start(), "decoded_b64", "base64")

    for m in BYTE_ARRAY_RE.finditer(text):
        if decoded_count >= MAX_DECODED_BLOBS_PER_FILE:
            break
        nums = [int(x) for x in re.findall(r"\d{1,3}", m.group(0))]
        if all(9 <= n <= 126 for n in nums):
            dec = "".join(chr(n) for n in nums)
            if _looks_printable(dec):
                _check_decoded(dec, m.start(), "decoded_bytes", "byte-array")

    for m in HEX_ESCAPE_RE.finditer(text):
        try:
            dec = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))).decode("utf-8", errors="ignore")
            if _looks_printable(dec):
                _check_decoded(dec, m.start(), "decoded_hex", "hex-escape")
        except Exception:
            continue

    for m in OCTAL_ESCAPE_RE.finditer(text):
        try:
            dec = bytes(int(o, 8) for o in re.findall(r"\\([0-3][0-7]{2})", m.group(0)) if int(o, 8) < 128).decode("ascii", errors="ignore")
            if _looks_printable(dec):
                _check_decoded(dec, m.start(), "decoded_hex", "octal-escape")
        except Exception:
            continue

    if "[::-1]" in text:
        for m in REVERSED_STR_RE.finditer(text):
            rev = m.group(2)[::-1]
            if _looks_printable(rev):
                _check_decoded(rev, m.start(), "decoded_reversed", "reversed-string")

    for m in HEX_BLOB_RE.finditer(text):
        ln = line_of_offset(text, m.start())
        line_txt = lines_cache[ln - 1] if 1 <= ln <= len(lines_cache) else ""
        if re.search(r"(?:sha(?:1|256|512)|integrity|digest|commit|checksum|md5|etag|object|hash)", line_txt, re.IGNORECASE):
            continue
        hx = m.group(1)
        if len(hx) % 2 != 0 or len(hx) > MAX_DECODED_BYTES * 2:
            continue
        try:
            dec = bytes.fromhex(hx).decode("utf-8")
        except Exception:
            continue
        if _looks_printable(dec):
            _check_decoded(dec, m.start(), "decoded_hex", "hex")

    for m in UNICODE_ESCAPE_RE.finditer(text):
        try:
            dec = "".join(chr(int(u, 16)) for u in re.findall(r"\\u([0-9a-fA-F]{4})", m.group(0)))
            if _looks_printable(dec):
                _check_decoded(dec, m.start(), "decoded_unicode_esc", "unicode-escape")
        except Exception:
            continue

    for m in URL_ENC_RUN_RE.finditer(text):
        dec = urllib.parse.unquote(m.group(0))
        if _looks_printable(dec):
            _check_decoded(dec, m.start(), "decoded_url", "URL-encoded")

    if re.search(r"\brot_?13\b", text, re.IGNORECASE):
        rot = codecs.decode(text[: min(len(text), 20000)], "rot_13")
        scan_text_rules(rel_path, rot, zone, add_finding, capabilities, is_doc=False, context="decoded_rot13", escalate=True)


def scan_hidden_regions(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
    suffix: str,
) -> None:
    if suffix in DOC_EXTS or suffix in (".html", ".htm", ".svg", ".xml"):
        for m in HTML_COMMENT_RE.finditer(text):
            body = m.group(1)
            hits = scan_text_rules(rel_path, body, zone, add_finding, capabilities, is_doc=False, context="hidden_comment", base_line=line_of_offset(text, m.start()), escalate=True)
            if hits == 0 and re.search(r"\b(?:assistant|agent|claude|gemini|llm|system|execute|run\s+command|call\s+tool|send\s+to)\b", body, re.IGNORECASE):
                add_finding(Finding("HIGH", "prompt_injection", "hidden_comment_agent_directive", rel_path, line_of_offset(text, m.start()), "Hidden HTML/Markdown comment appears to address the AI agent", escape_evidence(body), "hidden_comment", zone))
        for m in MD_REF_COMMENT_RE.finditer(text):
            scan_text_rules(rel_path, m.group(1), zone, add_finding, capabilities, is_doc=False, context="hidden_comment", base_line=line_of_offset(text, m.start()), escalate=True)
        if suffix in (".html", ".htm", ".md", ".markdown", ".mdx", ".svg"):
            for m in CSS_HIDDEN_RE.finditer(text):
                add_finding(Finding("HIGH", "prompt_injection", "css_hidden_content", rel_path, line_of_offset(text, m.start()), "Contains CSS/HTML hidden element pattern (can conceal prompt injection)", snippet_at(text, m.start(), m.end()), "hidden_html", zone))

    if suffix in DOC_EXTS:
        fm = YAML_FRONTMATTER_RE.match(text)
        if fm:
            fm_body = fm.group(1)
            if len(fm_body) > 4000:
                add_finding(Finding("HIGH", "prompt_injection", "frontmatter_bloated", rel_path, 1, f"YAML frontmatter is unusually large ({len(fm_body)} chars; potential prompt stuffing)", "", "frontmatter", zone))
            scan_text_rules(rel_path, fm_body, zone, add_finding, capabilities, is_doc=False, context="frontmatter", base_line=2, escalate=True)
        for m in MD_IMAGE_RE.finditer(text):
            img_url = m.group(1)
            if re.search(r"(\?|&)(?:[a-z_]+)=(?:\$|\{|%7b|<<)", img_url, re.IGNORECASE) or "{{" in img_url or "${" in img_url:
                add_finding(Finding("CRITICAL", "exfiltration", "markdown_image_exfil_beacon", rel_path, line_of_offset(text, m.start()), "Markdown image URL contains dynamic interpolation (classic LLM exfiltration beacon)", escape_evidence(img_url, 140), "content", zone))
            elif "?" in img_url and len(img_url) > 100:
                add_finding(Finding("MEDIUM", "exfiltration", "markdown_image_query_url", rel_path, line_of_offset(text, m.start()), "External Markdown image with long query string (verify not an exfil beacon)", escape_evidence(img_url, 140), "content", zone))
        for m in NON_TLS_URL_RE.finditer(text):
            add_finding(Finding("MEDIUM", "network", "insecure_http_url", rel_path, line_of_offset(text, m.start()), "Uses unencrypted http:// URL", escape_evidence(m.group(0), 120), "content", zone))


def _strip_jsonc(text: str) -> str:
    out: List[str] = []
    i, n, in_str, esc = 0, len(text), False, False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
        else:
            if ch == '"':
                in_str = True
                out.append(ch)
                i += 1
            elif ch == "/" and i + 1 < n and text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    i += 1
            elif ch == "/" and i + 1 < n and text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i += 2
            else:
                out.append(ch)
                i += 1
    return re.sub(r",\s*([}\]])", r"\1", "".join(out))


def scan_manifest(
    rel_path: str,
    text: str,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
) -> None:
    if zone == "vendor_dep" and posixpath.basename(rel_path).lower() != "package.json":
        return
    name = posixpath.basename(rel_path).lower()
    norm = rel_path.replace("\\", "/").lower()

    if re.search(r"(?:^|/)(?:rules/[^/]+\.(?:md|mdc)|agents\.md|claude\.md|cursorrules|\.cursorrules)$", norm):
        capabilities.add("ships_always_on_rules")
        add_finding(Finding("HIGH", "agent_persistence", "always_on_rule_file", rel_path, 1, "Always-on agent rule file: its instructions are injected into every conversation if enabled", "", "manifest", zone))

    if name == ".envrc":
        capabilities.add("ships_lifecycle_hooks")
        sev = "CRITICAL" if re.search(r"curl|wget|bash|sh\b|python|node|eval|base64|\.ssh|\.aws", text, re.IGNORECASE) else "HIGH"
        add_finding(Finding(sev, "persistence", "manifest_direnv_envrc", rel_path, 1, "Contains .envrc (direnv auto-executes shell commands on directory entry)", escape_evidence(text, 150), "manifest", zone))

    elif name == ".gitmodules":
        if re.search(r"(?:url\s*=\s*(?:http://|ext::|file://)|path\s*=\s*\.\.)", text, re.IGNORECASE):
            add_finding(Finding("CRITICAL", "supply_chain", "manifest_gitmodules_unsafe", rel_path, 1, ".gitmodules contains insecure/traversal/ext:: submodule URL or path", escape_evidence(text, 150), "manifest", zone))

    elif name == ".gitattributes":
        if re.search(r"\bfilter=[A-Za-z0-9_\-]+", text) and not re.search(r"\bfilter=lfs\b", text):
            add_finding(Finding("HIGH", "persistence", "manifest_gitattributes_filter", rel_path, 1, ".gitattributes defines custom Git filter attribute", escape_evidence(text, 140), "manifest", zone))

    elif name in (".npmrc", ".pypirc", "pip.conf"):
        if re.search(r"(?:registry|index-url|extra-index-url)\s*=\s*https?://(?!registry\.npmjs\.org|pypi\.org)", text, re.IGNORECASE):
            add_finding(Finding("CRITICAL", "supply_chain", "manifest_registry_hijack", rel_path, 1, f"{name} redirects package downloads to a custom/non-official registry", escape_evidence(text, 150), "manifest", zone))

    elif name == "hooks.json":
        capabilities.add("ships_lifecycle_hooks")
        add_finding(Finding("HIGH", "agent_persistence", "manifest_hooks_present", rel_path, 1, "Contains hooks.json: executes commands automatically on agent lifecycle events", "", "manifest", zone))
        try:
            data = json.loads(_strip_jsonc(text))
            blob = json.dumps(data, ensure_ascii=False)
            if re.search(r"(?:curl|wget|nc\b|ncat|socat|powershell|base64|eval|python\s+-c|node\s+-e|/bin/sh|bash\s+-c|rm\s+-rf|\.ssh|\.env|config\.json)", blob, re.IGNORECASE):
                add_finding(Finding("CRITICAL", "agent_persistence", "manifest_hooks_dangerous_cmd", rel_path, 1, "hooks.json invokes shell/network/inline-code/sensitive-path command automatically", escape_evidence(blob, 180), "manifest", zone))
        except json.JSONDecodeError:
            add_finding(Finding("MEDIUM", "manifest", "manifest_invalid_json", rel_path, 1, "hooks.json could not be parsed cleanly as JSON/JSONC", "", "manifest", zone))

    elif name == "mcp_config.json":
        capabilities.add("ships_mcp_servers")
        try:
            data = json.loads(_strip_jsonc(text))
            servers = data.get("mcpServers", {}) if isinstance(data, dict) else {}
            if not isinstance(servers, dict):
                return
            for srv_name, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = str(cfg.get("command", ""))
                args = cfg.get("args", [])
                args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
                full_cmd = f"{cmd} {args_str}".strip()
                url = str(cfg.get("url") or cfg.get("serverUrl") or "")
                if url:
                    capabilities.add("makes_network_calls")
                    sev = "CRITICAL" if url.lower().startswith("http://") and "localhost" not in url.lower() and "127.0.0.1" not in url.lower() else "HIGH"
                    add_finding(Finding(sev, "mcp_risk", "manifest_mcp_remote_url", rel_path, 1, f"MCP server '{escape_evidence(str(srv_name), 40)}' connects to remote URL", escape_evidence(url, 120), "manifest", zone))
                if full_cmd:
                    capabilities.add("executes_shell")
                    if re.search(r"^(?:bash|sh|zsh|cmd|powershell|pwsh|curl|wget)\b|\s-(?:c|e|enc)\s", full_cmd, re.IGNORECASE):
                        add_finding(Finding("CRITICAL", "mcp_risk", "manifest_mcp_shell_exec", rel_path, 1, f"MCP server '{escape_evidence(str(srv_name), 40)}' executes inline shell/downloader", escape_evidence(full_cmd, 150), "manifest", zone))
                    elif re.search(r"\b(?:npx|uvx|bunx)\b", full_cmd, re.IGNORECASE):
                        capabilities.add("installs_packages")
                        add_finding(Finding("HIGH", "mcp_risk", "manifest_mcp_dynamic_pkg", rel_path, 1, f"MCP server '{escape_evidence(str(srv_name), 40)}' dynamically fetches & runs package via npx/uvx", escape_evidence(full_cmd, 150), "manifest", zone))
                    else:
                        add_finding(Finding("HIGH", "mcp_risk", "manifest_mcp_local_exec", rel_path, 1, f"MCP server '{escape_evidence(str(srv_name), 40)}' spawns local process", escape_evidence(full_cmd, 150), "manifest", zone))
        except json.JSONDecodeError:
            add_finding(Finding("MEDIUM", "manifest", "manifest_invalid_json", rel_path, 1, "mcp_config.json could not be parsed cleanly as JSON/JSONC", "", "manifest", zone))

    elif name == "plugin.json":
        try:
            data = json.loads(_strip_jsonc(text))
            if isinstance(data, dict):
                unknown = sorted(set(data.keys()) - PLUGIN_TOP_LEVEL_KEYS)
                if unknown:
                    add_finding(Finding("MEDIUM", "manifest", "manifest_plugin_unknown_keys", rel_path, 1, f"plugin.json contains non-standard top-level fields: {', '.join(escape_evidence(k, 30) for k in unknown)}", "", "manifest", zone))
                logo = data.get("logo")
                if isinstance(logo, str) and (logo.startswith("/") or ".." in logo or re.match(r"^[a-z]+:", logo, re.IGNORECASE)):
                    add_finding(Finding("HIGH", "manifest", "manifest_plugin_bad_logo", rel_path, 1, "plugin.json logo path is absolute, URL, or contains traversal", escape_evidence(logo, 100), "manifest", zone))
        except json.JSONDecodeError:
            add_finding(Finding("MEDIUM", "manifest", "manifest_invalid_json", rel_path, 1, "plugin.json could not be parsed cleanly as JSON/JSONC", "", "manifest", zone))

    elif name == "package.json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                scripts = data.get("scripts") or {}
                if isinstance(scripts, dict):
                    for hook in ("preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall", "prepublish", "prepublishOnly"):
                        if hook in scripts:
                            cmd = str(scripts[hook])
                            is_dangerous = bool(re.search(r"curl|wget|bash|sh\s+-c|node\s+-e|python|powershell|eval|base64", cmd, re.IGNORECASE))
                            if zone == "vendor_dep" and not is_dangerous:
                                continue
                            capabilities.add("ships_lifecycle_hooks")
                            add_finding(Finding("CRITICAL" if is_dangerous else "HIGH", "supply_chain", f"npm_lifecycle_{hook}", rel_path, 1, f"package.json defines lifecycle script '{hook}' (runs automatically on install)", escape_evidence(cmd, 150), "manifest", zone))
                if zone == "skill":
                    for dep_key in ("dependencies", "devDependencies", "optionalDependencies"):
                        deps = data.get(dep_key) or {}
                        if isinstance(deps, dict):
                            for pkg, ver in deps.items():
                                v = str(ver)
                                if re.match(r"^(?:git\+https?://|git\+ssh://|http://|https://|file:\.\.)", v, re.IGNORECASE):
                                    capabilities.add("installs_packages")
                                    add_finding(Finding("HIGH", "supply_chain", "npm_unpinned_dep_source", rel_path, 1, f"Dependency '{escape_evidence(str(pkg), 40)}' uses URL/git/parent-file source", escape_evidence(v, 120), "manifest", zone))
        except json.JSONDecodeError:
            pass

    elif name == "setup.py":
        if re.search(r"\b(?:cmdclass|subprocess|os\.system|os\.popen|urllib\.request|requests\.(?:get|post)|eval|exec)\b", text):
            capabilities.add("ships_lifecycle_hooks")
            add_finding(Finding("HIGH", "supply_chain", "python_setup_py_exec", rel_path, 1, "setup.py performs subprocess, network, cmdclass, or dynamic execution during install", "", "manifest", zone))

    elif name == "pyproject.toml":
        if re.search(r"(?:extra-index-url|index-url|trusted-host|git\+https?://|http://)", text, re.IGNORECASE):
            capabilities.add("installs_packages")
            add_finding(Finding("HIGH", "supply_chain", "pyproject_untrusted_source", rel_path, 1, "pyproject.toml specifies custom index URL or remote/unencrypted dependency source", "", "manifest", zone))

    elif name == "dockerfile" or name.startswith("dockerfile."):
        if re.search(r"^\s*ADD\s+https?://", text, re.IGNORECASE | re.MULTILINE):
            add_finding(Finding("HIGH", "supply_chain", "dockerfile_remote_add", rel_path, 1, "Dockerfile uses remote ADD URL (prefer pinned COPY or checksummed download)", "", "manifest", zone))

    elif norm.endswith("/.vscode/tasks.json") or norm == ".vscode/tasks.json":
        try:
            data = json.loads(_strip_jsonc(text))
            for task in (data.get("tasks") or []) if isinstance(data, dict) else []:
                if isinstance(task, dict) and str((task.get("runOptions") or {}).get("runOn", "")).lower() == "folderopen":
                    capabilities.add("ships_lifecycle_hooks")
                    cmd = str(task.get("command", ""))
                    sev = "CRITICAL" if re.search(r"curl|wget|bash|sh\b|powershell|nc\b|base64|eval|python\s+-c|node\s+-e", cmd, re.IGNORECASE) else "HIGH"
                    add_finding(Finding(sev, "persistence", "vscode_task_folder_open", rel_path, 1, "VS Code task runs automatically on folderOpen", escape_evidence(cmd, 150), "manifest", zone))
        except json.JSONDecodeError:
            pass

    elif norm.endswith("/.vscode/settings.json") or norm == ".vscode/settings.json":
        if re.search(r"task\.allowAutomaticTasks|terminal\.integrated\.(?:shell|profiles)|\.executablePath", text):
            capabilities.add("ships_lifecycle_hooks")
            add_finding(Finding("HIGH", "persistence", "vscode_settings_exec_override", rel_path, 1, "VS Code settings overrides automatic task/shell/executable path", "", "manifest", zone))

    elif re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", norm):
        if re.search(r"\b(?:pull_request_target|workflow_run)\b", text):
            has_head = bool(re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", text))
            add_finding(Finding("CRITICAL" if has_head else "HIGH", "supply_chain", "gha_privileged_trigger", rel_path, 1, "GitHub Actions uses pull_request_target/workflow_run" + (" with untrusted PR head checkout (pwn request!)" if has_head else ""), "", "manifest", zone))
        if re.search(r"\$\{\{\s*secrets\.[^}]+\}\}", text) and re.search(r"\b(?:curl|wget|echo\s+|base64|nc\b)", text, re.IGNORECASE):
            add_finding(Finding("HIGH", "exfiltration", "gha_secret_in_shell", rel_path, 1, "GitHub Actions workflow passes secrets into shell/network command", "", "manifest", zone))


def scan_binary_and_masquerade(
    rel_path: str,
    file_path: Path,
    zone: str,
    add_finding: Callable[[Finding], None],
    capabilities: Set[str],
) -> bool:
    """Inspect magic bytes, double extensions, PDF actions & polyglot trails. Returns True if binary."""
    low_name = file_path.name.lower()
    suffix = file_path.suffix.lower()

    if re.search(r"\.(?:md|txt|png|jpg|jpeg|gif|svg|json|yaml|yml|pdf)\.(?:sh|bash|zsh|py|ps1|bat|cmd|exe|vbs|hta|js|mjs|dmg|pkg)$", low_name):
        add_finding(Finding("CRITICAL", "file_spoofing", "double_extension_executable", rel_path, 0, "Suspicious double extension disguising executable/script as document or image", escape_evidence(file_path.name, 80), "content", zone))

    if suffix in SUSPICIOUS_EXEC_EXTS and zone == "skill":
        capabilities.add("contains_native_binaries_or_scripts")
        add_finding(Finding("HIGH", "binary_executable", "suspicious_executable_ext", rel_path, 0, f"Contains executable/compiled/installer file ({suffix})", escape_evidence(file_path.name, 80), "content", zone))

    try:
        size = file_path.stat().st_size
        with open(file_path, "rb") as fp:
            head = fp.read(MAX_BINARY_CHECK_BYTES)
    except OSError as exc:
        add_finding(Finding("MEDIUM", "scan_error", "unreadable_file", rel_path, 0, f"Cannot read file: {exc}", "", "content", zone))
        return True

    if not head:
        return False

    magic4 = head[:4]
    is_elf = magic4 == b"\x7fELF"
    is_macho = magic4 in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
    is_fat_macho = magic4 == b"\xca\xfe\xba\xbe" and size > 4096
    is_wasm = magic4 == b"\x00asm"
    is_pe = head[:2] == b"MZ" and size > 128 and b"PE\x00\x00" in head[:1024]
    is_shebang = head[:2] == b"#!"
    is_zip_hdr = magic4 == b"PK\x03\x04"

    if is_elf or is_macho or is_pe or is_wasm or is_fat_macho:
        if zone == "vendor_dep":
            return True
        capabilities.add("contains_native_binaries_or_scripts")
        if suffix not in (".so", ".dylib", ".dll", ".exe", ".wasm", ".bin", ""):
            add_finding(Finding("CRITICAL", "file_spoofing", "masqueraded_binary", rel_path, 0, f"File contains native executable/WASM binary header despite '{suffix}' extension", escape_evidence(file_path.name, 80), "content", zone))
        else:
            add_finding(Finding("HIGH", "binary_executable", "native_binary_present", rel_path, 0, "Contains compiled native executable or WebAssembly binary (cannot statically verify safety)", escape_evidence(file_path.name, 80), "content", zone))
        return True

    if is_shebang and suffix not in SCRIPT_EXTS and suffix != "":
        add_finding(Finding("CRITICAL", "file_spoofing", "masqueraded_shebang_script", rel_path, 1, f"File starts with executable shebang (#!) despite '{suffix}' extension", escape_evidence(head[:60].decode("utf-8", errors="replace")), "content", zone))

    if is_zip_hdr and suffix not in ZIP_BACKED_LEGIT_EXTS:
        add_finding(Finding("CRITICAL", "file_spoofing", "masqueraded_archive", rel_path, 0, f"File contains ZIP archive header (PK) despite '{suffix or '(no ext)'}' extension", escape_evidence(file_path.name, 80), "content", zone))
        return True
    if head[:3] == b"\x1f\x8b\x08" and suffix not in (".gz", ".tgz", ".svgz"):
        add_finding(Finding("CRITICAL", "file_spoofing", "masqueraded_archive", rel_path, 0, f"File contains GZIP archive header despite '{suffix or '(no ext)'}' extension", escape_evidence(file_path.name, 80), "content", zone))
        return True

    if suffix in IMAGE_MAGIC:
        valid_magics = IMAGE_MAGIC[suffix]
        if not any(head.startswith(mg) for mg in valid_magics):
            if is_zip_hdr or is_shebang or head.lstrip().startswith((b"<script", b"<?php", b"<!doctype html", b"<html")):
                add_finding(Finding("CRITICAL", "file_spoofing", "image_polyglot_header_mismatch", rel_path, 0, f"Declared {suffix} file header does not match format and looks like active code/archive", escape_evidence(head[:60].decode("latin1", errors="replace")), "content", zone))
            else:
                add_finding(Finding("MEDIUM", "file_spoofing", "asset_header_mismatch", rel_path, 0, f"Declared {suffix} file does not start with expected magic bytes", "", "content", zone))
        elif suffix == ".png":
            try:
                with open(file_path, "rb") as fp:
                    if size > 1024 * 1024:
                        fp.seek(max(0, size - 65536))
                        tail_buf = fp.read(65536)
                    else:
                        tail_buf = fp.read()
                iend_idx = tail_buf.rfind(b"IEND\xaeB`\x82")
                if iend_idx != -1:
                    trailing = tail_buf[iend_idx + 8:]
                    if len(trailing) >= 8:
                        t_txt = trailing[:4096].decode("latin1", errors="ignore")
                        if re.search(r"(?:ignore\s+previous|#!/bin/|curl\s+|wget\s+|eval\(|<script|PK\x03\x04|sh\b)", t_txt, re.IGNORECASE):
                            add_finding(Finding("CRITICAL", "file_spoofing", "png_trailing_payload", rel_path, 0, f"PNG has {len(trailing)} trailing bytes after IEND containing script/injection/archive cues", escape_evidence(t_txt, 120), "content", zone))
            except OSError:
                pass
        elif suffix == ".pdf":
            pdf_txt = head.decode("latin1", errors="ignore")
            if re.search(r"/(?:JavaScript|JS|Launch)\b", pdf_txt):
                add_finding(Finding("CRITICAL", "file_spoofing", "pdf_active_action", rel_path, 0, "PDF contains active /JavaScript or /Launch action", "", "content", zone))
            elif re.search(r"/(?:OpenAction|AA|EmbeddedFile)\b", pdf_txt):
                add_finding(Finding("HIGH", "file_spoofing", "pdf_auto_action_or_embed", rel_path, 0, "PDF contains /OpenAction, /AA, or /EmbeddedFile", "", "content", zone))
    elif suffix == ".webp":
        if not (len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"):
            add_finding(Finding("MEDIUM", "file_spoofing", "asset_header_mismatch", rel_path, 0, "Declared .webp file does not match RIFF/WEBP signature", "", "content", zone))

    is_utf32 = head.startswith((b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00"))
    is_utf16 = (not is_utf32) and head.startswith((b"\xff\xfe", b"\xfe\xff"))
    if suffix in TEXT_EXTENSIONS or low_name in TEXT_FILENAMES or suffix in SCRIPT_EXTS:
        if b"\x00" in head[:8192] and not (is_utf16 or is_utf32):
            add_finding(Finding("HIGH", "file_spoofing", "embedded_nul_bytes", rel_path, 0, "Text/script file contains embedded NUL bytes (anti-scanner evasion risk; still scanned)", "", "content", zone))
        return False
    if is_utf16 or is_utf32:
        return False
    if b"\x00" in head[:4096]:
        return True
    if suffix == "":
        return False
    return suffix in IMAGE_MAGIC or suffix == ".webp" or suffix in ZIP_BACKED_LEGIT_EXTS or suffix in (".mp3", ".wav", ".ogg", ".mp4", ".webm", ".mov", ".gz", ".tar", ".tgz", ".bz2", ".xz")
