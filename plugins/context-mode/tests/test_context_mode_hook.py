#!/usr/bin/env python3
"""Unit tests for context-mode Antigravity PreToolUse hook."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

HOOK_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "context_mode_hook.py"


def run_hook(payload: dict, env: dict[str, str] | None = None) -> dict:
    proc = subprocess.run(
        [sys.executable, str(HOOK_SCRIPT)],
        input=json.dumps(payload),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=True,
        env=env,
    )
    return json.loads(proc.stdout.strip())


def main() -> int:
    fails = 0

    def check(label: str, cond: bool, detail: str = "") -> None:
        nonlocal fails
        if cond:
            print(f"  [PASS] {label}")
        else:
            fails += 1
            print(f"  [FAIL] {label}: {detail}")

    with tempfile.TemporaryDirectory() as tmp:
        small_file = Path(tmp) / "small.txt"
        small_file.write_text("hello\n" * 10, encoding="utf-8")

        med_file = Path(tmp) / "med.log"
        med_file.write_text("x" * (20 * 1024), encoding="utf-8")

        cat_big_file = Path(tmp) / "cat_big.log"
        cat_big_file.write_text("y" * (40 * 1024), encoding="utf-8")

        big_file = Path(tmp) / "huge.html"
        big_file.write_text("<div>" + ("a" * (72 * 1024)) + "</div>", encoding="utf-8")

        big_png = Path(tmp) / "screenshot.png"
        big_png.write_bytes(b"\x89PNG" + (b"\x00" * (100 * 1024)))

        cases = [
            # Allowed bounded commands
            ("allow git status", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git status -sb"}}}, "allow"),
            ("allow bounded git log", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log -n 10 --oneline"}}}, "allow"),
            ("allow git diff --stat", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git diff --stat"}}}, "allow"),
            ("allow git diff piped head", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git diff | head -n 40"}}}, "allow"),
            ("allow docker logs --tail", {"toolCall": {"name": "run_command", "args": {"CommandLine": "docker compose logs --tail 50 app"}}}, "allow"),
            ("allow grep -r piped head", {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep -rn foo src/ | head -n 30"}}}, "allow"),
            ("allow cat small file", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {small_file}"}}, "cwd": tmp}, "allow"),
            ("allow cat 20KB file (<32KB)", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {med_file}"}}, "cwd": tmp}, "allow"),
            ("allow find -maxdepth 3 (Neon thin-harness)", {"toolCall": {"name": "run_command", "args": {"CommandLine": "find . -maxdepth 3 -name '*.ts'"}}}, "allow"),
            ("allow tree -L 3", {"toolCall": {"name": "run_command", "args": {"CommandLine": "tree -L 3 src/"}}}, "allow"),
            ("allow rg --max-depth 2", {"toolCall": {"name": "run_command", "args": {"CommandLine": "rg --max-depth 2 TODO src/"}}}, "allow"),
            ("allow rg single file target", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"rg hello {small_file}"}}, "cwd": tmp}, "allow"),
            ("allow git diff single file target", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"git diff {small_file}"}}, "cwd": tmp}, "allow"),
            ("allow bypass flag", {"toolCall": {"name": "run_command", "args": {"CommandLine": "CTX_HOOK_BYPASS=1 git log"}}}, "allow"),
            # Safe single-segment unbounded commands -> allow + AGY native overwrite (zero retry turns)
            ("overwrite unbounded git log", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log"}}}, ("allow", "git log -n 30 --oneline")),
            ("overwrite git log --oneline (no duplicate flag)", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log --oneline"}}}, ("allow", "git log -n 30 --oneline")),
            ("overwrite git log -p (keeps patch flag)", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log -p"}}}, ("allow", "git log -n 30 -p")),
            ("overwrite git -C with space in path", {"toolCall": {"name": "run_command", "args": {"CommandLine": 'git -C "/tmp/my app" log'}}}, ("allow", 'git -C "/tmp/my app" log -n 30 --oneline')),
            ("overwrite git log with custom format", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log --format=%h"}}}, ("allow", "git log -n 30 --format=%h")),
            ("overwrite unbounded docker logs", {"toolCall": {"name": "run_command", "args": {"CommandLine": "docker compose logs app"}}}, ("allow", "docker compose logs --tail 100 app")),
            ("overwrite multi-file docker compose logs", {"toolCall": {"name": "run_command", "args": {"CommandLine": "docker compose -f a.yml -f b.yml logs app"}}}, ("allow", "docker compose -f a.yml -f b.yml logs --tail 100 app")),
            ("allow multi-file docker compose logs with --tail", {"toolCall": {"name": "run_command", "args": {"CommandLine": "docker compose -f a.yml -f b.yml logs --tail=50 app"}}}, "allow"),
            ("overwrite unbounded tree", {"toolCall": {"name": "run_command", "args": {"CommandLine": "tree src/"}}}, "deny" if os.name == "nt" else ("allow", "tree -L 3 src/")),
            # Windows tree /f & backslash quote-escape regressions
            ("tree /f not rewritten to -L 3", {"toolCall": {"name": "run_command", "args": {"CommandLine": "tree /f"}}}, "deny"),
            ("tree /F src not rewritten to -L 3", {"toolCall": {"name": "run_command", "args": {"CommandLine": "tree /F src/"}}}, "deny"),
            ("allow PowerShell bypass prefix", {"toolCall": {"name": "run_command", "args": {"CommandLine": "$env:CTX_HOOK_BYPASS='1'; git log"}}}, "allow"),
            ("Windows backslash path in cd && unbounded git log splits cleanly", {"toolCall": {"name": "run_command", "args": {"CommandLine": r'cd "C:\Users\Alice\" && git log'}}}, "deny"),
            ("allow Windows backslash path in cd && bounded git log", {"toolCall": {"name": "run_command", "args": {"CommandLine": r'cd "C:\Users\Alice\" && git log -n 5'}}}, "allow"),
            # Blocked unbounded commands (require different tool or non-trivial bounding)
            ("deny unbounded git diff", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git diff"}}}, "deny"),
            ("deny unbounded find", {"toolCall": {"name": "run_command", "args": {"CommandLine": "find . -name '*.ts'"}}}, "deny"),
            ("deny unbounded grep -rn", {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep -rn TODO ."}}}, "deny"),
            ("deny unbounded rg on dir", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"rg hello {tmp}"}}, "cwd": tmp}, "deny"),
            ("deny unbounded cat >32KB", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cat {cat_big_file}"}}, "cwd": tmp}, "deny"),
            # read_file rules (64KB cap aligned above AGY's native 46KB truncation)
            ("allow read_file 40KB (<64KB)", {"toolCall": {"name": "read_file", "args": {"Path": str(cat_big_file)}}}, "allow"),
            ("allow read_file >64KB with StartLine", {"toolCall": {"name": "read_file", "args": {"Path": str(big_file), "StartLine": 1, "EndLine": 50}}}, "allow"),
            ("allow read_file >64KB media png", {"toolCall": {"name": "read_file", "args": {"Path": str(big_png)}}}, "allow"),
            ("deny read_file >64KB un-ranged", {"toolCall": {"name": "read_file", "args": {"Path": str(big_file)}}}, "deny"),
            # Compound-command, quoting & cd-tracking edge cases (Bug #5)
            ("deny chained git log despite later redir", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log && echo ok > /tmp/out"}}}, "deny"),
            ("deny chained git log despite later pipe", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log && echo ok | head -n 1"}}}, "deny"),
            ("deny cd && cat >32KB file", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"cd {tmp} && cat cat_big.log"}}}, "deny"),
            ("allow quoted > and git log inside python -c", {"toolCall": {"name": "run_command", "args": {"CommandLine": "python3 -c 'if sz > 10: print(\"git log\")'"}}}, "allow"),
            ("allow bounded git log chained with echo", {"toolCall": {"name": "run_command", "args": {"CommandLine": "git log -n 5 --oneline && echo 'a > b'"}}}, "allow"),
            ("deny read_file TargetFile >64KB un-ranged", {"toolCall": {"name": "read_file", "args": {"TargetFile": str(big_file)}}}, "deny"),
            ("allow grep non-recursive on hyphenated path (-forge)", {"toolCall": {"name": "run_command", "args": {"CommandLine": "grep -nE 'foo' /tmp/agent-sprite-forge/SKILL.md"}}}, "allow"),
            # v2.3 Wave-4 regressions (heredoc redir body stripping & PowerShell Get-Content -TotalCount/-Tail)
            ("allow heredoc redir containing git log in body", {"toolCall": {"name": "run_command", "args": {"CommandLine": "cat <<'EOF' > notes.md\ngit log\nEOF"}}}, "allow"),
            ("allow PowerShell Get-Content -TotalCount on >32KB file", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"Get-Content -TotalCount 50 {cat_big_file}"}}, "cwd": tmp}, "allow"),
            ("allow PowerShell Get-Content -TotalCount:50 colon syntax on >32KB file", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"Get-Content -TotalCount:50 {cat_big_file}"}}, "cwd": tmp}, "allow"),
            ("allow PowerShell gc -Tail on >32KB file", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"gc -Tail 40 {cat_big_file}"}}, "cwd": tmp}, "allow"),
            ("deny unbounded PowerShell Get-Content on >32KB file", {"toolCall": {"name": "run_command", "args": {"CommandLine": f"Get-Content {cat_big_file}"}}, "cwd": tmp}, "deny"),
        ]

        for label, payload, expected in cases:
            res = run_hook(payload)
            if isinstance(expected, tuple):
                want_dec, want_cmd = expected
                got_cmd = (res.get("overwrite") or {}).get("CommandLine")
                check(label, res.get("decision") == want_dec and got_cmd == want_cmd, f"got={res}")
            else:
                check(label, res.get("decision") == expected and "overwrite" not in res, f"got={res}")

    # v2.4.1 launcher.mjs env scrubbing test (strips *KEY*, *SECRET*, *TOKEN*, *PASSWORD*, *PASSWD*, *PWD$, *CREDENTIAL*, *AUTH*, DATABASE_URL, REDIS_URL, AWS_*, OCI_*, GITHUB_TOKEN)
    launcher = HOOK_SCRIPT.parent / "launcher.mjs"
    total_cases = len(cases)
    if launcher.is_file():
        import shutil

        node_bin = shutil.which("node")
        if node_bin:
            total_cases += 1
            probe_js = (
                f"import {{ scrubEnv }} from {json.dumps(launcher.as_uri())};"
                "const out = scrubEnv({"
                "  PATH: '/usr/bin', HOME: '/Users/demo', CTX_ROOT_DIR: '/tmp', NODE_ENV: 'production',"
                "  OPENAI_API_KEY: 'x', GEMINI_API_KEY: 'x', APP_SECRET: 'x', MY_TOKEN: 'x',"
                "  GITHUB_TOKEN: 'x', AWS_ACCESS_KEY_ID: 'x', AWS_REGION: 'ap-northeast-1',"
                "  OCI_CLI_USER: 'x', OCI_CONFIG_FILE: 'x', Aws_Secret_Access_Key: 'x',"
                "  DATABASE_URL: 'postgres://x', REDIS_URL: 'redis://x', PGPASSWORD: 'x',"
                "  MYSQL_PWD: 'x', GOOGLE_APPLICATION_CREDENTIALS: '/tmp/creds.json', AUTH_HEADER: 'Bearer x'"
                "});"
                "console.log(JSON.stringify(Object.keys(out).sort()));"
            )
            p_node = subprocess.run([node_bin, "--input-type=module", "-e", probe_js], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
            got_keys = json.loads(p_node.stdout.strip()) if p_node.returncode == 0 else []
            check(
                "launcher.mjs scrubEnv strips secrets/DATABASE_URL/PGPASSWORD/GOOGLE_APPLICATION_CREDENTIALS/AUTH_HEADER",
                p_node.returncode == 0 and got_keys == ["CTX_ROOT_DIR", "HOME", "NODE_ENV", "PATH"],
                f"rc={p_node.returncode} keys={got_keys} err={p_node.stderr.strip()}",
            )

    # v2.5 i18n tests: English default vs zh-HK localized verdict + PowerShell bypass hint
    with tempfile.TemporaryDirectory() as cfg_tmp:
        absent_cfg = Path(cfg_tmp) / "missing.json"
        zh_cfg = Path(cfg_tmp) / "zh.json"
        zh_cfg.write_text(json.dumps({"language": "zh-HK"}), encoding="utf-8")

        base_env = {k: v for k, v in os.environ.items() if k not in ("AGY_HARNESS_LANG", "AGY_HARNESS_CONFIG")}
        env_en = {**base_env, "AGY_HARNESS_CONFIG": str(absent_cfg)}
        env_zh = {**base_env, "AGY_HARNESS_CONFIG": str(zh_cfg)}

        res_en = run_hook({"toolCall": {"name": "run_command", "args": {"CommandLine": "git diff"}}}, env=env_en)
        res_zh = run_hook({"toolCall": {"name": "run_command", "args": {"CommandLine": "git diff"}}}, env=env_zh)
        total_cases += 2
        check(
            "v2.5 i18n: English default verdict & PowerShell bypass hint",
            res_en.get("decision") == "deny"
            and "[context-mode throttle]" in res_en.get("reason", "")
            and "$env:CTX_HOOK_BYPASS='1'" in res_en.get("reason", "")
            and "輸出截流" not in res_en.get("reason", ""),
            f"got={res_en}",
        )
        check(
            "v2.5 i18n: zh-HK localized verdict when language=zh-HK",
            res_zh.get("decision") == "deny"
            and "[context-mode 輸出截流]" in res_zh.get("reason", "")
            and "$env:CTX_HOOK_BYPASS='1'" in res_zh.get("reason", ""),
            f"got={res_zh}",
        )

    # v2.5.0 importable evaluate_payload() & AGY_CTX_HOOK_DELEGATED double-exec guard
    import importlib.util

    spec = importlib.util.spec_from_file_location("cm_hook_v25", str(HOOK_SCRIPT))
    assert spec and spec.loader
    cm_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cm_mod)
    total_cases += 4
    check("v2.5 evaluate_payload overwrite git log", cm_mod.evaluate_payload({"toolCall": {"name": "run_command", "args": {"CommandLine": "git log"}}}) == {"decision": "allow", "overwrite": {"CommandLine": "git log -n 30 --oneline"}})
    check("v2.5 evaluate_payload deny find", cm_mod.evaluate_payload({"toolCall": {"name": "run_command", "args": {"CommandLine": "find . -name '*.py'"}}}).get("decision") == "deny")
    check("v2.5 evaluate_payload handles blank CommandLine + cmd fallback", cm_mod.evaluate_payload({"tool_call": {"name": "run_command", "args": {"CommandLine": "   ", "cmd": "find . -name '*.py'"}}}).get("decision") == "deny")
    env_del = os.environ.copy()
    env_del["AGY_CTX_HOOK_DELEGATED"] = "1"
    p_del = subprocess.run([sys.executable, str(HOOK_SCRIPT)], input=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "find . -name '*.py'"}}}), text=True, encoding="utf-8", errors="replace", capture_output=True, check=True, env=env_del)
    check("v2.5 AGY_CTX_HOOK_DELEGATED=1 skips duplicate standalone block", json.loads(p_del.stdout.strip()) == {"decision": "allow"}, p_del.stdout)

    print(f"TOTAL FAILS: {fails} / {total_cases}")
    return 1 if fails else 0


import unittest


class ContextModeHookTests(unittest.TestCase):
    def test_context_mode_hook_suite(self) -> None:
        self.assertEqual(main(), 0)


if __name__ == "__main__":
    raise SystemExit(main())
