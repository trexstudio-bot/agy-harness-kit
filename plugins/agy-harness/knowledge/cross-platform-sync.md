# Cross-Platform Compatibility (macOS, Linux & Windows)

## PowerShell 5.1 Encoding Pitfall (BOM-less UTF-8)
- Built-in Windows PowerShell 5.1 interprets BOM-less UTF-8 `.ps1` files using the legacy system ANSI codepage, causing syntax errors on non-ASCII characters.
- Keep cross-platform PowerShell scripts (`install.ps1`) strictly **pure ASCII** so they run reliably on both Windows PowerShell 5.1 and PowerShell 7+.

## Enforcing Line Endings via `.gitattributes`
- Windows `core.autocrlf=true` converts `.sh`, `Dockerfile`, and extensionless launchers to CRLF, causing `$'\r': command not found` on Linux/macOS and inside containers.
- Pin `.sh`, `.py`, `.js`, `.mjs`, `.ts`, `.json`, `.md`, `.yml`, and `Dockerfile` to `eol=lf` in `.gitattributes`, keeping `eol=crlf` only for `.ps1`, `.bat`, and `.cmd`.

## Windows `python3` Microsoft Store Stub Pitfall
- On fresh Windows installs, `python3` may resolve to the Microsoft Store App Execution Alias stub instead of a real Python 3 interpreter.
- Installer scripts must run `python3 --version` and verify `Python 3.` output, falling back to `python` / `py -3` and advising users to disable App Execution Aliases when needed.

## Non-Interactive `PATH` Hygiene
- Background runners (CI, `launchd`, `systemd`, cron) often omit Homebrew (`/opt/homebrew/bin`), `/usr/local/bin`, or `~/.local/bin` from `PATH`.
- Scripts that invoke `node`, `git`, or `python3` should check standard fallback paths cleanly without hardcoding machine-specific user directories.
