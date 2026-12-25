#!/usr/bin/env bash
# =============================================================================
# AGY Harness Kit — Cross-Platform Installer, Upgrader & Rollback (macOS/Linux)
#
# Usage:
#   ./install.sh                                      # Install all 3 core plugins (en)
#   ./install.sh --plugins agy-harness,skill-guard    # Install selected plugins
#   ./install.sh --lang zh-HK                         # Install with Cantonese rule pack
#   ./install.sh --upgrade                            # Backup existing plugins & upgrade
#   ./install.sh --upgrade --version v3.8.0           # Upgrade to a pinned git tag
#   ./install.sh --rollback                           # Restore latest pre-upgrade backup
#   ./install.sh --uninstall [--purge-config]         # Cleanly remove kit plugins
#   ./install.sh --dry-run                            # Preview actions without writing
# =============================================================================
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"

SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
if [[ -z "$SCRIPT_SOURCE" || ! -e "$SCRIPT_SOURCE" ]]; then
  printf '[ERR]  Piped execution (curl | bash) is not supported.\n' >&2
  printf '       Clone the repository first:\n' >&2
  printf '         git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit && ./install.sh\n' >&2
  exit 1
fi
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"
DEFAULT_PLUGINS="agy-harness,skill-guard,context-mode"
PLUGINS_CSV="$DEFAULT_PLUGINS"
PLUGINS_DIR="${AGY_PLUGINS_DIR:-$HOME/.gemini/config/plugins}"
CUSTOM_PLUGINS_DIR=0
[[ -n "${AGY_PLUGINS_DIR:-}" ]] && CUSTOM_PLUGINS_DIR=1
CONFIG_FILE=""
BACKUP_ROOT=""

MODE="install"
LANG_PACK=""
PIN_VERSION=""
SKIP_NPM=0
SKIP_DOCTOR=0
DRY_RUN=0
PURGE_CONFIG=0
TEMP_STAGE=""

cleanup() {
  if [[ -n "$TEMP_STAGE" && -d "$TEMP_STAGE" ]]; then
    rm -rf "$TEMP_STAGE"
  fi
}
trap cleanup EXIT

usage() {
  sed -n '2,14p' "$0"
  exit 0
}

log_ok()   { printf '[OK]   %s\n' "$1"; }
log_info() { printf '[INFO] %s\n' "$1"; }
log_warn() { printf '[WARN] %s\n' "$1" >&2; }
log_err()  { printf '[ERR]  %s\n' "$1" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --plugins)
      PLUGINS_CSV="${2:-}"
      shift 2
      ;;
    --upgrade)
      MODE="upgrade"
      shift
      ;;
    --rollback)
      MODE="rollback"
      shift
      ;;
    --uninstall)
      MODE="uninstall"
      shift
      ;;
    --version)
      PIN_VERSION="${2:-}"
      shift 2
      ;;
    --lang)
      LANG_PACK="${2:-}"
      shift 2
      ;;
    --plugins-dir)
      PLUGINS_DIR="${2:-}"
      CUSTOM_PLUGINS_DIR=1
      shift 2
      ;;
    --skip-npm)
      SKIP_NPM=1
      shift
      ;;
    --skip-doctor)
      SKIP_DOCTOR=1
      shift
      ;;
    --purge-config)
      PURGE_CONFIG=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      log_err "Unknown option: $1"
      usage
      ;;
  esac
done

while [[ "$PLUGINS_DIR" == */ && "$PLUGINS_DIR" != "/" ]]; do
  PLUGINS_DIR="${PLUGINS_DIR%/}"
done
BACKUP_ROOT="$PLUGINS_DIR/.agy-harness-kit-backups"
if [[ -n "${AGY_HARNESS_CONFIG:-}" ]]; then
  CONFIG_FILE="$AGY_HARNESS_CONFIG"
elif [[ $CUSTOM_PLUGINS_DIR -eq 0 && -n "${AGY_CONFIG_DIR:-}" ]]; then
  CONFIG_FILE="${AGY_CONFIG_DIR%/}/agy-harness.json"
else
  CONFIG_FILE="$(dirname "$PLUGINS_DIR")/agy-harness.json"
fi

if [[ -n "$LANG_PACK" ]]; then
  case "$LANG_PACK" in
    en|zh-HK|zh-TW|zh-CN|ja|ko|es|de|fr) ;;
    *)
      log_err "Unsupported --lang '$LANG_PACK' (supported: en, zh-HK, zh-TW, zh-CN, ja, ko, es, de, fr)"
      exit 2
      ;;
  esac
fi

if ! command -v python3 >/dev/null 2>&1; then
  log_err "python3 (3.9+) is required for Antigravity hooks."
  exit 1
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
  PY_VER="$(python3 -V 2>&1 || echo 'unknown')"
  log_err "Python 3.9+ is required (found: $PY_VER). Please upgrade Python and retry."
  exit 1
fi

IFS=',' read -r -a _RAW_PLUGINS <<< "$PLUGINS_CSV"
SELECTED_PLUGINS=()
for _p in "${_RAW_PLUGINS[@]}"; do
  _p="${_p#"${_p%%[![:space:]]*}"}"
  _p="${_p%"${_p##*[![:space:]]}"}"
  [[ -n "$_p" ]] && SELECTED_PLUGINS+=("$_p")
done
if [[ ${#SELECTED_PLUGINS[@]} -eq 0 ]]; then
  log_err "No valid plugins specified in --plugins"
  exit 2
fi

copy_plugin_tree() {
  local src="$1"
  local dst="$2"
  mkdir -p "$dst"
  if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete \
      --exclude node_modules \
      --exclude .DS_Store \
      --exclude Thumbs.db \
      --exclude __pycache__ \
      --exclude "*.pyc" \
      --exclude .venv \
      --exclude venv \
      "$src/" "$dst/"
  else
    python3 - "$src" "$dst" <<'PY'
import shutil, sys
from pathlib import Path
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
ignore = shutil.ignore_patterns("node_modules", ".DS_Store", "Thumbs.db", "__pycache__", "*.pyc", ".venv", "venv")
if dst.exists():
    for child in dst.iterdir():
        if child.name == "node_modules":
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
shutil.copytree(src, dst, dirs_exist_ok=True, ignore=ignore)
PY
  fi
}

backup_existing_plugins() {
  local ts bdir suffix
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  bdir="$BACKUP_ROOT/$ts"
  if [[ -e "$bdir" ]]; then
    bdir="${BACKUP_ROOT}/${ts}-$$"
    suffix=1
    while [[ -e "$bdir" ]]; do
      bdir="${BACKUP_ROOT}/${ts}-$$-${suffix}"
      suffix=$((suffix + 1))
    done
  fi
  local backed=0
  for p in "${SELECTED_PLUGINS[@]}"; do
    [[ -z "$p" ]] && continue
    local dst="$PLUGINS_DIR/$p"
    if [[ -d "$dst" ]]; then
      if [[ $DRY_RUN -eq 1 ]]; then
        log_info "[dry-run] Would back up $dst -> $bdir/$p"
      else
        mkdir -p "$bdir"
        copy_plugin_tree "$dst" "$bdir/$p"
      fi
      backed=$((backed + 1))
    fi
  done
  if [[ $backed -gt 0 ]]; then
    log_ok "Backed up $backed existing plugin(s) to $bdir"
  else
    log_info "No pre-existing plugins to back up."
  fi
}

merge_user_config_lang() {
  local lang="$1"
  [[ -z "$lang" ]] && return 0
  if [[ $DRY_RUN -eq 1 ]]; then
    log_info "[dry-run] Would set language='$lang' in $CONFIG_FILE (preserving existing keys)"
    return 0
  fi
  if python3 - "$CONFIG_FILE" "$lang" <<'PY'
import json, sys
from pathlib import Path
cfg_path = Path(sys.argv[1])
lang = sys.argv[2]
data = {}
if cfg_path.is_file():
    try:
        loaded = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        print(f"invalid JSON ({exc})", file=sys.stderr)
        raise SystemExit(3)
    if not isinstance(loaded, dict):
        print("top-level JSON value is not an object", file=sys.stderr)
        raise SystemExit(3)
    data = loaded
data["language"] = lang
cfg_path.parent.mkdir(parents=True, exist_ok=True)
cfg_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
  then
    log_ok "Updated language='$lang' in $CONFIG_FILE (existing user overrides preserved)"
  else
    log_warn "Preserved existing $CONFIG_FILE untouched (corrupt or non-object JSON; fix manually to set language='$lang')"
  fi
}

apply_locale_pack() {
  local src_dir="$1"
  local plugin_dir="$2"
  local lang="$3"
  local probe_file="$plugin_dir/locales/AGENTS.$lang.md"
  [[ $DRY_RUN -eq 1 ]] && probe_file="$src_dir/locales/AGENTS.$lang.md"
  if [[ -n "$lang" && -f "$probe_file" ]]; then
    if [[ $DRY_RUN -eq 1 ]]; then
      log_info "[dry-run] Would apply $lang locale rule pack to $plugin_dir/rules/AGENTS.md"
    else
      cp "$plugin_dir/locales/AGENTS.$lang.md" "$plugin_dir/rules/AGENTS.md"
      log_ok "Applied $lang locale pack to $(basename "$plugin_dir")/rules/AGENTS.md"
    fi
  fi
}

sync_context_mode_hook_delegation() {
  local assume_harness_removed="${1:-0}"
  local ctx_hooks="$PLUGINS_DIR/context-mode/hooks.json"
  [[ -f "$ctx_hooks" ]] || return 0
  local status
  status="$(python3 - "$PLUGINS_DIR" "$ctx_hooks" "$assume_harness_removed" "$DRY_RUN" <<'PY'
import json, sys
from pathlib import Path

pdir = Path(sys.argv[1])
ctx_hooks = Path(sys.argv[2])
assume_removed = sys.argv[3] == "1"
dry_run = sys.argv[4] == "1"

def harness_can_delegate() -> bool:
    if assume_removed:
        return False
    hdir = pdir / "agy-harness"
    pjson = hdir / "plugin.json"
    ptg = hdir / "scripts" / "pre_tool_guard.py"
    if not pjson.is_file() or not ptg.is_file():
        return False
    enabled = True
    try:
        pdata = json.loads(pjson.read_text(encoding="utf-8"))
        if isinstance(pdata, dict) and pdata.get("disabled") is True:
            enabled = False
    except Exception:
        return False
    cfg_file = pdir.parent / "config.json"
    if cfg_file.is_file():
        try:
            cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            meta = ((cfg.get("plugins") or {}).get("agy-harness")) if isinstance(cfg, dict) else None
            if isinstance(meta, dict) and "enabled" in meta:
                enabled = bool(meta.get("enabled"))
        except Exception:
            pass
    if not enabled:
        return False
    try:
        return "_check_sibling_context_mode" in ptg.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return False

want_enabled = not harness_can_delegate()
try:
    data = json.loads(ctx_hooks.read_text(encoding="utf-8"))
    g = data.get("context-mode-antigravity-guard") if isinstance(data, dict) else None
    if not isinstance(g, dict):
        print("skip")
        raise SystemExit(0)
    if dry_run:
        print(f"dry:{'true' if want_enabled else 'false'}")
        raise SystemExit(0)
    if g.get("enabled") is not want_enabled:
        g["enabled"] = want_enabled
        ctx_hooks.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"changed:{'true' if want_enabled else 'false'}")
    else:
        print(f"unchanged:{'true' if want_enabled else 'false'}")
except Exception:
    print("error")
PY
)"
  case "$status" in
    dry:*) log_info "[dry-run] Would set context-mode/hooks.json enabled=${status#dry:}" ;;
    changed:false|unchanged:false) log_ok "Delegated context-mode PreToolUse hook to agy-harness (single-process mode)" ;;
    changed:true|unchanged:true) log_ok "Restored standalone context-mode PreToolUse hook (enabled=true)" ;;
    error) log_warn "Could not update context-mode/hooks.json delegation state" ;;
  esac
}

if [[ "$MODE" == "rollback" ]]; then
  if [[ ! -d "$BACKUP_ROOT" ]]; then
    log_err "No backups found under $BACKUP_ROOT"
    exit 1
  fi
  LATEST="$(ls -1 "$BACKUP_ROOT" | sort | tail -n 1 || true)"
  if [[ -z "$LATEST" || ! -d "$BACKUP_ROOT/$LATEST" ]]; then
    log_err "Backup directory is empty: $BACKUP_ROOT"
    exit 1
  fi
  log_info "Rolling back from backup: $BACKUP_ROOT/$LATEST"
  for pdir in "$BACKUP_ROOT/$LATEST"/*; do
    [[ -d "$pdir" ]] || continue
    pname="$(basename "$pdir")"
    if [[ $DRY_RUN -eq 1 ]]; then
      log_info "[dry-run] Would restore $pdir -> $PLUGINS_DIR/$pname"
    else
      copy_plugin_tree "$pdir" "$PLUGINS_DIR/$pname"
      log_ok "Restored $pname -> $PLUGINS_DIR/$pname"
    fi
  done
  log_info "Restart Antigravity (or toggle plugins in Settings -> Plugins) to reload."
  sync_context_mode_hook_delegation
  exit 0
fi

if [[ "$MODE" == "uninstall" ]]; then
  ASSUME_HARNESS_REMOVED=0
  for p in "${SELECTED_PLUGINS[@]}"; do
    [[ -z "$p" ]] && continue
    [[ "$p" == "agy-harness" && $DRY_RUN -eq 1 ]] && ASSUME_HARNESS_REMOVED=1
    dst="$PLUGINS_DIR/$p"
    if [[ -d "$dst" ]]; then
      if [[ $DRY_RUN -eq 1 ]]; then
        log_info "[dry-run] Would remove $dst"
      else
        rm -rf "$dst"
        log_ok "Removed $dst"
      fi
    else
      log_info "Not installed: $p"
    fi
  done
  sync_context_mode_hook_delegation "$ASSUME_HARNESS_REMOVED"
  if [[ $PURGE_CONFIG -eq 1 && -f "$CONFIG_FILE" ]]; then
    if [[ $DRY_RUN -eq 1 ]]; then
      log_info "[dry-run] Would remove $CONFIG_FILE"
    else
      rm -f "$CONFIG_FILE"
      log_ok "Removed config $CONFIG_FILE"
    fi
  elif [[ -f "$CONFIG_FILE" ]]; then
    log_info "Preserved user config at $CONFIG_FILE (pass --purge-config to delete)"
  fi
  log_info "Uninstall complete. Restart Antigravity to finish cleanup."
  exit 0
fi

# Resolve source directory (current repo or pinned git tag/ref)
SOURCE_ROOT="$SCRIPT_DIR"
if [[ -n "$PIN_VERSION" ]]; then
  if ! command -v git >/dev/null 2>&1 || [[ ! -e "$SCRIPT_DIR/.git" ]]; then
    log_err "--version requires running inside a git checkout of agy-harness-kit"
    exit 1
  fi
  TEMP_STAGE="$(mktemp -d)"
  log_info "Exporting pinned ref '$PIN_VERSION' via git archive..."
  git -C "$SCRIPT_DIR" archive -- "$PIN_VERSION" | tar -x -C "$TEMP_STAGE"
  SOURCE_ROOT="$TEMP_STAGE"
fi

if [[ ! -d "$SOURCE_ROOT/plugins" ]]; then
  log_err "Plugins directory not found at $SOURCE_ROOT/plugins"
  exit 1
fi

# Preserve existing language preference on upgrade when --lang is not explicitly passed
EFFECTIVE_LANG="$LANG_PACK"
if [[ -z "$EFFECTIVE_LANG" && -f "$CONFIG_FILE" ]]; then
  EFFECTIVE_LANG="$(python3 - "$CONFIG_FILE" <<'PY'
import json, sys
from pathlib import Path
ALIASES = {
    "en": "en", "en-us": "en", "en-gb": "en",
    "zh-hk": "zh-HK", "yue": "zh-HK", "cantonese": "zh-HK",
    "zh-tw": "zh-TW", "zh-hant": "zh-TW",
    "zh-cn": "zh-CN", "zh-hans": "zh-CN", "zh-sg": "zh-CN", "zh": "zh-CN",
    "ja": "ja", "ja-jp": "ja", "jp": "ja",
    "ko": "ko", "ko-kr": "ko", "kr": "ko",
    "es": "es", "es-es": "es", "es-mx": "es",
    "de": "de", "de-de": "de",
    "fr": "fr", "fr-fr": "fr",
}
try:
    d = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
    raw = str(d.get("language", "en") if isinstance(d, dict) else "en").strip().lower().replace("_", "-")
    print(ALIASES.get(raw, "en"))
except Exception:
    print("en")
PY
)"
fi
EFFECTIVE_LANG="${EFFECTIVE_LANG:-en}"

HAS_CTX=0
HAS_HARNESS=0
for p in "${SELECTED_PLUGINS[@]}"; do
  [[ "$p" == "context-mode" ]] && HAS_CTX=1
  [[ "$p" == "agy-harness" ]] && HAS_HARNESS=1
done
if [[ $HAS_CTX -eq 1 && $HAS_HARNESS -eq 0 && ! -f "$PLUGINS_DIR/agy-harness/plugin.json" ]]; then
  log_warn "Standalone context-mode notice: installing 'context-mode' without 'agy-harness' runs launcher.mjs with an os.homedir() root fallback without agy-harness PreToolUse secret guards. Install 'agy-harness' together or set CTX_ROOT_DIR to a specific workspace directory."
fi

if [[ "$MODE" == "upgrade" ]]; then
  backup_existing_plugins
fi

if [[ $DRY_RUN -eq 0 ]]; then
  mkdir -p "$PLUGINS_DIR"
fi

for p in "${SELECTED_PLUGINS[@]}"; do
  [[ -z "$p" ]] && continue
  src="$SOURCE_ROOT/plugins/$p"
  dst="$PLUGINS_DIR/$p"
  if [[ ! -d "$src" || ! -f "$src/plugin.json" ]]; then
    log_err "Unknown or invalid plugin '$p' (expected $src/plugin.json)"
    exit 1
  fi
  if [[ $DRY_RUN -eq 1 ]]; then
    log_info "[dry-run] Would install $p -> $dst"
  else
    copy_plugin_tree "$src" "$dst"
    chmod +x "$dst/scripts/"*.py 2>/dev/null || true
    log_ok "Installed $p -> $dst"
  fi
  apply_locale_pack "$src" "$dst" "$EFFECTIVE_LANG"

  if [[ "$p" == "context-mode" && $SKIP_NPM -eq 0 ]]; then
    node_ok=0
    node_ver=""
    if command -v node >/dev/null 2>&1; then
      node_ver="$(node -p 'process.versions.node' 2>/dev/null || true)"
      if python3 - "$node_ver" <<'PY' >/dev/null 2>&1
import sys
parts = tuple(int(x) for x in sys.argv[1].lstrip("v").split(".")[:3])
sys.exit(0 if len(parts) >= 3 and parts >= (24, 15, 0) else 1)
PY
      then
        node_ok=1
      fi
    fi
    if [[ $node_ok -ne 1 ]]; then
      log_warn "Node.js >= 24.15.0 is required for context-mode (found: ${node_ver:-not installed}) — skipped npm install. Install Node.js 24.15+ and run: (cd \"$dst\" && npm ci --no-audit --no-fund)"
    elif command -v npm >/dev/null 2>&1; then
      npm_verb="install"
      if [[ $DRY_RUN -eq 1 ]]; then
        [[ -f "$src/package-lock.json" ]] && npm_verb="ci"
        log_info "[dry-run] Would run npm $npm_verb --no-audit --no-fund in $dst"
      else
        [[ -f "$dst/package-lock.json" ]] && npm_verb="ci"
        log_info "Installing Node dependencies for context-mode (npm $npm_verb)..."
        if (cd "$dst" && npm "$npm_verb" --no-audit --no-fund --loglevel=error); then
          log_ok "context-mode Node dependencies ready"
        else
          log_warn "npm $npm_verb failed for context-mode (offline or registry error) — continuing install. Retry manually: (cd \"$dst\" && npm $npm_verb --no-audit --no-fund)"
        fi
      fi
    else
      log_warn "npm not found in PATH — skipped context-mode Node dependency install (retry: (cd \"$dst\" && npm ci --no-audit --no-fund))"
    fi
  fi
done

sync_context_mode_hook_delegation

if [[ -n "$LANG_PACK" ]]; then
  merge_user_config_lang "$LANG_PACK"
elif [[ -f "$CONFIG_FILE" ]]; then
  log_ok "Preserved existing user config at $CONFIG_FILE"
fi

if [[ $DRY_RUN -eq 0 && $SKIP_DOCTOR -eq 0 && -f "$PLUGINS_DIR/agy-harness/scripts/harness_doctor.py" ]]; then
  log_info "Running post-install Harness Doctor..."
  if python3 "$PLUGINS_DIR/agy-harness/scripts/harness_doctor.py" --workspace "$PLUGINS_DIR" --plugins-dir "$PLUGINS_DIR"; then
    log_ok "Harness Doctor passed"
  else
    log_warn "Harness Doctor reported warnings (inspect output above)"
  fi
fi

echo ""
log_ok "Done ($MODE, lang=$EFFECTIVE_LANG). Restart Antigravity or toggle plugins in Settings -> Plugins to reload."
