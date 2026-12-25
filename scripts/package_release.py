#!/usr/bin/env python3
"""Deterministic release packager for AGY Harness Kit.

Builds reproducible .zip archives for each plugin under `plugins/`, computes
`SHA256SUMS`, and generates an Antigravity-compatible `marketplace.json`
pointing to the release tag URLs with exact SHA-256 digests.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path

for _stream in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGINS_DIR = REPO_ROOT / "plugins"
EXCLUDE_DIRS = {"node_modules", "__pycache__", ".venv", "venv", ".git", ".pytest_cache"}
EXCLUDE_FILES = {".DS_Store", "Thumbs.db"}
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def build_plugin_zip(plugin_dir: Path, out_zip: Path) -> str:
    """Create a deterministic zip archive of `plugin_dir` and return its hex SHA-256."""
    files: list[Path] = []
    for root, dirs, filenames in os.walk(plugin_dir):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
        for fname in sorted(filenames):
            if fname in EXCLUDE_FILES or fname.endswith(".pyc"):
                continue
            files.append(Path(root) / fname)

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for fpath in files:
            rel = fpath.relative_to(plugin_dir).as_posix()
            info = zipfile.ZipInfo(filename=rel, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            # Preserve executable bit cleanly across platforms
            mode = 0o755 if os.access(fpath, os.X_OK) and fpath.suffix in (".sh", ".py", ".mjs") else 0o644
            info.external_attr = (0o100000 | mode) << 16
            zf.writestr(info, fpath.read_bytes())

    return hashlib.sha256(out_zip.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Package AGY Harness Kit plugins into deterministic release zips.")
    parser.add_argument("--version", default="3.8.0", help="Release version tag without leading 'v' (e.g. 3.8.0).")
    parser.add_argument(
        "--repo-url",
        default="https://github.com/trexstudio-bot/agy-harness-kit",
        help="GitHub repository HTTPS URL used to build release download URLs in marketplace.json.",
    )
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist"), help="Output directory for zip archives and manifests.")
    parser.add_argument("--owner-name", default="AGY Harness Kit Contributors", help="Marketplace owner name.")
    args = parser.parse_args()

    tag = args.version if args.version.startswith("v") else f"v{args.version}"
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    repo_url = args.repo_url.rstrip("/")

    plugin_dirs = sorted(
        d for d in PLUGINS_DIR.iterdir()
        if d.is_dir() and (d / "plugin.json").is_file()
    )
    if not plugin_dirs:
        raise SystemExit(f"No plugins found under {PLUGINS_DIR}")

    checksum_lines: list[str] = []
    marketplace_plugins: list[dict[str, object]] = []

    for pdir in plugin_dirs:
        manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
        name = str(manifest.get("name") or pdir.name)
        ver = str(manifest.get("version") or args.version.lstrip("v"))
        desc = str(manifest.get("description") or f"{name} plugin for Antigravity")
        zip_name = f"{name}-{ver}.zip"
        zip_path = out_dir / zip_name
        digest = build_plugin_zip(pdir, zip_path)
        checksum_lines.append(f"{digest}  {zip_name}")
        marketplace_plugins.append(
            {
                "name": name,
                "version": ver,
                "description": desc,
                "source": {
                    "url": f"{repo_url}/releases/download/{tag}/{zip_name}",
                    "sha256": digest,
                },
            }
        )
        print(f"[PACKED] {zip_name:28s} sha256={digest[:16]}... ({zip_path.stat().st_size:,} B)")

    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    marketplace = {
        "name": "agy-harness-kit",
        "owner": {"name": args.owner_name},
        "plugins": marketplace_plugins,
    }
    mp_path = out_dir / "marketplace.json"
    mp_path.write_text(json.dumps(marketplace, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[WROTE]  {sums_path}")
    print(f"[WROTE]  {mp_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
