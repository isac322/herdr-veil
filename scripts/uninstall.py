#!/usr/bin/env python3
"""Cross-platform uninstaller for herdr-veil (removes only manifest-tracked artifacts)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = os.name == "nt" or platform.system().lower().startswith("win")
BIN_NAME = "herdr-veil.exe" if IS_WINDOWS else "herdr-veil"
ASKPASS_NAME = "herdr-veil-askpass.cmd" if IS_WINDOWS else "herdr-veil-askpass"
MANIFEST_NAME = ".herdr-veil-install.json"
BUNDLED_ICON_FILES = (
    "alert-triangle.svg",
    "eye-off.svg",
    "eye.svg",
    "key.svg",
    "lock.svg",
    "server.svg",
    "shield-check.svg",
    "x.svg",
    "LICENSE",
)


def default_bin_dir() -> Path:
    return Path.home() / ".local" / "bin"


def default_app_home() -> Path:
    env_home = os.environ.get("HERDR_APP_HOME")
    if env_home:
        return Path(env_home)
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "herdr-app"
    return Path.home() / ".config" / "herdr-app"


def remove_file(path: Path, dry_run: bool) -> None:
    if not (path.exists() or path.is_symlink()):
        return
    if dry_run:
        print(f"[dry-run] Would remove {path}")
    else:
        path.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Uninstall herdr-veil artifacts recorded at install time.")
    parser.add_argument("--bin-dir", default=None, help="Binary install directory (default: ~/.local/bin).")
    parser.add_argument("--app-home", default=None, help="Herdr.app config directory (default: ~/.config/herdr-app).")
    parser.add_argument("--yes", action="store_true", help="Proceed without interactive confirmation.")
    parser.add_argument("--dry-run", action="store_true", help="Print planned removals without modifying files.")

    args = parser.parse_args(argv)
    bin_dir = Path(args.bin_dir).expanduser() if args.bin_dir else default_bin_dir()
    app_home = Path(args.app_home).expanduser() if args.app_home else default_app_home()
    manifest_path = bin_dir / MANIFEST_NAME

    manifest = None
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    binary_path = Path(manifest["binary"]) if manifest and manifest.get("binary") else (bin_dir / BIN_NAME)
    alias_path = (
        Path(manifest["askpass_alias"])
        if manifest and manifest.get("askpass_alias")
        else (bin_dir / ASKPASS_NAME)
    )
    mod_dir = (
        Path(manifest["mod_dir"])
        if manifest and manifest.get("mod_dir")
        else (None if manifest and manifest.get("mode") == "agent-only" else (app_home / "mods" / "herdr-veil"))
    )
    mod_files = (
        [Path(p) for p in manifest.get("mod_files", [])]
        if manifest
        else (
            [
                mod_dir / "main.js",
                mod_dir / "mod.json",
                mod_dir / "custom_skins.js",
                *[mod_dir / "icons" / name for name in BUNDLED_ICON_FILES],
            ]
            if mod_dir
            else []
        )
    )
    service_installed = bool(manifest.get("service_installed")) if manifest else False

    if not args.yes and not args.dry_run:
        print("Uninstalling herdr-veil:")
        print(f"  Binary:  {binary_path}")
        print(f"  Alias:   {alias_path}")
        if mod_dir:
            print(f"  Mod dir: {mod_dir}")
        reply = input("Proceed? [y/N] ").strip().lower()
        if reply not in {"y", "yes"}:
            print("Aborted.")
            return 1

    if service_installed and binary_path.is_file():
        if args.dry_run:
            print(f"[dry-run] Would run: {binary_path} service uninstall")
        else:
            subprocess.run([str(binary_path), "service", "uninstall"], check=False)

    for f in mod_files:
        remove_file(f, args.dry_run)

    if mod_dir:
        icons_dir = mod_dir / "icons"
        if icons_dir.is_dir():
            if args.dry_run:
                print(f"[dry-run] Would remove empty directory {icons_dir}")
            else:
                try:
                    icons_dir.rmdir()
                except OSError:
                    pass

    if mod_dir and mod_dir.is_dir():
        if args.dry_run:
            print(f"[dry-run] Would remove empty directory {mod_dir}")
        else:
            try:
                mod_dir.rmdir()
            except OSError:
                pass

    remove_file(alias_path, args.dry_run)
    remove_file(binary_path, args.dry_run)
    remove_file(manifest_path, args.dry_run)

    if not args.dry_run:
        print("Uninstalled herdr-veil (user configuration files were left untouched).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
