#!/usr/bin/env python3
"""Cross-platform non-destructive installer for herdr-veil (Linux, macOS, Windows)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = os.name == "nt" or platform.system().lower().startswith("win")
BIN_NAME = "herdr-veil.exe" if IS_WINDOWS else "herdr-veil"
ASKPASS_NAME = "herdr-veil-askpass.cmd" if IS_WINDOWS else "herdr-veil-askpass"
MANIFEST_NAME = ".herdr-veil-install.json"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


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


def cargo_env_with_sdk() -> dict[str, str]:
    env = os.environ.copy()
    if platform.system() == "Darwin" and not env.get("LIBRARY_PATH"):
        xcrun = shutil.which("xcrun")
        if xcrun:
            res = subprocess.run([xcrun, "--show-sdk-path"], capture_output=True, text=True)
            if res.returncode == 0:
                sdk = res.stdout.strip()
                if sdk:
                    env["LIBRARY_PATH"] = os.path.join(sdk, "usr", "lib")
    return env


def resolve_source_binary(root: Path, prebuilt: str | None, from_source: bool, dry_run: bool) -> Path:
    if prebuilt:
        p = Path(prebuilt).expanduser().resolve()
        if not p.is_file():
            raise SystemExit(f"Prebuilt binary not found: {p}")
        return p

    release_bin = root / "target" / "release" / BIN_NAME
    debug_bin = root / "target" / "debug" / BIN_NAME

    if from_source:
        cargo = shutil.which("cargo")
        if not cargo:
            raise SystemExit("`cargo` not found on PATH for --from-source build.")
        if dry_run:
            print(f"[dry-run] Would run: {cargo} build --release (in {root})")
            return release_bin
        print(f"Building release binary in {root}...")
        subprocess.run([cargo, "build", "--release"], cwd=root, env=cargo_env_with_sdk(), check=True)
        if not release_bin.is_file():
            raise SystemExit(f"Expected built binary at {release_bin}")
        return release_bin

    if release_bin.is_file():
        return release_bin
    if debug_bin.is_file():
        return debug_bin

    cargo = shutil.which("cargo")
    if cargo:
        if dry_run:
            print(f"[dry-run] Would run: {cargo} build --release (in {root})")
            return release_bin
        print(f"No prebuilt binary found; building release binary in {root}...")
        subprocess.run([cargo, "build", "--release"], cwd=root, env=cargo_env_with_sdk(), check=True)
        if release_bin.is_file():
            return release_bin

    raise SystemExit("No herdr-veil binary found. Pass --prebuilt-bin <path> or --from-source.")


def install_askpass_alias(target_bin: Path, alias_path: Path, dry_run: bool) -> None:
    if dry_run:
        kind = "wrapper" if IS_WINDOWS else "symlink"
        print(f"[dry-run] Would create askpass {kind}: {alias_path} -> {target_bin}")
        return

    if alias_path.exists() or alias_path.is_symlink():
        alias_path.unlink()

    if IS_WINDOWS:
        alias_path.write_text(f'@echo off\r\n"{target_bin}" askpass %*\r\n', encoding="utf-8")
    else:
        os.symlink(target_bin, alias_path)


def print_snippets(installed_bin: Path, askpass_path: Path, root: Path) -> None:
    bin_str = str(installed_bin)
    askpass_str = str(askpass_path)
    skill_path = root / "agents" / "SKILL.md"
    print("\n--- Minimal Setup Snippets (Zero Custom Env Wrappers Needed) ---")
    print("MCP server (agy / claude / omp):")
    print(json.dumps({"mcpServers": {"herdr-veil": {"command": bin_str, "args": ["mcp"]}}}, indent=2))
    print("\nCodex (~/.codex/config.toml — no env_vars needed; HC_TERMINAL_ID & runtime dir auto-discovered):")
    print(f'  [mcp_servers.herdr-veil]\n  command = "{bin_str}"\n  args = ["mcp"]')
    print("\nOptional askpass environment variables (or invoke per-command without shell rc edits):")
    print(f'  export SUDO_ASKPASS="{askpass_str}"')
    print(f'  export SSH_ASKPASS="{askpass_str}"')
    print('  export SSH_ASKPASS_REQUIRE="force"')
    print(f'  export GIT_ASKPASS="{askpass_str}"')
    print('  export GIT_TERMINAL_PROMPT="0"')
    print(f"\nOptional agent skill guide: {skill_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install herdr-veil binaries, UI mod, and watcher service.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--ui-only", action="store_true", help="Install UI mod and optional watcher service only (still places binary for watch/service).")
    mode.add_argument("--agent-only", action="store_true", help="Install agent-host binary and askpass alias only (no UI mod or background service).")

    src = parser.add_mutually_exclusive_group()
    src.add_argument("--prebuilt-bin", help="Path to a prebuilt herdr-veil binary.")
    src.add_argument("--from-source", action="store_true", help="Build herdr-veil from source via cargo build --release.")

    parser.add_argument("--start-service", action="store_true", help="Register and start `herdr-veil watch` user service on UI host.")
    parser.add_argument("--bin-dir", default=None, help="Binary install directory (default: ~/.local/bin).")
    parser.add_argument("--app-home", default=None, help="Herdr.app config directory (default: ~/.config/herdr-app).")
    parser.add_argument("--yes", action="store_true", help="Proceed without interactive confirmation.")
    parser.add_argument("--dry-run", action="store_true", help="Print planned changes without modifying files.")

    args = parser.parse_args(argv)
    root = repo_root()
    bin_dir = Path(args.bin_dir).expanduser() if args.bin_dir else default_bin_dir()
    app_home = Path(args.app_home).expanduser() if args.app_home else default_app_home()
    install_ui = not args.agent_only

    if args.agent_only and args.start_service:
        raise SystemExit("--start-service cannot be combined with --agent-only (agent hosts run zero daemons).")

    if not args.yes and not args.dry_run:
        scope = "agent-only" if args.agent_only else ("ui-only" if args.ui_only else "full (UI + agent)")
        print(f"Installing herdr-veil ({scope}):")
        print(f"  Binary dir: {bin_dir}")
        if install_ui:
            print(f"  Mod dir:    {app_home / 'mods' / 'herdr-veil'}")
            print(f"  Service:    {'install & start' if args.start_service else 'skipped (pass --start-service to enable)'}")
        reply = input("Proceed? [y/N] ").strip().lower()
        if reply not in {"y", "yes"}:
            print("Aborted.")
            return 1

    src_bin = resolve_source_binary(root, args.prebuilt_bin, args.from_source, args.dry_run)
    dest_bin = bin_dir / BIN_NAME
    askpass_alias = bin_dir / ASKPASS_NAME
    manifest_path = bin_dir / MANIFEST_NAME
    mod_dest = app_home / "mods" / "herdr-veil"

    if args.dry_run:
        print(f"[dry-run] Would copy {src_bin} -> {dest_bin}")
    else:
        bin_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_bin, dest_bin)
        if not IS_WINDOWS:
            os.chmod(dest_bin, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

    install_askpass_alias(dest_bin, askpass_alias, args.dry_run)

    mod_files_installed: list[str] = []
    if install_ui:
        mod_src = root / "mods" / "herdr-veil"
        for fname in ("main.js", "mod.json", "custom_skins.d.ts"):
            src_file = mod_src / fname
            if not src_file.is_file():
                if fname == "custom_skins.d.ts":
                    continue
                raise SystemExit(f"Missing mod file: {src_file}")
            dst_file = mod_dest / fname
            if args.dry_run:
                print(f"[dry-run] Would copy {src_file} -> {dst_file}")
            else:
                mod_dest.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dst_file)
            mod_files_installed.append(str(dst_file))

        skins_src = mod_src / "custom_skins.js"
        skins_dst = mod_dest / "custom_skins.js"
        if skins_src.is_file():
            if skins_dst.exists():
                if args.dry_run:
                    print(f"[dry-run] Would preserve existing {skins_dst}")
                else:
                    print(f"Preserved existing {skins_dst}")
            else:
                if args.dry_run:
                    print(f"[dry-run] Would initialize {skins_src} -> {skins_dst}")
                else:
                    mod_dest.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(skins_src, skins_dst)
            mod_files_installed.append(str(skins_dst))

        herdr_app = shutil.which("herdr-app")
        if herdr_app:
            if args.dry_run:
                print(f"[dry-run] Would run: {herdr_app} check {mod_dest}")
            else:
                res = subprocess.run([herdr_app, "check", str(mod_dest)], check=False)
                if res.returncode != 0:
                    raise SystemExit(f"`herdr-app check {mod_dest}` failed with exit {res.returncode}")

    service_installed = False
    if install_ui and args.start_service:
        if args.dry_run:
            print(f"[dry-run] Would run: {dest_bin} service install")
        else:
            subprocess.run([str(dest_bin), "service", "install"], check=True)
            service_installed = True

    manifest = {
        "version": 1,
        "mode": "agent-only" if args.agent_only else ("ui-only" if args.ui_only else "full"),
        "bin_dir": str(bin_dir),
        "binary": str(dest_bin),
        "askpass_alias": str(askpass_alias),
        "mod_dir": str(mod_dest) if install_ui else None,
        "mod_files": mod_files_installed,
        "service_installed": service_installed,
    }

    if args.dry_run:
        print(f"[dry-run] Would write manifest: {manifest_path}")
    else:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"Installed herdr-veil binary to {dest_bin}")
        if install_ui:
            print(f"Installed Herdr.app mod to {mod_dest}")

    print_snippets(dest_bin, askpass_alias, root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
