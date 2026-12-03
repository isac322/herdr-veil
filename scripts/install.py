#!/usr/bin/env python3
"""Cross-platform non-destructive installer for herdr-veil (Linux, macOS, Windows)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from contextlib import nullcontext
from pathlib import Path

DEFAULT_REPO = "isac322/herdr-veil"
IS_WINDOWS = os.name == "nt" or platform.system().lower().startswith("win")
BIN_NAME = "herdr-veil.exe" if IS_WINDOWS else "herdr-veil"
ASKPASS_NAME = "herdr-veil-askpass.cmd" if IS_WINDOWS else "herdr-veil-askpass"
MANIFEST_NAME = ".herdr-veil-install.json"
REQUIRED_ICON_SVGS = (
    "alert-triangle.svg",
    "eye-off.svg",
    "eye.svg",
    "key.svg",
    "lock.svg",
    "server.svg",
    "shield-check.svg",
    "x.svg",
)

RELEASE_ASSETS: dict[tuple[str, str], str] = {
    ("darwin", "arm64"): "herdr-veil-macos-aarch64.tar.gz",
    ("darwin", "aarch64"): "herdr-veil-macos-aarch64.tar.gz",
    ("darwin", "x86_64"): "herdr-veil-macos-x86_64.tar.gz",
    ("darwin", "amd64"): "herdr-veil-macos-x86_64.tar.gz",
    ("linux", "x86_64"): "herdr-veil-linux-x86_64.tar.gz",
    ("linux", "amd64"): "herdr-veil-linux-x86_64.tar.gz",
    ("linux", "aarch64"): "herdr-veil-linux-aarch64.tar.gz",
    ("linux", "arm64"): "herdr-veil-linux-aarch64.tar.gz",
    ("windows", "amd64"): "herdr-veil-windows-x86_64.tar.gz",
    ("windows", "x86_64"): "herdr-veil-windows-x86_64.tar.gz",
}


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


def detect_release_asset(system: str | None = None, machine: str | None = None) -> str:
    sys_name = (system or platform.system()).strip().lower()
    if sys_name.startswith("win"):
        sys_name = "windows"
    arch = (machine or platform.machine()).strip().lower()
    asset = RELEASE_ASSETS.get((sys_name, arch))
    if not asset:
        raise SystemExit(
            f"Unsupported platform for prebuilt release assets: system={system or platform.system()}, "
            f"machine={machine or platform.machine()}. Use --from-source instead."
        )
    return asset


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise SystemExit(f"Malformed SHA256SUMS line: {raw_line!r}")
        digest, name = parts[0].lower(), parts[1].strip()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise SystemExit(f"Invalid SHA-256 digest in SHA256SUMS: {parts[0]!r}")
        if name.startswith("*"):
            name = name[1:]
        if name.startswith("./"):
            name = name[2:]
        sums[name] = digest
    return sums


def verify_sha256(path: Path, expected_hex: str) -> None:
    expected = expected_hex.strip().lower()
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != expected:
        raise SystemExit(f"SHA-256 mismatch for {path.name}: expected {expected}, got {actual}")


def safe_extract_tar_gz(archive: Path, dest: Path) -> Path:
    dest_resolved = dest.resolve()
    with tarfile.open(archive, "r:gz") as tf:
        members = tf.getmembers()
        for member in members:
            if member.issym() or member.islnk():
                raise SystemExit(f"Refusing archive link entry: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise SystemExit(f"Refusing unsupported archive entry type: {member.name}")
            norm_path = Path(member.name)
            if norm_path.is_absolute() or ".." in norm_path.parts:
                raise SystemExit(f"Refusing unsafe archive path: {member.name}")
            target = (dest_resolved / norm_path).resolve()
            if target != dest_resolved and not target.is_relative_to(dest_resolved):
                raise SystemExit(f"Refusing archive entry outside destination: {member.name}")
        for member in members:
            if hasattr(tarfile, "data_filter"):
                tf.extract(member, dest_resolved, filter="data")
            else:
                tf.extract(member, dest_resolved)

    bundled_dir = dest_resolved / "herdr-veil"
    if bundled_dir.is_dir():
        return bundled_dir
    return dest_resolved


def download_url_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "herdr-veil-installer"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise SystemExit(
            f"Failed to download {url}: HTTP {exc.code} {exc.reason}. "
            "If no release binary is published for this version/platform yet, use --from-source."
        ) from exc
    except urllib.error.URLError as exc:
        raise SystemExit(f"Failed to download {url}: {exc.reason}") from exc


def verify_gh_attestation(
    archive_path: Path,
    repo: str,
    *,
    require_attestation: bool,
    skip_attestation: bool,
) -> None:
    if skip_attestation:
        print(f"Skipping GitHub build attestation check for {archive_path.name} (--skip-attestation).")
        return

    gh = shutil.which("gh")
    if not gh:
        msg = "`gh` CLI not found on PATH; cannot verify GitHub build provenance attestation."
        if require_attestation:
            raise SystemExit(f"{msg} (--require-attestation)")
        print(f"Note: {msg} Continuing with SHA256SUMS.txt check only.")
        return

    res = subprocess.run(
        [gh, "attestation", "verify", str(archive_path), "--repo", repo],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        print(f"Verified GitHub build provenance attestation for {archive_path.name}.")
        return

    detail = (res.stderr or res.stdout).strip() or f"exit status {res.returncode}"
    if require_attestation:
        raise SystemExit(
            f"GitHub build provenance attestation verification failed for {archive_path.name}: {detail}"
        )
    print(
        f"Warning: `gh attestation verify` did not verify {archive_path.name} ({detail}); "
        "continuing with verified SHA256SUMS.txt. Pass --require-attestation to fail closed."
    )


def atomic_install_file(src: Path, dest: Path, mode: int | None = None) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp.", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out_f, src.open("rb") as in_f:
            shutil.copyfileobj(in_f, out_f, length=65536)
            out_f.flush()
            os.fsync(out_f.fileno())
        if mode is not None and not IS_WINDOWS:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def atomic_write_text(dest: Path, content: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp.", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out_f:
            out_f.write(content)
            out_f.flush()
            os.fsync(out_f.fileno())
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def stage_custom_entry(
    src: Path,
    dst: Path,
    mod_root_resolved: Path,
    staged_root: Path,
) -> None:
    if src.is_symlink():
        try:
            resolved = src.resolve(strict=True)
        except OSError:
            return
        try:
            rel_in_mod = resolved.relative_to(mod_root_resolved)
        except ValueError:
            rel_in_mod = None
        if rel_in_mod is not None:
            link_target = os.path.relpath(staged_root / rel_in_mod, dst.parent)
        else:
            link_target = str(resolved)
        try:
            os.symlink(link_target, dst)
        except OSError:
            if resolved.is_dir():
                shutil.copytree(resolved, dst)
            elif resolved.is_file():
                shutil.copy2(resolved, dst)
        return

    if src.is_dir():
        dst.mkdir(parents=True, exist_ok=True)
        for child in sorted(src.iterdir()):
            stage_custom_entry(child, dst / child.name, mod_root_resolved, staged_root)
    elif src.is_file():
        shutil.copy2(src, dst)


def download_and_verify_release(
    repo: str,
    version: str,
    dest: Path,
    dry_run: bool,
    *,
    require_attestation: bool = False,
    skip_attestation: bool = False,
) -> Path:
    asset = detect_release_asset()
    if version == "latest":
        base_url = f"https://github.com/{repo}/releases/latest/download"
    else:
        tag = version if version.startswith("v") else f"v{version}"
        base_url = f"https://github.com/{repo}/releases/download/{tag}"
    sums_url = f"{base_url}/SHA256SUMS.txt"
    asset_url = f"{base_url}/{asset}"

    if dry_run:
        print(f"[dry-run] Would download checksums: {sums_url}")
        print(f"[dry-run] Would download archive:   {asset_url}")
        if skip_attestation:
            print("[dry-run] Would skip `gh attestation verify` (--skip-attestation)")
        elif require_attestation:
            print(f"[dry-run] Would require `gh attestation verify {asset} --repo {repo}`")
        else:
            print(f"[dry-run] Would run `gh attestation verify {asset} --repo {repo}` if `gh` is available")
        print(f"[dry-run] Would verify SHA-256 and extract to {dest / 'herdr-veil'}")
        return dest / "herdr-veil"

    print(f"Downloading release checksums from {sums_url}...")
    sums_text = download_url_bytes(sums_url).decode("utf-8")
    sums = parse_sha256sums(sums_text)
    expected = sums.get(asset)
    if not expected:
        raise SystemExit(f"Asset {asset!r} not listed in SHA256SUMS.txt from {sums_url}")

    archive_path = dest / asset
    print(f"Downloading {asset_url}...")
    archive_path.write_bytes(download_url_bytes(asset_url))
    verify_sha256(archive_path, expected)
    print(f"Verified SHA-256 checksum for {asset}.")
    verify_gh_attestation(
        archive_path,
        repo,
        require_attestation=require_attestation,
        skip_attestation=skip_attestation,
    )
    return safe_extract_tar_gz(archive_path, dest)


def resolve_source_binary(root: Path, prebuilt: str | None, from_source: bool, dry_run: bool) -> Path:
    if prebuilt:
        p = Path(prebuilt).expanduser().resolve()
        if not p.is_file():
            raise SystemExit(f"Prebuilt binary not found: {p}")
        return p

    bundled_bin = root / BIN_NAME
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

    if bundled_bin.is_file():
        return bundled_bin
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


def print_snippets(
    installed_bin: Path,
    askpass_path: Path,
    root: Path,
    repo: str,
    release_version: str | None,
) -> None:
    bin_str = str(installed_bin)
    askpass_str = str(askpass_path)
    skill_path = root / "agents" / "SKILL.md"
    if release_version:
        if release_version == "latest":
            skill_ref = f"https://github.com/{repo}/releases/latest/download/SKILL.md"
        else:
            tag = release_version if release_version.startswith("v") else f"v{release_version}"
            skill_ref = f"https://github.com/{repo}/releases/download/{tag}/SKILL.md"
    elif skill_path.is_file() and not skill_path.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve()):
        skill_ref = str(skill_path)
    else:
        skill_ref = f"https://github.com/{repo}/releases/latest/download/SKILL.md"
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
    print(f"\nOptional agent skill guide: {skill_ref}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install herdr-veil binaries, UI mod, and watcher service.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--ui-only", action="store_true", help="Install UI mod and optional watcher service only (still places binary for watch/service).")
    mode.add_argument("--agent-only", action="store_true", help="Install agent-host binary and askpass alias only (no UI mod or background service).")

    src = parser.add_mutually_exclusive_group()
    src.add_argument("--release", nargs="?", const="latest", default=None, metavar="TAG", help="Download a verified GitHub Release tarball (defaults to latest).")
    src.add_argument("--prebuilt-bin", help="Path to a prebuilt herdr-veil binary.")
    src.add_argument("--from-source", action="store_true", help="Build herdr-veil from source via cargo build --release.")

    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"GitHub owner/repo used with --release (default: {DEFAULT_REPO}).")
    att = parser.add_mutually_exclusive_group()
    att.add_argument("--require-attestation", action="store_true", help="Fail if `gh attestation verify` is unavailable or fails for --release archives.")
    att.add_argument("--skip-attestation", action="store_true", help="Skip optional `gh attestation verify` check when downloading with --release.")
    parser.add_argument("--start-service", action="store_true", help="Register and start `herdr-veil watch` user service on UI host.")
    parser.add_argument("--bin-dir", default=None, help="Binary install directory (default: ~/.local/bin).")
    parser.add_argument("--app-home", default=None, help="Herdr.app config directory (default: ~/.config/herdr-app).")
    parser.add_argument("--yes", action="store_true", help="Proceed without interactive confirmation.")
    parser.add_argument("--dry-run", action="store_true", help="Print planned changes without modifying files.")

    args = parser.parse_args(argv)
    bin_dir = (Path(args.bin_dir).expanduser() if args.bin_dir else default_bin_dir()).resolve()
    app_home = (Path(args.app_home).expanduser() if args.app_home else default_app_home()).resolve()
    install_ui = not args.agent_only

    if args.agent_only and args.start_service:
        raise SystemExit("--start-service cannot be combined with --agent-only (agent hosts run zero daemons).")

    if not args.yes and not args.dry_run:
        scope = "agent-only" if args.agent_only else ("ui-only" if args.ui_only else "full (UI + agent)")
        print(f"Installing herdr-veil ({scope}):")
        if args.release:
            print(f"  Release:    {args.repo} ({args.release})")
        print(f"  Binary dir: {bin_dir}")
        if install_ui:
            print(f"  Mod dir:    {app_home / 'mods' / 'herdr-veil'}")
            print(f"  Service:    {'install & start' if args.start_service else 'skipped (pass --start-service to enable)'}")
        reply = input("Proceed? [y/N] ").strip().lower()
        if reply not in {"y", "yes"}:
            print("Aborted.")
            return 1

    with (
        tempfile.TemporaryDirectory(prefix="herdr-veil-release-")
        if args.release
        else nullcontext(None)
    ) as tmp_dir, (
        tempfile.TemporaryDirectory(prefix="herdr-veil-stage-")
        if install_ui and not args.dry_run
        else nullcontext(None)
    ) as stage_tmp:
        if args.release:
            assert tmp_dir is not None
            root = download_and_verify_release(
                args.repo,
                args.release,
                Path(tmp_dir),
                args.dry_run,
                require_attestation=args.require_attestation,
                skip_attestation=args.skip_attestation,
            )
        else:
            root = repo_root()

        if args.release and args.dry_run:
            src_bin = root / BIN_NAME
        else:
            src_bin = resolve_source_binary(root, args.prebuilt_bin, args.from_source, args.dry_run)

        dest_bin = bin_dir / BIN_NAME
        askpass_alias = bin_dir / ASKPASS_NAME
        manifest_path = bin_dir / MANIFEST_NAME
        mod_dest = app_home / "mods" / "herdr-veil"
        mod_src = root / "mods" / "herdr-veil"
        icons_src = mod_src / "icons"
        icons_dst = mod_dest / "icons"

        prev_manifest: dict | None = None
        prev_owned_icons: set[Path] = set()
        prev_owned_icon_keys: set[Path] = set()
        if manifest_path.is_file():
            try:
                loaded_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(loaded_manifest, dict):
                    prev_manifest = loaded_manifest
                    for raw_path in loaded_manifest.get("mod_files", []):
                        owned_path = Path(raw_path)
                        if not owned_path.is_absolute():
                            continue
                        if owned_path.parent == icons_dst or owned_path.parent.resolve() == icons_dst.resolve():
                            prev_owned_icons.add(owned_path)
                            prev_owned_icon_keys.add(owned_path.resolve())
            except (OSError, ValueError, TypeError):
                prev_manifest = None
                prev_owned_icons = set()
                prev_owned_icon_keys = set()

        # Pre-validate the UI bundle (all referenced SVGs, LICENSE, and unowned destination collisions)
        # using a single staged snapshot before replacing binaries or existing mod files.
        if install_ui:
            live_skins_dst = mod_dest / "custom_skins.js"
            if (live_skins_dst.exists() or live_skins_dst.is_symlink()) and not live_skins_dst.is_file():
                raise SystemExit(
                    f"Invalid or broken custom_skins.js at {live_skins_dst}; fix or remove it before installing."
                )

        staged_mod: Path | None = None
        staged_default_skins: Path | None = None
        staged_icon_files: list[Path] = []
        staged_icons_license: Path | None = None
        if install_ui and not (args.release and args.dry_run):
            for fname in ("main.js", "mod.json"):
                src_file = mod_src / fname
                if not src_file.is_file():
                    raise SystemExit(f"Missing mod file: {src_file}")

            raw_icon_files = (
                sorted(p for p in icons_src.glob("*.svg") if p.is_file() and p.stat().st_size > 0)
                if icons_src.is_dir()
                else []
            )
            license_candidate = icons_src / "LICENSE"
            raw_icons_license = (
                license_candidate
                if license_candidate.is_file() and license_candidate.stat().st_size > 0
                else None
            )

            if args.dry_run:
                main_js_text = (mod_src / "main.js").read_text(encoding="utf-8", errors="replace")
                staged_icon_files = raw_icon_files
                staged_icons_license = raw_icons_license
            else:
                assert stage_tmp is not None
                stage_root = Path(stage_tmp)
                staged_mod = stage_root / "herdr-veil"
                staged_mod.mkdir(parents=True, exist_ok=True)
                staged_bundle_icons = stage_root / "bundle-icons"
                staged_bundle_icons.mkdir(parents=True, exist_ok=True)

                if mod_dest.is_dir():
                    mod_root_resolved = mod_dest.resolve()
                    for existing_entry in sorted(mod_dest.iterdir()):
                        if existing_entry.name in {"main.js", "mod.json", "icons"}:
                            continue
                        stage_custom_entry(
                            existing_entry,
                            staged_mod / existing_entry.name,
                            mod_root_resolved,
                            staged_mod,
                        )

                for fname in ("main.js", "mod.json"):
                    shutil.copy2(mod_src / fname, staged_mod / fname)
                skins_src_bundle = mod_src / "custom_skins.js"
                if skins_src_bundle.is_file():
                    staged_default_skins = stage_root / "default_custom_skins.js"
                    shutil.copy2(skins_src_bundle, staged_default_skins)
                    staged_skins_path = staged_mod / "custom_skins.js"
                    if not (staged_skins_path.exists() or staged_skins_path.is_symlink()):
                        shutil.copy2(staged_default_skins, staged_skins_path)

                for src_svg in raw_icon_files:
                    dst_bundle_svg = staged_bundle_icons / src_svg.name
                    shutil.copy2(src_svg, dst_bundle_svg)
                    staged_icon_files.append(dst_bundle_svg)
                if raw_icons_license is not None:
                    dst_bundle_lic = staged_bundle_icons / raw_icons_license.name
                    shutil.copy2(raw_icons_license, dst_bundle_lic)
                    staged_icons_license = dst_bundle_lic

                main_js_text = (staged_mod / "main.js").read_text(encoding="utf-8", errors="replace")

            requires_icons = "mods/herdr-veil/icons/" in main_js_text
            present_svgs = {p.name for p in staged_icon_files}
            missing_svgs = [name for name in REQUIRED_ICON_SVGS if name not in present_svgs]
            if requires_icons and (not staged_icon_files or missing_svgs or staged_icons_license is None):
                detail = f" (missing: {', '.join(missing_svgs)})" if missing_svgs else ""
                raise SystemExit(f"Missing mod icons or license: {icons_src}{detail}")

            planned_icon_items = [*staged_icon_files]
            if staged_icons_license is not None:
                planned_icon_items.append(staged_icons_license)
            for src_item in planned_icon_items:
                dst_item = icons_dst / src_item.name
                if (dst_item.exists() or dst_item.is_symlink()) and (
                    dst_item not in prev_owned_icons and dst_item.resolve() not in prev_owned_icon_keys
                ):
                    raise SystemExit(
                        f"Refusing to overwrite unowned file: {dst_item}; move or remove it before installing."
                    )

            if not args.dry_run:
                assert staged_mod is not None
                staged_icons_dir = staged_mod / "icons"
                if icons_dst.is_dir():
                    mod_root_resolved = mod_dest.resolve()
                    for existing_entry in sorted(icons_dst.iterdir()):
                        if (
                            existing_entry in prev_owned_icons
                            or existing_entry.resolve() in prev_owned_icon_keys
                        ):
                            continue
                        staged_icons_dir.mkdir(parents=True, exist_ok=True)
                        stage_custom_entry(
                            existing_entry,
                            staged_icons_dir / existing_entry.name,
                            mod_root_resolved,
                            staged_mod,
                        )
                if staged_icon_files or staged_icons_license is not None:
                    staged_icons_dir.mkdir(parents=True, exist_ok=True)
                    for src_item in [
                        *staged_icon_files,
                        *([staged_icons_license] if staged_icons_license is not None else []),
                    ]:
                        shutil.copy2(src_item, staged_icons_dir / src_item.name)

        herdr_app = shutil.which("herdr-app") if install_ui else None
        if install_ui and herdr_app:
            if args.dry_run:
                print(f"[dry-run] Would stage and run: {herdr_app} check <staged-mod>")
            else:
                assert staged_mod is not None
                res = subprocess.run([herdr_app, "check", str(staged_mod)], check=False)
                if res.returncode != 0:
                    raise SystemExit(f"`herdr-app check {staged_mod}` failed with exit {res.returncode}")

        if args.dry_run:
            print(f"[dry-run] Would atomically install {src_bin} -> {dest_bin}")
        else:
            atomic_install_file(
                src_bin,
                dest_bin,
                mode=(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH),
            )

        install_askpass_alias(dest_bin, askpass_alias, args.dry_run)

        mod_files_installed: list[str] = []
        created_ui_dirs: list[Path] = []
        created_ui_files: list[Path] = []
        backed_up_files: list[tuple[Path, Path | None, str | None]] = []
        backup_dir = Path(stage_tmp) / "backup" if stage_tmp is not None else None

        def ensure_tracked_dir(target_dir: Path) -> None:
            missing: list[Path] = []
            cur = target_dir
            while cur != cur.parent and not cur.exists():
                missing.append(cur)
                cur = cur.parent
            if missing:
                target_dir.mkdir(parents=True, exist_ok=True)
                created_ui_dirs.extend(reversed(missing))

        def copy_ui_file(src: Path, dst: Path) -> None:
            if dst.is_symlink():
                link_target = os.readlink(dst)
                backed_up_files.append((dst, None, link_target))
                dst.unlink()
            elif dst.exists():
                assert backup_dir is not None
                backup_dir.mkdir(parents=True, exist_ok=True)
                backup_path = backup_dir / f"{len(backed_up_files)}-{dst.name}"
                shutil.copy2(dst, backup_path)
                backed_up_files.append((dst, backup_path, None))
            else:
                created_ui_files.append(dst)
            shutil.copy2(src, dst)

        stale_icons_to_unlink: list[Path] = []
        try:
            if install_ui:
                if args.dry_run:
                    for fname in ("main.js", "mod.json"):
                        src_file = mod_src / fname
                        dst_file = mod_dest / fname
                        print(f"[dry-run] Would copy {src_file} -> {dst_file}")
                        mod_files_installed.append(str(dst_file))
                else:
                    assert staged_mod is not None
                    ensure_tracked_dir(mod_dest)
                    for fname in ("main.js", "mod.json"):
                        src_file = staged_mod / fname
                        dst_file = mod_dest / fname
                        copy_ui_file(src_file, dst_file)
                        mod_files_installed.append(str(dst_file))

                skins_src = mod_src / "custom_skins.js" if args.dry_run else staged_default_skins
                skins_dst = mod_dest / "custom_skins.js"
                if (args.release and args.dry_run) or (skins_src is not None and skins_src.is_file()):
                    if skins_dst.exists() or skins_dst.is_symlink():
                        if args.dry_run:
                            print(f"[dry-run] Would preserve existing {skins_dst}")
                        else:
                            print(f"Preserved existing {skins_dst}")
                    else:
                        if args.dry_run:
                            print(f"[dry-run] Would initialize {skins_src} -> {skins_dst}")
                        else:
                            assert skins_src is not None
                            ensure_tracked_dir(mod_dest)
                            copy_ui_file(skins_src, skins_dst)
                    mod_files_installed.append(str(skins_dst))

                if args.release and args.dry_run:
                    print(f"[dry-run] Would sync bundled icons/ (when shipped by release) -> {icons_dst}")
                elif staged_icon_files or staged_icons_license is not None:
                    icon_payload: list[Path] = [*staged_icon_files]
                    if staged_icons_license is not None:
                        icon_payload.append(staged_icons_license)
                    new_icon_dsts = {icons_dst / src_item.name for src_item in icon_payload}
                    if not args.dry_run:
                        ensure_tracked_dir(icons_dst)
                    for src_item in icon_payload:
                        dst_icon = icons_dst / src_item.name
                        if args.dry_run:
                            print(f"[dry-run] Would copy {src_item} -> {dst_icon}")
                        else:
                            copy_ui_file(src_item, dst_icon)
                        mod_files_installed.append(str(dst_icon))
                    if not args.dry_run:
                        stale_icons_to_unlink.extend(sorted(prev_owned_icons - new_icon_dsts))
                elif prev_owned_icons and not args.dry_run:
                    stale_icons_to_unlink.extend(sorted(prev_owned_icons))

            service_installed = bool(prev_manifest.get("service_installed")) if prev_manifest else False
            preserved_mod_dir: str | None = None
            if not install_ui and prev_manifest:
                prev_files = [
                    p
                    for p in prev_manifest.get("mod_files", [])
                    if Path(p).exists() or Path(p).is_symlink()
                ]
                if prev_files or prev_manifest.get("mod_dir"):
                    preserved_mod_dir = prev_manifest.get("mod_dir")
                    mod_files_installed = prev_files

            manifest = {
                "version": 1,
                "mode": "agent-only" if args.agent_only else ("ui-only" if args.ui_only else "full"),
                "bin_dir": str(bin_dir),
                "binary": str(dest_bin),
                "askpass_alias": str(askpass_alias),
                "mod_dir": str(mod_dest) if install_ui else preserved_mod_dir,
                "mod_files": mod_files_installed,
                "service_installed": service_installed,
            }

            if args.dry_run:
                print(f"[dry-run] Would write manifest: {manifest_path}")
            else:
                ensure_tracked_dir(manifest_path.parent)
                for stale_icon in stale_icons_to_unlink:
                    if stale_icon.is_symlink():
                        link_target = os.readlink(stale_icon)
                        backed_up_files.append((stale_icon, None, link_target))
                        stale_icon.unlink()
                    elif stale_icon.is_file():
                        assert backup_dir is not None
                        backup_dir.mkdir(parents=True, exist_ok=True)
                        backup_path = backup_dir / f"{len(backed_up_files)}-{stale_icon.name}"
                        shutil.copy2(stale_icon, backup_path)
                        backed_up_files.append((stale_icon, backup_path, None))
                        stale_icon.unlink()
                if install_ui:
                    if manifest_path.is_symlink():
                        backed_up_files.append((manifest_path, None, os.readlink(manifest_path)))
                    elif manifest_path.is_file():
                        assert backup_dir is not None
                        backup_dir.mkdir(parents=True, exist_ok=True)
                        manifest_backup = backup_dir / "manifest.prev.json"
                        shutil.copy2(manifest_path, manifest_backup)
                        backed_up_files.append((manifest_path, manifest_backup, None))
                    else:
                        created_ui_files.append(manifest_path)
                atomic_write_text(manifest_path, json.dumps(manifest, indent=2) + "\n")
        except BaseException:
            for created_file in reversed(created_ui_files):
                try:
                    if created_file.is_file() or created_file.is_symlink():
                        created_file.unlink()
                except OSError:
                    pass
            for orig_dst, backup_path, link_target in reversed(backed_up_files):
                try:
                    if link_target is not None:
                        if orig_dst.is_symlink() and os.readlink(orig_dst) == link_target:
                            continue
                        if orig_dst.is_symlink() or orig_dst.is_file():
                            orig_dst.unlink(missing_ok=True)
                        os.symlink(link_target, orig_dst)
                    elif backup_path is not None:
                        if (
                            orig_dst.is_file()
                            and not orig_dst.is_symlink()
                            and orig_dst.read_bytes() == backup_path.read_bytes()
                        ):
                            continue
                        try:
                            atomic_install_file(backup_path, orig_dst)
                        except OSError:
                            orig_dst.write_bytes(backup_path.read_bytes())
                except OSError:
                    pass
            for created_dir in reversed(created_ui_dirs):
                try:
                    created_dir.rmdir()
                except OSError:
                    pass
            raise

        if install_ui and args.start_service:
            if args.dry_run:
                print(f"[dry-run] Would run: {dest_bin} service install")
            else:
                subprocess.run([str(dest_bin), "service", "install"], check=True)
                manifest["service_installed"] = True
                atomic_write_text(manifest_path, json.dumps(manifest, indent=2) + "\n")

        if not args.dry_run:
            print(f"Installed herdr-veil binary to {dest_bin}")
            if install_ui:
                print(f"Installed Herdr.app mod to {mod_dest}")

        print_snippets(dest_bin, askpass_alias, root, args.repo, args.release)
    return 0


if __name__ == "__main__":
    sys.exit(main())
