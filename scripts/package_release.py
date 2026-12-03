#!/usr/bin/env python3
"""Deterministic release archive builder for herdr-veil."""

from __future__ import annotations

import argparse
import gzip
import io
import os
import stat
import subprocess
import tarfile
from pathlib import Path

DEFAULT_EPOCH = 1704067200  # 2024-01-01T00:00:00Z fallback


def resolve_source_date_epoch(explicit: int | None, repo_root: Path) -> int:
    if explicit is not None:
        return explicit
    env_epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if env_epoch:
        return int(env_epoch)
    try:
        out = subprocess.check_output(
            ["git", "log", "-1", "--format=%ct"],
            cwd=repo_root,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if out:
            return int(out)
    except (OSError, ValueError, subprocess.CalledProcessError):
        pass
    return DEFAULT_EPOCH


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


def collect_entries(
    repo_root: Path,
    binary: Path,
    ui_dir: Path,
) -> list[tuple[str, Path, int]]:
    if not binary.is_file():
        raise SystemExit(f"Release binary not found: {binary}")

    bin_name = binary.name if binary.name.endswith(".exe") else "herdr-veil"
    entries: list[tuple[str, Path, int]] = [
        (f"herdr-veil/{bin_name}", binary, 0o755),
    ]

    for fname in ("main.js", "mod.json", "custom_skins.js"):
        candidate = ui_dir / fname
        if fname == "custom_skins.js" and not candidate.is_file():
            continue
        if not candidate.is_file():
            raise SystemExit(f"Required UI bundle file missing: {candidate}")
        entries.append((f"herdr-veil/mods/herdr-veil/{fname}", candidate, 0o644))

    icons_dir = ui_dir / "icons"
    icon_files = sorted(p for p in icons_dir.glob("*.svg") if p.is_file() and p.stat().st_size > 0) if icons_dir.is_dir() else []
    present_svgs = {p.name for p in icon_files}
    missing_svgs = [name for name in REQUIRED_ICON_SVGS if name not in present_svgs]
    icons_license = icons_dir / "LICENSE"
    if not icon_files or missing_svgs:
        detail = f" ({', '.join(missing_svgs)})" if missing_svgs and icon_files else ""
        raise SystemExit(f"Required UI icons missing: {icons_dir}{detail}")
    if not icons_license.is_file() or icons_license.stat().st_size == 0:
        raise SystemExit(f"Required UI icons license missing: {icons_license}")
    for icon_file in icon_files:
        entries.append((f"herdr-veil/mods/herdr-veil/icons/{icon_file.name}", icon_file, 0o644))
    entries.append(("herdr-veil/mods/herdr-veil/icons/LICENSE", icons_license, 0o644))

    for script_name in ("install.py", "uninstall.py"):
        script_path = repo_root / "scripts" / script_name
        if not script_path.is_file():
            raise SystemExit(f"Required script missing: {script_path}")
        entries.append((f"herdr-veil/scripts/{script_name}", script_path, 0o755))

    skill_path = repo_root / "agents" / "SKILL.md"
    if not skill_path.is_file():
        raise SystemExit(f"Required agent skill missing: {skill_path}")
    entries.append(("herdr-veil/agents/SKILL.md", skill_path, 0o644))

    for doc_name in ("README.md", "RECIPE.md", "LICENSE"):
        doc_path = repo_root / doc_name
        if doc_path.is_file():
            entries.append((f"herdr-veil/{doc_name}", doc_path, 0o644))

    entries.sort(key=lambda item: item[0])
    return entries


def build_deterministic_tar_gz(
    entries: list[tuple[str, Path, int]],
    out_path: Path,
    epoch: int,
) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)

    dirs: set[str] = set()
    for arc_path, _, _ in entries:
        parts = arc_path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]))

    tmp_path = out_path.with_name(f".{out_path.name}.tmp.{os.getpid()}")
    try:
        with tmp_path.open("wb") as raw_out:
            with gzip.GzipFile(
                filename="",
                mode="wb",
                fileobj=raw_out,
                compresslevel=9,
                mtime=epoch,
            ) as gz:
                with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
                    for dir_path in sorted(dirs):
                        info = tarfile.TarInfo(name=dir_path)
                        info.type = tarfile.DIRTYPE
                        info.mode = stat.S_IFDIR | 0o755
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        info.mtime = epoch
                        tf.addfile(info)

                    for arc_path, src_path, mode in entries:
                        data = src_path.read_bytes()
                        info = tarfile.TarInfo(name=arc_path)
                        info.type = tarfile.REGTYPE
                        info.mode = mode
                        info.size = len(data)
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        info.mtime = epoch
                        tf.addfile(info, io.BytesIO(data))
        os.replace(tmp_path, out_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a deterministic herdr-veil release archive.")
    parser.add_argument("--target", required=True, help="Rust target triple (for build metadata).")
    parser.add_argument("--binary", required=True, help="Path to compiled herdr-veil binary.")
    parser.add_argument("--out", required=True, help="Output .tar.gz path.")
    parser.add_argument("--version", default=None, help="Release version string (informational).")
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root directory.",
    )
    parser.add_argument(
        "--ui-dir",
        default=None,
        help="Directory holding main.js, mod.json, custom_skins.js (defaults to <repo-root>/mods/herdr-veil).",
    )
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=None,
        help="Override SOURCE_DATE_EPOCH timestamp.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    ui_dir = Path(args.ui_dir).resolve() if args.ui_dir else (repo_root / "mods" / "herdr-veil")
    epoch = resolve_source_date_epoch(args.source_date_epoch, repo_root)
    entries = collect_entries(repo_root, Path(args.binary), ui_dir)
    out_path = Path(args.out)
    build_deterministic_tar_gz(entries, out_path, epoch)
    print(f"Packaged {out_path} (target={args.target}, entries={len(entries)}, mtime={epoch})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
