import errno
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_PY = REPO_ROOT / "scripts" / "install.py"
UNINSTALL_PY = REPO_ROOT / "scripts" / "uninstall.py"
IS_WINDOWS = os.name == "nt"
BIN_NAME = "herdr-veil.exe" if IS_WINDOWS else "herdr-veil"
ASKPASS_NAME = "herdr-veil-askpass.cmd" if IS_WINDOWS else "herdr-veil-askpass"


def _load_install_module():
    spec = importlib.util.spec_from_file_location("herdr_veil_install", INSTALL_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class InstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.fake_bin = self.root / BIN_NAME
        self.fake_bin.write_text("#!/bin/sh\necho fake-herdr-veil\n", encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(self.fake_bin, stat.S_IRWXU)
        self.bin_dir = self.root / "bin"
        self.app_home = self.root / "app-home"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_dry_run_makes_no_changes(self) -> None:
        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse((self.bin_dir / BIN_NAME).exists())
        self.assertFalse((self.app_home / "mods" / "herdr-veil").exists())

    def test_ui_only_install_and_uninstall_preserve_unrelated_files(self) -> None:
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        unrelated = self.bin_dir / "keep-me"
        unrelated.write_text("user-file", encoding="utf-8")

        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        installed_bin = self.bin_dir / BIN_NAME
        askpass_alias = self.bin_dir / ASKPASS_NAME
        mod_dir = self.app_home / "mods" / "herdr-veil"
        manifest_path = self.bin_dir / ".herdr-veil-install.json"

        self.assertTrue(installed_bin.is_file())
        self.assertTrue(askpass_alias.exists() or askpass_alias.is_symlink())
        self.assertTrue((mod_dir / "main.js").is_file())
        self.assertTrue((mod_dir / "mod.json").is_file())
        self.assertTrue((mod_dir / "custom_skins.js").is_file())
        self.assertTrue((mod_dir / "icons" / "shield-check.svg").is_file())
        self.assertTrue((mod_dir / "icons" / "eye.svg").is_file())
        self.assertTrue(manifest_path.is_file())

        # Re-installing must preserve user-customized custom_skins.js while updating main.js.
        custom_skin_code = 'export const customSkins = { "zen": () => null };\n'
        (mod_dir / "custom_skins.js").write_text(custom_skin_code, encoding="utf-8")
        (mod_dir / "main.js").write_text("// outdated\n", encoding="utf-8")
        re_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(re_res.returncode, 0, re_res.stderr)
        self.assertEqual((mod_dir / "custom_skins.js").read_text(encoding="utf-8"), custom_skin_code)
        self.assertNotEqual((mod_dir / "main.js").read_text(encoding="utf-8"), "// outdated\n")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["mode"], "ui-only")
        self.assertFalse(manifest["service_installed"])

        un_res = subprocess.run(
            [
                sys.executable,
                str(UNINSTALL_PY),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(un_res.returncode, 0, un_res.stderr)
        self.assertFalse(installed_bin.exists())
        self.assertFalse(askpass_alias.exists() or askpass_alias.is_symlink())
        self.assertFalse(mod_dir.exists())
        self.assertFalse(manifest_path.exists())
        self.assertTrue(unrelated.is_file())

    def test_agent_only_skips_ui_mod_and_uninstall_cleans_up(self) -> None:
        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--agent-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.bin_dir / BIN_NAME).is_file())
        self.assertFalse((self.app_home / "mods" / "herdr-veil").exists())

        manifest = json.loads((self.bin_dir / ".herdr-veil-install.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["mode"], "agent-only")
        self.assertIsNone(manifest["mod_dir"])

        un_res = subprocess.run(
            [
                sys.executable,
                str(UNINSTALL_PY),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(un_res.returncode, 0, un_res.stderr)
        self.assertFalse((self.bin_dir / BIN_NAME).exists())
        self.assertFalse((self.bin_dir / ".herdr-veil-install.json").exists())

    def test_release_bundle_installs_without_cargo_or_bun(self) -> None:
        bundle_root = self.root / "release-bundle"
        (bundle_root / "mods" / "herdr-veil").mkdir(parents=True)
        (bundle_root / "scripts").mkdir(parents=True)
        (bundle_root / "agents").mkdir(parents=True)
        shutil.copy2(self.fake_bin, bundle_root / BIN_NAME)
        for fname in ("main.js", "mod.json", "custom_skins.js"):
            shutil.copy2(
                REPO_ROOT / "mods" / "herdr-veil" / fname,
                bundle_root / "mods" / "herdr-veil" / fname,
            )
        shutil.copytree(
            REPO_ROOT / "mods" / "herdr-veil" / "icons",
            bundle_root / "mods" / "herdr-veil" / "icons",
        )
        shutil.copy2(INSTALL_PY, bundle_root / "scripts" / "install.py")
        shutil.copy2(UNINSTALL_PY, bundle_root / "scripts" / "uninstall.py")
        shutil.copy2(REPO_ROOT / "agents" / "SKILL.md", bundle_root / "agents" / "SKILL.md")

        # Empty PATH guarantees neither `cargo` nor `bun` is discoverable.
        clean_env = {k: v for k, v in os.environ.items() if k != "PATH"}
        clean_env["PATH"] = ""

        res = subprocess.run(
            [
                sys.executable,
                str(bundle_root / "scripts" / "install.py"),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.bin_dir / BIN_NAME).is_file())
        self.assertTrue((self.app_home / "mods" / "herdr-veil" / "main.js").is_file())
        self.assertTrue((self.app_home / "mods" / "herdr-veil" / "mod.json").is_file())
        self.assertTrue((self.app_home / "mods" / "herdr-veil" / "custom_skins.js").is_file())
        self.assertTrue((self.app_home / "mods" / "herdr-veil" / "icons" / "lock.svg").is_file())

        un_res = subprocess.run(
            [
                sys.executable,
                str(bundle_root / "scripts" / "uninstall.py"),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(un_res.returncode, 0, un_res.stderr)
        self.assertFalse((self.bin_dir / BIN_NAME).exists())
        self.assertFalse((self.app_home / "mods" / "herdr-veil").exists())

    def test_detect_release_asset_mappings_and_rejection(self) -> None:
        mod = _load_install_module()
        self.assertEqual(mod.detect_release_asset("Darwin", "arm64"), "herdr-veil-macos-aarch64.tar.gz")
        self.assertEqual(mod.detect_release_asset("Darwin", "x86_64"), "herdr-veil-macos-x86_64.tar.gz")
        self.assertEqual(mod.detect_release_asset("Linux", "x86_64"), "herdr-veil-linux-x86_64.tar.gz")
        self.assertEqual(mod.detect_release_asset("Linux", "aarch64"), "herdr-veil-linux-aarch64.tar.gz")
        self.assertEqual(mod.detect_release_asset("Windows", "AMD64"), "herdr-veil-windows-x86_64.tar.gz")
        with self.assertRaises(SystemExit):
            mod.detect_release_asset("FreeBSD", "riscv64")

    def test_sha256_parse_verify_and_tamper_detection(self) -> None:
        mod = _load_install_module()
        sample = self.root / "sample.tar.gz"
        sample.write_bytes(b"herdr-veil-release-payload")
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()

        parsed = mod.parse_sha256sums(f"{digest}  herdr-veil-linux-x86_64.tar.gz\n# comment\n")
        self.assertEqual(parsed["herdr-veil-linux-x86_64.tar.gz"], digest)
        mod.verify_sha256(sample, digest.upper())

        with self.assertRaises(SystemExit):
            mod.verify_sha256(sample, "0" * 64)

        with self.assertRaises(SystemExit):
            mod.parse_sha256sums("not-a-digest  bad.tar.gz\n")

    def test_safe_extract_tar_gz_normal_and_traversal_rejection(self) -> None:
        mod = _load_install_module()

        good_tar = self.root / "good.tar.gz"
        with tarfile.open(good_tar, "w:gz") as tf:
            info = tarfile.TarInfo("herdr-veil/mod.json")
            data = b'{"name":"herdr-veil"}'
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        extract_ok = self.root / "extract-ok"
        extract_ok.mkdir()
        out_root = mod.safe_extract_tar_gz(good_tar, extract_ok)
        self.assertEqual(out_root, (extract_ok / "herdr-veil").resolve())
        self.assertTrue((out_root / "mod.json").is_file())

        bad_tar = self.root / "bad-traversal.tar.gz"
        with tarfile.open(bad_tar, "w:gz") as tf:
            info = tarfile.TarInfo("../evil.txt")
            data = b"pwned"
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        extract_bad = self.root / "extract-bad"
        extract_bad.mkdir()
        with self.assertRaises(SystemExit):
            mod.safe_extract_tar_gz(bad_tar, extract_bad)
        self.assertFalse((self.root / "evil.txt").exists())

        link_tar = self.root / "bad-symlink.tar.gz"
        with tarfile.open(link_tar, "w:gz") as tf:
            info = tarfile.TarInfo("herdr-veil/link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tf.addfile(info)
        extract_link = self.root / "extract-link"
        extract_link.mkdir()
        with self.assertRaises(SystemExit):
            mod.safe_extract_tar_gz(link_tar, extract_link)

    def test_atomic_binary_replace_swaps_inode(self) -> None:
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        dest_bin = self.bin_dir / BIN_NAME
        dest_bin.write_text("#!/bin/sh\necho old\n", encoding="utf-8")
        old_ino = dest_bin.stat().st_ino

        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--agent-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        new_ino = dest_bin.stat().st_ino
        if not IS_WINDOWS:
            self.assertNotEqual(old_ino, new_ino)
        self.assertIn("fake-herdr-veil", dest_bin.read_text(encoding="utf-8"))

    def test_package_release_produces_deterministic_archive(self) -> None:
        pkg_py = REPO_ROOT / "scripts" / "package_release.py"
        out1 = self.root / "pkg1.tar.gz"
        out2 = self.root / "pkg2.tar.gz"
        for out_file in (out1, out2):
            res = subprocess.run(
                [
                    sys.executable,
                    str(pkg_py),
                    "--target",
                    "aarch64-apple-darwin",
                    "--binary",
                    str(self.fake_bin),
                    "--out",
                    str(out_file),
                    "--source-date-epoch",
                    "1704067200",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

        h1 = hashlib.sha256(out1.read_bytes()).hexdigest()
        h2 = hashlib.sha256(out2.read_bytes()).hexdigest()
        self.assertEqual(h1, h2)

        with tarfile.open(out1, "r:gz") as tf:
            names = tf.getnames()
            self.assertIn("herdr-veil/mods/herdr-veil/main.js", names)
            self.assertIn("herdr-veil/scripts/install.py", names)
            self.assertIn("herdr-veil/agents/SKILL.md", names)
            for icon_name in (
                "alert-triangle.svg",
                "eye-off.svg",
                "eye.svg",
                "key.svg",
                "lock.svg",
                "server.svg",
                "shield-check.svg",
                "x.svg",
                "LICENSE",
            ):
                self.assertIn(f"herdr-veil/mods/herdr-veil/icons/{icon_name}", names)
            for member in tf.getmembers():
                self.assertEqual(member.mtime, 1704067200)
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)

        # Missing icons directory must cause package_release.py to fail loudly.
        no_icons_ui = self.root / "missing-icons-ui"
        no_icons_ui.mkdir()
        for fname in ("main.js", "mod.json"):
            shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / fname, no_icons_ui / fname)
        bad_pkg = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "package_release.py"),
                "--target",
                "x86_64-unknown-linux-gnu",
                "--binary",
                str(self.fake_bin),
                "--ui-dir",
                str(no_icons_ui),
                "--out",
                str(self.root / "bad.tar.gz"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_pkg.returncode, 0)
        self.assertIn("Required UI icons missing", bad_pkg.stderr)

        # Partial icons directory (only 1 SVG + LICENSE) must also be rejected by package_release.py.
        partial_ui = self.root / "partial-icons-ui"
        (partial_ui / "icons").mkdir(parents=True)
        for fname in ("main.js", "mod.json"):
            shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / fname, partial_ui / fname)
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "icons" / "shield-check.svg", partial_ui / "icons" / "shield-check.svg")
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "icons" / "LICENSE", partial_ui / "icons" / "LICENSE")
        partial_pkg = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "package_release.py"),
                "--target",
                "x86_64-unknown-linux-gnu",
                "--binary",
                str(self.fake_bin),
                "--ui-dir",
                str(partial_ui),
                "--out",
                str(self.root / "partial.tar.gz"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(partial_pkg.returncode, 0)
        self.assertIn("Required UI icons missing", partial_pkg.stderr)

    def test_custom_icons_preserved_legacy_v011_bundle_and_atomic_icon_preflight(self) -> None:
        # 1. Legacy v0.1.1 bundle (no icons/ directory and main.js without icons/ refs) must still install.
        legacy_bundle = self.root / "legacy-bundle"
        (legacy_bundle / "mods" / "herdr-veil").mkdir(parents=True)
        (legacy_bundle / "scripts").mkdir(parents=True)
        (legacy_bundle / "agents").mkdir(parents=True)
        shutil.copy2(self.fake_bin, legacy_bundle / BIN_NAME)
        (legacy_bundle / "mods" / "herdr-veil" / "main.js").write_text("// v0.1.1 mod\n", encoding="utf-8")
        (legacy_bundle / "mods" / "herdr-veil" / "mod.json").write_text('{"name":"herdr-veil"}\n', encoding="utf-8")
        shutil.copy2(INSTALL_PY, legacy_bundle / "scripts" / "install.py")
        shutil.copy2(REPO_ROOT / "agents" / "SKILL.md", legacy_bundle / "agents" / "SKILL.md")

        legacy_res = subprocess.run(
            [
                sys.executable,
                str(legacy_bundle / "scripts" / "install.py"),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(legacy_res.returncode, 0, legacy_res.stderr)

        # 2. Upgrading v0.1.1 when user created unowned `icons/x.svg` must abort BEFORE overwriting anything.
        sentinel_bin = self.bin_dir / BIN_NAME
        sentinel_bin.write_text("#!/bin/sh\necho keep-intact\n", encoding="utf-8")
        unowned_icon = self.app_home / "mods" / "herdr-veil" / "icons" / "x.svg"
        unowned_icon.parent.mkdir(parents=True, exist_ok=True)
        unowned_icon.write_text("<svg>user-custom</svg>", encoding="utf-8")
        collision_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(collision_res.returncode, 0)
        self.assertIn("Refusing to overwrite unowned file", collision_res.stderr)
        self.assertEqual(unowned_icon.read_text(encoding="utf-8"), "<svg>user-custom</svg>")
        self.assertIn("keep-intact", sentinel_bin.read_text(encoding="utf-8"))
        unowned_icon.unlink()

        # 3. Partial bundle (only 1 SVG + LICENSE) fails BEFORE overwriting installed binary.
        partial_bundle = self.root / "partial-bundle"
        (partial_bundle / "mods" / "herdr-veil" / "icons").mkdir(parents=True)
        (partial_bundle / "scripts").mkdir(parents=True)
        shutil.copy2(self.fake_bin, partial_bundle / BIN_NAME)
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "main.js", partial_bundle / "mods" / "herdr-veil" / "main.js")
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "mod.json", partial_bundle / "mods" / "herdr-veil" / "mod.json")
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "icons" / "shield-check.svg", partial_bundle / "mods" / "herdr-veil" / "icons" / "shield-check.svg")
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "icons" / "LICENSE", partial_bundle / "mods" / "herdr-veil" / "icons" / "LICENSE")
        shutil.copy2(INSTALL_PY, partial_bundle / "scripts" / "install.py")
        # Even if `x.svg` exists as a directory, preflight must fail before touching binary.
        dir_icon_bundle = self.root / "dir-icon-bundle"
        shutil.copytree(REPO_ROOT / "mods" / "herdr-veil", dir_icon_bundle / "mods" / "herdr-veil")
        (dir_icon_bundle / "scripts").mkdir(parents=True)
        shutil.copy2(self.fake_bin, dir_icon_bundle / BIN_NAME)
        shutil.copy2(INSTALL_PY, dir_icon_bundle / "scripts" / "install.py")
        (dir_icon_bundle / "mods" / "herdr-veil" / "icons" / "x.svg").unlink()
        (dir_icon_bundle / "mods" / "herdr-veil" / "icons" / "x.svg").mkdir()
        dir_icon_res = subprocess.run(
            [
                sys.executable,
                str(dir_icon_bundle / "scripts" / "install.py"),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(dir_icon_res.returncode, 0)
        self.assertIn("Missing mod icons or license", dir_icon_res.stderr)
        self.assertIn("keep-intact", sentinel_bin.read_text(encoding="utf-8"))

        partial_res = subprocess.run(
            [
                sys.executable,
                str(partial_bundle / "scripts" / "install.py"),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(partial_res.returncode, 0)
        self.assertIn("Missing mod icons or license", partial_res.stderr)
        self.assertIn("keep-intact", sentinel_bin.read_text(encoding="utf-8"))

        # 4. Current bundle completely missing icons/ also fails BEFORE overwriting installed binary.
        broken_bundle = self.root / "broken-bundle"
        (broken_bundle / "mods" / "herdr-veil").mkdir(parents=True)
        (broken_bundle / "scripts").mkdir(parents=True)
        shutil.copy2(self.fake_bin, broken_bundle / BIN_NAME)
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "main.js", broken_bundle / "mods" / "herdr-veil" / "main.js")
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "mod.json", broken_bundle / "mods" / "herdr-veil" / "mod.json")
        shutil.copy2(INSTALL_PY, broken_bundle / "scripts" / "install.py")
        broken_res = subprocess.run(
            [
                sys.executable,
                str(broken_bundle / "scripts" / "install.py"),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(broken_res.returncode, 0)
        self.assertIn("Missing mod icons or license", broken_res.stderr)
        self.assertIn("keep-intact", sentinel_bin.read_text(encoding="utf-8"))

        # 3. Full install + user-added custom SVG must be preserved across upgrade and manifestless uninstall.
        ok_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        custom_svg = self.app_home / "mods" / "herdr-veil" / "icons" / "user-custom.svg"
        custom_svg.write_text("<svg/>", encoding="utf-8")
        self.assertTrue((self.app_home / "mods" / "herdr-veil" / "icons" / "LICENSE").is_file())

        upgrade_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(upgrade_res.returncode, 0, upgrade_res.stderr)
        self.assertTrue(custom_svg.is_file())

        # Full -> --agent-only -> Full transition must preserve UI asset ownership across mode switches.
        agent_switch_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--agent-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(agent_switch_res.returncode, 0, agent_switch_res.stderr)
        full_again_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(full_again_res.returncode, 0, full_again_res.stderr)
        self.assertTrue(custom_svg.is_file())

        (self.bin_dir / ".herdr-veil-install.json").unlink()
        un_res = subprocess.run(
            [
                sys.executable,
                str(UNINSTALL_PY),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(un_res.returncode, 0, un_res.stderr)
        self.assertTrue(custom_svg.is_file())
        self.assertFalse((self.app_home / "mods" / "herdr-veil" / "icons" / "shield-check.svg").exists())

    def test_relative_app_home_upgrade_and_failed_herdr_check_rollback(self) -> None:
        # 1. Installing with relative --app-home from dir A and upgrading with absolute path from dir B must succeed.
        dir_a = self.root / "dir-a"
        dir_b = self.root / "dir-b"
        dir_a.mkdir()
        dir_b.mkdir()
        rel_bin_dir = self.root / "rel-bin"
        rel_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(rel_bin_dir),
                "--app-home",
                "rel-app",
                "--yes",
            ],
            cwd=str(dir_a),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rel_res.returncode, 0, rel_res.stderr)
        abs_app_home = (dir_a / "rel-app").resolve()
        manifest_data = json.loads((rel_bin_dir / ".herdr-veil-install.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest_data["mod_dir"], str(abs_app_home / "mods" / "herdr-veil"))

        rel_up = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(rel_bin_dir),
                "--app-home",
                str(abs_app_home),
                "--yes",
            ],
            cwd=str(dir_b),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rel_up.returncode, 0, rel_up.stderr)

        # 2. Failed `herdr-app check` on first install must roll back new UI files so retry succeeds cleanly.
        rb_bin = self.root / "rb-bin"
        rb_app = self.root / "rb-app"
        stub_dir = self.root / "stub-bin"
        stub_dir.mkdir()
        stub_name = "herdr-app.cmd" if IS_WINDOWS else "herdr-app"
        herdr_stub = stub_dir / stub_name
        herdr_stub.write_text("@echo off\r\nexit /b 1\r\n" if IS_WINDOWS else "#!/bin/sh\nexit 1\n", encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(herdr_stub, stat.S_IRWXU)
        env_with_stub = {**os.environ, "PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
        fail_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(rb_bin),
                "--app-home",
                str(rb_app),
                "--yes",
            ],
            env=env_with_stub,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertFalse((rb_app / "mods" / "herdr-veil" / "icons" / "x.svg").exists())

        herdr_stub.write_text("@echo off\r\nexit /b 0\r\n" if IS_WINDOWS else "#!/bin/sh\nexit 0\n", encoding="utf-8")
        retry_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(rb_bin),
                "--app-home",
                str(rb_app),
                "--yes",
            ],
            env=env_with_stub,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(retry_res.returncode, 0, retry_res.stderr)
        self.assertTrue((rb_app / "mods" / "herdr-veil" / "icons" / "x.svg").is_file())

    def test_legacy_relative_manifest_does_not_authorize_other_profile_icons(self) -> None:
        profile_b = self.root / "profile-b"
        b_app = profile_b / "app"
        b_icons = b_app / "mods" / "herdr-veil" / "icons"
        b_icons.mkdir(parents=True, exist_ok=True)
        unowned_svg = b_icons / "x.svg"
        unowned_svg.write_text("<svg>user-custom</svg>", encoding="utf-8")

        self.bin_dir.mkdir(parents=True, exist_ok=True)
        (self.bin_dir / ".herdr-veil-install.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "mode": "full",
                    "bin_dir": str(self.bin_dir),
                    "binary": str(self.bin_dir / BIN_NAME),
                    "askpass_alias": str(self.bin_dir / ASKPASS_NAME),
                    "mod_dir": "app/mods/herdr-veil",
                    "mod_files": ["app/mods/herdr-veil/icons/x.svg"],
                    "service_installed": False,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(b_app),
                "--yes",
            ],
            cwd=str(profile_b),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Refusing to overwrite unowned file", res.stderr + res.stdout)
        self.assertEqual(unowned_svg.read_text(encoding="utf-8"), "<svg>user-custom</svg>")

    def test_failed_herdr_check_preserves_existing_v011_upgrade(self) -> None:
        up_bin = self.root / "up-bin"
        up_app = self.root / "up-app"
        up_bin.mkdir(parents=True, exist_ok=True)
        up_mod = up_app / "mods" / "herdr-veil"
        up_mod.mkdir(parents=True, exist_ok=True)
        (up_bin / BIN_NAME).write_text("old-v011-bin", encoding="utf-8")
        (up_mod / "main.js").write_text("// v0.1.1", encoding="utf-8")
        (up_mod / "custom_skins.js").write_text("import './skin-helper.js';\nexport const customSkins = {};\n", encoding="utf-8")
        (up_mod / "skin-helper.js").write_text("export const helper = true;\n", encoding="utf-8")

        stub_dir = self.root / "up-stub-bin"
        stub_dir.mkdir()
        herdr_stub = stub_dir / ("herdr-app.cmd" if IS_WINDOWS else "herdr-app")
        herdr_stub.write_text("@echo off\r\nexit /b 1\r\n" if IS_WINDOWS else "#!/bin/sh\nexit 1\n", encoding="utf-8")
        if not IS_WINDOWS:
            os.chmod(herdr_stub, stat.S_IRWXU)
        env_with_stub = {**os.environ, "PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"}

        fail_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(up_bin),
                "--app-home",
                str(up_app),
                "--yes",
            ],
            env=env_with_stub,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertEqual((up_bin / BIN_NAME).read_text(encoding="utf-8"), "old-v011-bin")
        self.assertEqual((up_mod / "main.js").read_text(encoding="utf-8"), "// v0.1.1")
        self.assertFalse((up_mod / "icons").exists())

        (up_mod / "icons" / "helpers").mkdir(parents=True, exist_ok=True)
        (up_mod / "icons" / "helpers" / "theme.js").write_text("export const t = 1;\n", encoding="utf-8")

        herdr_stub.write_text(
            "@echo off\r\nif not exist \"%~2\\skin-helper.js\" exit /b 2\r\nif not exist \"%~2\\custom_skins.js\" exit /b 3\r\nif not exist \"%~2\\icons\\helpers\\theme.js\" exit /b 4\r\nexit /b 0\r\n"
            if IS_WINDOWS
            else "#!/bin/sh\n[ -f \"$2/skin-helper.js\" ] && [ -f \"$2/custom_skins.js\" ] && [ -f \"$2/icons/helpers/theme.js\" ]\n",
            encoding="utf-8",
        )
        ok_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(up_bin),
                "--app-home",
                str(up_app),
                "--yes",
            ],
            env=env_with_stub,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        self.assertTrue((up_mod / "icons" / "x.svg").is_file())
        self.assertTrue((up_mod / "icons" / "helpers" / "theme.js").is_file())
        self.assertTrue((up_mod / "skin-helper.js").is_file())
        self.assertNotEqual((up_mod / "main.js").read_text(encoding="utf-8"), "// v0.1.1")

    @unittest.skipIf(IS_WINDOWS, "POSIX shell stub used for service subcommand test")
    def test_start_service_failure_writes_manifest_before_service_install(self) -> None:
        svc_ok_flag = self.root / "svc-ok"
        svc_bin = self.root / f"svc-{BIN_NAME}"
        svc_bin.write_text(
            f"#!/bin/sh\nif [ \"$1\" = \"service\" ] && [ ! -f \"{svc_ok_flag}\" ]; then\n  exit 1\nfi\nexit 0\n",
            encoding="utf-8",
        )
        os.chmod(svc_bin, stat.S_IRWXU)

        t_bin = self.root / "svc-bin"
        t_app = self.root / "svc-app"
        fail_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(svc_bin),
                "--bin-dir",
                str(t_bin),
                "--app-home",
                str(t_app),
                "--start-service",
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(fail_res.returncode, 0)
        manifest_path = t_bin / ".herdr-veil-install.json"
        self.assertTrue(manifest_path.is_file())
        manifest_before = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertFalse(manifest_before["service_installed"])
        self.assertIn(
            str(t_app.resolve() / "mods" / "herdr-veil" / "icons" / "x.svg"),
            manifest_before["mod_files"],
        )

        svc_ok_flag.write_text("ok", encoding="utf-8")
        retry_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(svc_bin),
                "--bin-dir",
                str(t_bin),
                "--app-home",
                str(t_app),
                "--start-service",
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(retry_res.returncode, 0, retry_res.stderr)
        manifest_after = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertTrue(manifest_after["service_installed"])

        # Re-running --start-service when previously installed must preserve service_installed=True if service install fails.
        svc_ok_flag.unlink()
        upgrade_fail_res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(svc_bin),
                "--bin-dir",
                str(t_bin),
                "--app-home",
                str(t_app),
                "--start-service",
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(upgrade_fail_res.returncode, 0)
        manifest_upgrade_fail = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertTrue(manifest_upgrade_fail["service_installed"])

    def test_uninstall_fallback_without_manifest_removes_icons_dir(self) -> None:
        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        (self.bin_dir / ".herdr-veil-install.json").unlink()
        un_res = subprocess.run(
            [
                sys.executable,
                str(UNINSTALL_PY),
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(un_res.returncode, 0, un_res.stderr)
        self.assertFalse((self.app_home / "mods" / "herdr-veil").exists())

    def test_release_attestation_flags_dry_run_and_required_failure(self) -> None:
        dry_req = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--release",
                "--require-attestation",
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry_req.returncode, 0, dry_req.stderr)
        self.assertIn("gh attestation verify", dry_req.stdout)
        self.assertIn("https://github.com/isac322/herdr-veil/releases/latest/download/SKILL.md", dry_req.stdout)
        self.assertNotIn("raw.githubusercontent.com", dry_req.stdout)

        dry_tag = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--release",
                "v0.1.0",
                "--bin-dir",
                str(self.bin_dir),
                "--app-home",
                str(self.app_home),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry_tag.returncode, 0, dry_tag.stderr)
        self.assertIn("https://github.com/isac322/herdr-veil/releases/download/v0.1.0/SKILL.md", dry_tag.stdout)
        self.assertNotIn("raw.githubusercontent.com", dry_tag.stdout)

        mod = _load_install_module()
        sample = self.root / "att.tar.gz"
        sample.write_bytes(b"payload")
        old_path = os.environ.get("PATH", "")
        try:
            os.environ["PATH"] = ""
            with self.assertRaises(SystemExit):
                mod.verify_gh_attestation(
                    sample,
                    "isac322/herdr-veil",
                    require_attestation=True,
                    skip_attestation=False,
                )
            mod.verify_gh_attestation(
                sample,
                "isac322/herdr-veil",
                require_attestation=False,
                skip_attestation=True,
            )
        finally:
            os.environ["PATH"] = old_path

    def test_staged_snapshot_isolates_live_copy_from_source_mutation_during_check(self) -> None:
        repo_copy = self.root / "repo-copy"
        (repo_copy / "scripts").mkdir(parents=True)
        shutil.copy2(INSTALL_PY, repo_copy / "scripts" / "install.py")
        shutil.copytree(REPO_ROOT / "mods" / "herdr-veil", repo_copy / "mods" / "herdr-veil")
        src_main = repo_copy / "mods" / "herdr-veil" / "main.js"
        original_main = src_main.read_text(encoding="utf-8")

        stub_dir = self.root / "toctou-stub"
        stub_dir.mkdir()
        mutator_py = self.root / "mutate_src.py"
        mutator_py.write_text(
            f"from pathlib import Path\nPath({str(src_main)!r}).write_text('// mutated-during-check\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        herdr_stub = stub_dir / ("herdr-app.cmd" if IS_WINDOWS else "herdr-app")
        herdr_stub.write_text(
            f"@echo off\r\n\"{sys.executable}\" \"{mutator_py}\"\r\nexit /b 0\r\n"
            if IS_WINDOWS
            else f"#!/bin/sh\n\"{sys.executable}\" \"{mutator_py}\"\nexit 0\n",
            encoding="utf-8",
        )
        if not IS_WINDOWS:
            os.chmod(herdr_stub, stat.S_IRWXU)
        env_with_stub = {**os.environ, "PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"}

        t_bin = self.root / "toctou-bin"
        t_app = self.root / "toctou-app"
        res = subprocess.run(
            [
                sys.executable,
                str(repo_copy / "scripts" / "install.py"),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(t_bin),
                "--app-home",
                str(t_app),
                "--yes",
            ],
            env=env_with_stub,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(src_main.read_text(encoding="utf-8"), "// mutated-during-check\n")
        self.assertEqual((t_app / "mods" / "herdr-veil" / "main.js").read_text(encoding="utf-8"), original_main)

    def test_partial_icon_copy_enospc_rolls_back_created_files_and_retries_cleanly(self) -> None:
        mod = _load_install_module()
        e_bin = self.root / "enospc-bin"
        e_app = self.root / "enospc-app"
        e_mod = e_app.resolve() / "mods" / "herdr-veil"
        e_icons = e_mod / "icons"
        e_mod.mkdir(parents=True, exist_ok=True)
        custom_note = e_mod / "custom-note.txt"
        custom_note.write_text("keep-me\n", encoding="utf-8")

        real_copy2 = shutil.copy2
        live_icon_copies = 0

        def flaky_copy2(src, dst, *args, **kwargs):
            nonlocal live_icon_copies
            dst_path = Path(dst)
            if dst_path.parent.resolve() == e_icons.resolve():
                live_icon_copies += 1
                if live_icon_copies == 3:
                    raise OSError(errno.ENOSPC, "No space left on device")
            return real_copy2(src, dst, *args, **kwargs)

        mod.shutil.copy2 = flaky_copy2
        try:
            with self.assertRaises(OSError):
                mod.main(
                    [
                        "--ui-only",
                        "--prebuilt-bin",
                        str(self.fake_bin),
                        "--bin-dir",
                        str(e_bin),
                        "--app-home",
                        str(e_app),
                        "--yes",
                    ]
                )
        finally:
            mod.shutil.copy2 = real_copy2

        self.assertTrue(custom_note.is_file())
        self.assertFalse(e_icons.exists())
        self.assertFalse((e_bin / ".herdr-veil-install.json").exists())

        retry_rc = mod.main(
            [
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(e_bin),
                "--app-home",
                str(e_app),
                "--yes",
            ]
        )
        self.assertEqual(retry_rc, 0)
        self.assertTrue((e_icons / "x.svg").is_file())
        self.assertTrue((e_bin / ".herdr-veil-install.json").is_file())

    def test_upgrade_enospc_restores_overwritten_main_js_and_mod_json(self) -> None:
        mod = _load_install_module()
        up_bin = self.root / "up-enospc-bin"
        up_app = self.root / "up-enospc-app"
        up_mod = up_app.resolve() / "mods" / "herdr-veil"
        up_icons = up_mod / "icons"
        up_mod.mkdir(parents=True, exist_ok=True)
        (up_mod / "main.js").write_text("// v0.1.1-dialog\n", encoding="utf-8")
        (up_mod / "mod.json").write_text('{"id":"herdr-veil","old":true}\n', encoding="utf-8")

        real_copy2 = shutil.copy2
        live_icon_copies = 0

        def flaky_upgrade_copy2(src, dst, *args, **kwargs):
            nonlocal live_icon_copies
            dst_path = Path(dst)
            if dst_path.parent.resolve() == up_icons.resolve():
                live_icon_copies += 1
                if live_icon_copies == 3:
                    raise OSError(errno.ENOSPC, "No space left on device")
            return real_copy2(src, dst, *args, **kwargs)

        mod.shutil.copy2 = flaky_upgrade_copy2
        try:
            with self.assertRaises(OSError):
                mod.main(
                    [
                        "--ui-only",
                        "--prebuilt-bin",
                        str(self.fake_bin),
                        "--bin-dir",
                        str(up_bin),
                        "--app-home",
                        str(up_app),
                        "--yes",
                    ]
                )
        finally:
            mod.shutil.copy2 = real_copy2

        self.assertFalse(up_icons.exists())
        self.assertEqual((up_mod / "main.js").read_text(encoding="utf-8"), "// v0.1.1-dialog\n")
        self.assertEqual((up_mod / "mod.json").read_text(encoding="utf-8"), '{"id":"herdr-veil","old":true}\n')

        retry_rc = mod.main(
            [
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(up_bin),
                "--app-home",
                str(up_app),
                "--yes",
            ]
        )
        self.assertEqual(retry_rc, 0)
        self.assertTrue((up_icons / "x.svg").is_file())
        self.assertNotEqual((up_mod / "main.js").read_text(encoding="utf-8"), "// v0.1.1-dialog\n")

    def test_manifest_atomic_write_preserves_previous_manifest_on_enospc(self) -> None:
        mod = _load_install_module()
        m_bin = self.root / "man-enospc-bin"
        m_app = self.root / "man-enospc-app"
        self.assertEqual(
            mod.main(
                [
                    "--ui-only",
                    "--prebuilt-bin",
                    str(self.fake_bin),
                    "--bin-dir",
                    str(m_bin),
                    "--app-home",
                    str(m_app),
                    "--yes",
                ]
            ),
            0,
        )
        manifest_path = m_bin / ".herdr-veil-install.json"
        original_manifest_text = manifest_path.read_text(encoding="utf-8")

        real_atomic_write = mod.atomic_write_text

        def flaky_atomic_write(dest, content):
            raise OSError(errno.ENOSPC, "No space left on device")

        mod.atomic_write_text = flaky_atomic_write
        try:
            with self.assertRaises(OSError):
                mod.main(
                    [
                        "--ui-only",
                        "--prebuilt-bin",
                        str(self.fake_bin),
                        "--bin-dir",
                        str(m_bin),
                        "--app-home",
                        str(m_app),
                        "--yes",
                    ]
                )
        finally:
            mod.atomic_write_text = real_atomic_write

        self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_manifest_text)
        parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertIn(str(m_app.resolve() / "mods" / "herdr-veil" / "icons" / "x.svg"), parsed["mod_files"])

        self.assertEqual(
            mod.main(
                [
                    "--ui-only",
                    "--prebuilt-bin",
                    str(self.fake_bin),
                    "--bin-dir",
                    str(m_bin),
                    "--app-home",
                    str(m_app),
                    "--yes",
                ]
            ),
            0,
        )

    @unittest.skipIf(IS_WINDOWS, "POSIX symlink fixture")
    def test_staged_check_preserves_internal_symlinks(self) -> None:
        s_bin = self.root / "sym-bin"
        s_app = self.root / "sym-app"
        s_mod = s_app / "mods" / "herdr-veil"
        (s_mod / "modules").mkdir(parents=True, exist_ok=True)
        (s_mod / "aliases").mkdir(parents=True, exist_ok=True)
        (s_mod / "modules" / "theme.js").write_text("export const color = '#22c55e';\n", encoding="utf-8")
        (s_mod / "modules" / "bridge.js").write_text("import { color } from './theme.js';\nexport default color;\n", encoding="utf-8")
        os.symlink("../modules/bridge.js", s_mod / "aliases" / "bridge.js")
        os.symlink("../../../mods/herdr-veil/modules/bridge.js", s_mod / "aliases" / "reenter.js")

        stub_dir = self.root / "sym-stub-bin"
        stub_dir.mkdir()
        checker_py = self.root / "check_symlink.py"
        checker_py.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "root = Path(sys.argv[2])\n"
            "for name in ('bridge.js', 'reenter.js'):\n"
            "    alias = root / 'aliases' / name\n"
            "    if not alias.is_symlink():\n"
            "        sys.exit(2)\n"
            "    resolved = alias.resolve(strict=True)\n"
            "    if resolved != (root / 'modules' / 'bridge.js').resolve():\n"
            "        sys.exit(3)\n"
            "    if not (resolved.parent / 'theme.js').is_file():\n"
            "        sys.exit(4)\n",
            encoding="utf-8",
        )
        herdr_stub = stub_dir / "herdr-app"
        herdr_stub.write_text(
            f"#!/bin/sh\n\"{sys.executable}\" \"{checker_py}\" \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(herdr_stub, stat.S_IRWXU)
        env_with_stub = {**os.environ, "PATH": f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"}

        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--ui-only",
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(s_bin),
                "--app-home",
                str(s_app),
                "--yes",
            ],
            env=env_with_stub,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((s_mod / "aliases" / "bridge.js").is_symlink())
        self.assertTrue((s_mod / "aliases" / "reenter.js").is_symlink())

    @unittest.skipIf(IS_WINDOWS, "POSIX symlink fixture")
    def test_symlink_main_js_upgrade_enospc_restores_symlink(self) -> None:
        mod = _load_install_module()
        sl_bin = self.root / "sl-bin"
        sl_app = self.root / "sl-app"
        sl_mod = sl_app.resolve() / "mods" / "herdr-veil"
        sl_icons = sl_mod / "icons"
        sl_mod.mkdir(parents=True, exist_ok=True)
        external_main = self.root / "v011-main.js"
        external_main.write_text("// symlinked-v011\n", encoding="utf-8")
        os.symlink(str(external_main), sl_mod / "main.js")

        real_copy2 = shutil.copy2
        live_icon_copies = 0

        def flaky_sym_copy2(src, dst, *args, **kwargs):
            nonlocal live_icon_copies
            dst_path = Path(dst)
            if dst_path.parent.resolve() == sl_icons.resolve():
                live_icon_copies += 1
                if live_icon_copies == 3:
                    raise OSError(errno.ENOSPC, "No space left on device")
            return real_copy2(src, dst, *args, **kwargs)

        mod.shutil.copy2 = flaky_sym_copy2
        try:
            with self.assertRaises(OSError):
                mod.main(
                    [
                        "--ui-only",
                        "--prebuilt-bin",
                        str(self.fake_bin),
                        "--bin-dir",
                        str(sl_bin),
                        "--app-home",
                        str(sl_app),
                        "--yes",
                    ]
                )
        finally:
            mod.shutil.copy2 = real_copy2

        self.assertFalse(sl_icons.exists())
        self.assertTrue((sl_mod / "main.js").is_symlink())
        self.assertEqual(os.readlink(sl_mod / "main.js"), str(external_main))

    def test_downgrade_stale_unlink_failure_preserves_manifest_and_restores_icons(self) -> None:
        mod = _load_install_module()
        dg_bin = self.root / "dg-bin"
        dg_app = self.root / "dg-app"
        dg_mod = dg_app.resolve() / "mods" / "herdr-veil"
        dg_icons = dg_mod / "icons"

        self.assertEqual(
            mod.main(
                [
                    "--ui-only",
                    "--prebuilt-bin",
                    str(self.fake_bin),
                    "--bin-dir",
                    str(dg_bin),
                    "--app-home",
                    str(dg_app),
                    "--yes",
                ]
            ),
            0,
        )
        manifest_path = dg_bin / ".herdr-veil-install.json"
        original_manifest_text = manifest_path.read_text(encoding="utf-8")
        original_main = (dg_mod / "main.js").read_text(encoding="utf-8")

        legacy_repo = self.root / "legacy-v011-repo"
        (legacy_repo / "mods" / "herdr-veil").mkdir(parents=True, exist_ok=True)
        (legacy_repo / "mods" / "herdr-veil" / "main.js").write_text("// legacy-downgrade\n", encoding="utf-8")
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "mod.json", legacy_repo / "mods" / "herdr-veil" / "mod.json")

        real_unlink = Path.unlink
        stale_unlinks = 0

        def flaky_unlink(path_self, missing_ok=False):
            nonlocal stale_unlinks
            if path_self.parent.resolve() == dg_icons.resolve():
                stale_unlinks += 1
                if stale_unlinks == 2:
                    raise PermissionError(errno.EACCES, "Permission denied")
            return real_unlink(path_self, missing_ok=missing_ok)

        real_repo_root = mod.repo_root
        mod.repo_root = lambda: legacy_repo
        Path.unlink = flaky_unlink
        try:
            with self.assertRaises(PermissionError):
                mod.main(
                    [
                        "--ui-only",
                        "--prebuilt-bin",
                        str(self.fake_bin),
                        "--bin-dir",
                        str(dg_bin),
                        "--app-home",
                        str(dg_app),
                        "--yes",
                    ]
                )
        finally:
            Path.unlink = real_unlink
            mod.repo_root = real_repo_root

        # Manifest must remain intact, and every previously removed icon + main.js must be restored.
        self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_manifest_text)
        self.assertEqual((dg_mod / "main.js").read_text(encoding="utf-8"), original_main)
        self.assertTrue((dg_icons / "alert-triangle.svg").is_file())
        self.assertTrue((dg_icons / "x.svg").is_file())

        # Upgrading with current bundle succeeds cleanly with ownership still valid.
        self.assertEqual(
            mod.main(
                [
                    "--ui-only",
                    "--prebuilt-bin",
                    str(self.fake_bin),
                    "--bin-dir",
                    str(dg_bin),
                    "--app-home",
                    str(dg_app),
                    "--yes",
                ]
            ),
            0,
        )

    @unittest.skipIf(IS_WINDOWS, "POSIX symlink fixture")
    def test_sigint_after_symlink_main_unlink_restores_symlink(self) -> None:
        mod = _load_install_module()
        sig_bin = self.root / "sig-bin"
        sig_app = self.root / "sig-app"
        sig_mod = sig_app.resolve() / "mods" / "herdr-veil"
        sig_mod.mkdir(parents=True, exist_ok=True)
        external_main = self.root / "sig-v011-main.js"
        external_main.write_text("// symlinked-v011-sigint\n", encoding="utf-8")
        main_link = sig_mod / "main.js"
        os.symlink(str(external_main), main_link)

        real_unlink = Path.unlink
        interrupted = False

        def sigint_after_main_unlink(path_self, missing_ok=False):
            nonlocal interrupted
            real_unlink(path_self, missing_ok=missing_ok)
            if not interrupted and path_self == main_link:
                interrupted = True
                raise KeyboardInterrupt()

        Path.unlink = sigint_after_main_unlink
        try:
            with self.assertRaises(KeyboardInterrupt):
                mod.main(
                    [
                        "--ui-only",
                        "--prebuilt-bin",
                        str(self.fake_bin),
                        "--bin-dir",
                        str(sig_bin),
                        "--app-home",
                        str(sig_app),
                        "--yes",
                    ]
                )
        finally:
            Path.unlink = real_unlink

        self.assertTrue(interrupted)
        self.assertTrue(main_link.is_symlink())
        self.assertEqual(os.readlink(main_link), str(external_main))

    @unittest.skipIf(IS_WINDOWS, "POSIX symlink fixture")
    def test_broken_live_custom_skins_symlink_is_rejected_before_install(self) -> None:
        b_bin = self.root / "broken-skins-bin"
        b_app = self.root / "broken-skins-app"
        b_mod = b_app / "mods" / "herdr-veil"
        b_mod.mkdir(parents=True, exist_ok=True)
        (b_mod / "main.js").write_text("// existing-main\n", encoding="utf-8")
        os.symlink("./does-not-exist.js", b_mod / "custom_skins.js")

        res = subprocess.run(
            [
                sys.executable,
                str(INSTALL_PY),
                "--prebuilt-bin",
                str(self.fake_bin),
                "--bin-dir",
                str(b_bin),
                "--app-home",
                str(b_app),
                "--yes",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Invalid or broken custom_skins.js", res.stderr + res.stdout)
        self.assertEqual((b_mod / "main.js").read_text(encoding="utf-8"), "// existing-main\n")
        self.assertFalse((b_bin / BIN_NAME).exists())

    def test_sigint_after_manifest_replace_restores_previous_manifest_and_ui(self) -> None:
        mod = _load_install_module()
        m_bin = self.root / "post-commit-bin"
        m_app = self.root / "post-commit-app"
        m_mod = m_app.resolve() / "mods" / "herdr-veil"
        m_icons = m_mod / "icons"

        self.assertEqual(
            mod.main(
                [
                    "--ui-only",
                    "--prebuilt-bin",
                    str(self.fake_bin),
                    "--bin-dir",
                    str(m_bin),
                    "--app-home",
                    str(m_app),
                    "--yes",
                ]
            ),
            0,
        )
        manifest_path = m_bin.resolve() / ".herdr-veil-install.json"
        original_manifest_text = manifest_path.read_text(encoding="utf-8")
        original_main = (m_mod / "main.js").read_text(encoding="utf-8")

        legacy_repo = self.root / "post-commit-legacy-repo"
        (legacy_repo / "mods" / "herdr-veil").mkdir(parents=True, exist_ok=True)
        (legacy_repo / "mods" / "herdr-veil" / "main.js").write_text("// legacy-downgrade\n", encoding="utf-8")
        shutil.copy2(REPO_ROOT / "mods" / "herdr-veil" / "mod.json", legacy_repo / "mods" / "herdr-veil" / "mod.json")

        real_replace = os.replace
        real_repo_root = mod.repo_root
        interrupted = False

        def sigint_after_replace(src, dst):
            nonlocal interrupted
            real_replace(src, dst)
            if not interrupted and Path(dst).resolve(strict=False) == manifest_path:
                interrupted = True
                raise KeyboardInterrupt()

        mod.repo_root = lambda: legacy_repo
        mod.os.replace = sigint_after_replace
        try:
            with self.assertRaises(KeyboardInterrupt):
                mod.main(
                    [
                        "--ui-only",
                        "--prebuilt-bin",
                        str(self.fake_bin),
                        "--bin-dir",
                        str(m_bin),
                        "--app-home",
                        str(m_app),
                        "--yes",
                    ]
                )
        finally:
            mod.os.replace = real_replace
            mod.repo_root = real_repo_root

        self.assertTrue(interrupted)
        self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_manifest_text)
        self.assertEqual((m_mod / "main.js").read_text(encoding="utf-8"), original_main)
        self.assertTrue((m_icons / "alert-triangle.svg").is_file())
        self.assertTrue((m_icons / "x.svg").is_file())

        self.assertEqual(
            mod.main(
                [
                    "--ui-only",
                    "--prebuilt-bin",
                    str(self.fake_bin),
                    "--bin-dir",
                    str(m_bin),
                    "--app-home",
                    str(m_app),
                    "--yes",
                ]
            ),
            0,
        )


if __name__ == "__main__":
    unittest.main()
