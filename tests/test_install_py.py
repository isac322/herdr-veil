import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_PY = REPO_ROOT / "scripts" / "install.py"
UNINSTALL_PY = REPO_ROOT / "scripts" / "uninstall.py"
IS_WINDOWS = os.name == "nt"
BIN_NAME = "herdr-veil.exe" if IS_WINDOWS else "herdr-veil"
ASKPASS_NAME = "herdr-veil-askpass.cmd" if IS_WINDOWS else "herdr-veil-askpass"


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
        self.assertTrue((mod_dir / "custom_skins.d.ts").is_file())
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


if __name__ == "__main__":
    unittest.main()
