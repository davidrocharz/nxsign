"""Smoke tests with synthetic IPA metadata and RomFS data."""

import importlib.util
from pathlib import Path
import plistlib
import queue
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock
import zipfile

import nxsign


REPO = Path(__file__).resolve().parents[1]
UI_SCRIPT = REPO / "nxsign-ui.py"
UI_SPEC = importlib.util.spec_from_file_location("nxsign_ui", UI_SCRIPT)
ui = importlib.util.module_from_spec(UI_SPEC)
sys.modules[UI_SPEC.name] = ui
UI_SPEC.loader.exec_module(ui)

TITLE_ID = "0123456789abcdef"
BUNDLE_ID = f"org.nxnative.{TITLE_ID}"
DEVICE = "00000000-0000000000000000"
# Reference identity for this synthetic image from nxnative's romfs_image.py.
IMAGE_IDENTITY = ui.RomFSIdentity(TITLE_ID, 53, 0x084B663B1F530D36)


def write_ipa(path, romfs_marker=None):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps({
            "CFBundleIdentifier": BUNDLE_ID,
            "CFBundleExecutable": "Demo",
            "CFBundleSupportedPlatforms": ["iPhoneOS"],
        }))
        archive.writestr("Payload/Demo.app/Demo", b"fixture executable")
        if romfs_marker is not None:
            archive.writestr("Payload/Demo.app/romfs.id", romfs_marker)


class CommandTests(unittest.TestCase):
    def test_help_without_device_or_gui(self):
        for name in ("nxsign.py", "nxsign-ui.py"):
            with self.subTest(script=name):
                completed = subprocess.run([sys.executable, str(REPO / name), "--help"],
                                           capture_output=True, text=True, check=True)
                self.assertIn("Examples", completed.stdout)
                self.assertIn("README.md", completed.stdout)

    def test_ui_routes_install_only_to_the_cli(self):
        command = ui.signer_command(Path("Demo.ipa"), BUNDLE_ID, "install", DEVICE,
                                    "", "", False, "")
        self.assertIn("--install-only", command)
        self.assertEqual(command[command.index("--device") + 1], DEVICE)
        self.assertEqual(command[command.index("--bundle-id") + 1], BUNDLE_ID)

    def test_afc_updates_do_not_become_log_lines(self):
        events = queue.Queue()
        program = "import sys; sys.stdout.write('Copy started\\n\\r25% (12.0 MB/s) \\r100% (14.0 MB/s) \\n')"
        code, errors = ui.stream_command([sys.executable, "-c", program], events, transfer=True)
        self.assertEqual((code, errors), (0, []))
        records = list(events.queue)
        self.assertEqual([value for kind, value in records if kind == "transfer"],
                         [(25, "12.0"), (100, "14.0")])
        log = "".join(value for kind, value in records if kind == "log")
        self.assertIn("USB transfer averaged 14.0 MiB/s.", log)
        self.assertNotIn("25%", log)


class IpaTests(unittest.TestCase):
    def test_bundle_and_separate_romfs_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            ipa = Path(directory) / "Demo.ipa"
            write_ipa(ipa)
            self.assertEqual(ui.read_ipa_details(ipa), (BUNDLE_ID, None))
            write_ipa(ipa, f"DMROMFSID1 title={TITLE_ID} size=53 index=084b663b1f530d36\n")
            self.assertEqual(ui.read_ipa_details(ipa), (BUNDLE_ID, IMAGE_IDENTITY))

    def test_reject_malformed_romfs_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            ipa = Path(directory) / "Demo.ipa"
            write_ipa(ipa, "DMROMFSID1 size=53 index=invalid\n")
            with self.assertRaisesRegex(ValueError, "RomFS identity is invalid"):
                ui.read_ipa_details(ipa)

    def test_reject_archive_path_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            ipa = Path(directory) / "Demo.ipa"
            with zipfile.ZipFile(ipa, "w") as archive:
                archive.writestr("../fixture", b"fixture")
            with zipfile.ZipFile(ipa) as archive:
                with self.assertRaisesRegex(nxsign.SigningError, "Invalid IPA entry"):
                    nxsign.index_archive(archive)


class RomFSTests(unittest.TestCase):
    def test_image_identity_and_truncation(self):
        index = b"fixture-index"
        image_bytes = struct.pack("<8sQQQ", b"DMROMFS1", 40, len(index), 1) + b"PAYLOAD!" + index
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / "RomFS.img"
            image.write_bytes(image_bytes)
            info, index_hash = ui.image_identity(image)
            self.assertEqual((info.st_size, index_hash), (IMAGE_IDENTITY.size, IMAGE_IDENTITY.index))
            self.assertEqual(ui.nearby_images(image.with_name("Demo.ipa"), IMAGE_IDENTITY), (str(image.resolve()),))
            image.write_bytes(image_bytes[:-1])
            with self.assertRaisesRegex(ValueError, "not a complete nxnative RomFS image"):
                ui.image_identity(image)

    def test_reuse_requires_matching_identity_and_device_metadata(self):
        remote = {"st_size": IMAGE_IDENTITY.size, "st_mtime": 123, "st_birthtime": 456}
        receipt = ui.romfs_receipt(IMAGE_IDENTITY, remote)
        afc = Mock()
        afc.file_info.return_value = remote
        self.assertTrue(ui.can_reuse_romfs(afc, IMAGE_IDENTITY, receipt))
        afc.file_info.return_value = {**remote, "st_mtime": 789}
        self.assertFalse(ui.can_reuse_romfs(afc, IMAGE_IDENTITY, receipt))
        different = ui.RomFSIdentity(TITLE_ID, IMAGE_IDENTITY.size, IMAGE_IDENTITY.index ^ 1)
        self.assertFalse(ui.can_reuse_romfs(afc, different, receipt))

    def test_storage_preflight_uses_byte_count(self):
        afc = Mock()
        afc.free_bytes.return_value = IMAGE_IDENTITY.size - 1
        with self.assertRaisesRegex(nxsign.SigningError, "Staging this RomFS needs"):
            ui.check_romfs_space(afc, IMAGE_IDENTITY.size, queue.Queue())
        afc.free_bytes.return_value = IMAGE_IDENTITY.size
        ui.check_romfs_space(afc, IMAGE_IDENTITY.size, queue.Queue())


if __name__ == "__main__":
    unittest.main()
