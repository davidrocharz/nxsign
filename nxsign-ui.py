#!/usr/bin/env python3
"""Sign, install, and sync nxnative IPAs with a macOS desktop interface."""

import argparse
from contextlib import nullcontext
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import zipfile

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:
    tk = None

try:
    import nxsign
except ModuleNotFoundError as error:
    if error.name != "nxsign":
        raise
    sys.exit("Keep nxsign-ui.py in the same folder as nxsign.py and run it again.")


SETTINGS = Path.home() / "Library/Application Support/nxsign/ui.json"
APP_VERSION = "v1.0.1"
MODES = {"install": "Install over USB", "sign": "Save signed IPA", "both": "Save and install",
         "romfs": "Copy RomFS only"}
BUNDLE_ID = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
UDID = re.compile(r"(?:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})")
AUTO_IDENTITY = "Automatic"
ROMFS_PATH = "/Documents/romfs.img"
ROMFS_STAGE = ROMFS_PATH + ".nxsign-part"
ROMFS_BACKUP = ROMFS_PATH + ".nxsign-backup"
TRANSFER_UPDATE = re.compile(r"^\s*(\d{1,3})%\s*(?:\((\d+(?:\.\d+)?)\s+M(?:i)?B/s\))?\s*$")

WINDOW = "#202326"
PANEL = "#292e32"
INSET = "#171b1e"
LINE = "#566166"
BUTTON_FACE = "#3c464a"
BUTTON_EDGE = "#748287"
TEXT = "#edf2f1"
MUTED = "#b5c0c0"
ACCENT = "#56dfd1"
WARNING = "#ffb98e"
UI_FONT = ("Helvetica Neue", 13)
MONO_FONT = ("Menlo", 11)
STAGES = {"sign": "Sign", "install": "Install", "romfs": "RomFS"}
COMPLETED_STAGES = {"sign": "Signed", "install": "Installed", "romfs": "Synced"}


def read_settings(path):
    try:
        settings = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return settings if isinstance(settings, dict) else {}


def write_settings(path, settings):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            json.dump(settings, file, indent=2)
            file.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


@dataclass(frozen=True)
class RomFSIdentity:
    title: str
    size: int
    index: int


@dataclass(frozen=True)
class RomFSSync:
    identity: RomFSIdentity
    image: Path | None
    device: str
    bundle_id: str
    force: bool
    receipt_directory: Path


@dataclass(frozen=True)
class JobResult:
    code: int
    signer_finished: bool
    romfs: str | None = None


def read_ipa_details(path):
    with zipfile.ZipFile(path) as archive:
        members = nxsign.index_archive(archive)
        app, info = nxsign.app_info(archive, members)
        marker = members.get(app / "romfs.id")
        romfs = None
        if marker:
            with archive.open(marker) as source:
                parts = source.read(512).decode("ascii").split()
            fields = dict(token.split("=", 1) for token in parts[1:] if "=" in token)
            size, index = fields.get("size", ""), fields.get("index", "")
            if (not parts or parts[0] != "DMROMFSID1" or not re.fullmatch(r"[0-9]{1,20}", size)
                    or not re.fullmatch(r"[0-9a-fA-F]{16}", index)):
                raise ValueError("The IPA's RomFS identity is invalid.")
            romfs = RomFSIdentity(fields.get("title", ""), int(size), int(index, 16))
    bundle_id = info.get("CFBundleIdentifier")
    if not isinstance(bundle_id, str) or not bundle_id:
        raise ValueError("The IPA has no bundle identifier.")
    return bundle_id, romfs


def nearby_images(ipa, expected):
    if not expected:
        return ()
    patterns = ["*"]
    if re.fullmatch(r"[0-9a-fA-F]{16}", expected.title):
        patterns.append(f"{expected.title.lower()}_build/extract/*/*")
    candidates = set()
    for pattern in patterns:
        for path in ipa.parent.glob(pattern):
            if path.name.lower() not in {"romfs.img", "romfs.bin"}:
                continue
            try:
                if path.is_file() and path.stat().st_size == expected.size:
                    candidates.add(str(path.resolve()))
            except OSError:
                continue
    return tuple(sorted(candidates))


def image_identity(path):
    # nxnative hashes the header and index as little-endian words, skipping the payload.
    header_type = struct.Struct("<8sQQQ")
    with path.open("rb") as source:
        file_info = os.fstat(source.fileno())
        header = source.read(header_type.size)
        if len(header) != header_type.size:
            raise ValueError("The selected file has an incomplete RomFS header.")
        magic, offset, remaining, count = header_type.unpack(header)
        if (magic != b"DMROMFS1" or offset < header_type.size or count == 0
                or offset + remaining != file_info.st_size):
            raise ValueError("The selected file is not a complete nxnative RomFS image.")
        source.seek(offset)
        hash_value = 0xCBF29CE484222325
        chunk = header
        while chunk:
            for (word,) in struct.iter_unpack("<Q", chunk + b"\0" * (-len(chunk) % 8)):
                hash_value = ((hash_value ^ word) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
            if not remaining:
                break
            length = min(remaining, 1 << 20)
            chunk = source.read(length)
            if len(chunk) != length:
                raise ValueError("The RomFS image changed during validation.")
            remaining -= length
    return file_info, hash_value


def file_revision(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def device_options(data):
    if not isinstance(data, dict):
        raise ValueError("Unexpected Xcode device list format.")
    options = {}
    for device in data.get("result", {}).get("devices", []):
        hardware = device.get("hardwareProperties", {})
        details = device.get("deviceProperties", {})
        connection = device.get("connectionProperties", {})
        properties = device.get("properties", {})
        identifier = (hardware.get("udid") or properties.get("udid") or properties.get("hardwareUDID")
                      or device.get("identifier", ""))
        if not isinstance(identifier, str) or not UDID.fullmatch(identifier):
            continue
        platform = str(hardware.get("platform") or properties.get("platform") or "").lower()
        product = str(hardware.get("productType") or properties.get("productType") or "")
        if (platform and platform not in {"ios", "ipados"}) or (product and not product.startswith(("iPhone", "iPad"))):
            continue
        name = details.get("name") or properties.get("name") or hardware.get("marketingName") or "iOS device"
        transport = str(connection.get("transportType") or properties.get("transportType") or "").lower()
        suffix = " · USB" if transport in {"wired", "usb"} else ""
        options[identifier.lower()] = (f"{name}{suffix} · {identifier}", identifier)
    return options


def discover_devices(events):
    options = {}
    error = ""
    try:
        result = subprocess.run(
            ["/usr/bin/xcrun", "devicectl", "list", "devices", "--timeout", "8", "--json-output", "/dev/stdout"],
            capture_output=True, text=True, timeout=12, check=True,
        )
        options = device_options(json.loads(result.stdout))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        error = "Xcode device discovery failed. You can enter the UDID or refresh."
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            error += "\n" + exc.stderr.strip()
    if executable := shutil.which("idevice_id"):
        try:
            usb = subprocess.check_output([executable, "-l"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            for identifier in usb.splitlines():
                identifier = identifier.strip()
                if UDID.fullmatch(identifier):
                    options.setdefault(identifier.lower(), (f"USB device · {identifier}", identifier))
        except (OSError, subprocess.SubprocessError):
            pass
    events.put(("devices", (dict(sorted(options.values())), error if not options else "")))


def discover_signing(events):
    try:
        identities = nxsign.signing_identities(None)
    except (OSError, nxsign.SigningError):
        identities = {}
    teams = set()
    for directory in nxsign.PROFILE_DIRS:
        for path in (Path.home() / directory).glob("*.mobileprovision"):
            try:
                for team in nxsign.read_profile(path).get("TeamIdentifier", []):
                    if re.fullmatch(r"[A-Z0-9]{10}", team):
                        teams.add(team)
            except (OSError, ValueError, nxsign.SigningError):
                continue
    options = {AUTO_IDENTITY: ""}
    options.update((f"{name} · {fingerprint[:10]}", fingerprint) for fingerprint, name in sorted(identities.items()))
    events.put(("signing_options", (options, sorted(teams))))


def suggested_bundle_id(source, namespace):
    prefix = "org.nxnative."
    if namespace and source.startswith(prefix):
        return f"{namespace.rstrip('.')}.{source[len(prefix):]}"
    return source


def signer_command(ipa, bundle_id, mode, device, team, identity, provision, destination):
    if not BUNDLE_ID.fullmatch(bundle_id):
        raise ValueError("Enter a valid bundle ID, such as com.example.nxnative.01009bf0072d4000.")
    if mode != "sign" and not UDID.fullmatch(device):
        raise ValueError("Enter the device hardware UDID. Find it with xcrun devicectl list devices.")
    if team and not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("The team ID should contain 10 uppercase letters or digits.")
    if provision and not team:
        raise ValueError("Enter your Apple Developer team ID to allow Xcode provisioning.")

    command = [sys.executable, "-u", str(Path(nxsign.__file__).resolve()), str(ipa),
               "--bundle-id", bundle_id]
    if mode != "sign":
        command += ["--device", device]
    if mode == "install":
        command += ["--install-only"]
    elif destination:
        command += ["--output", str(Path(destination).expanduser().absolute())]
    if team:
        command += ["--team", team]
    if identity:
        command += ["--identity", identity]
    if provision:
        command += ["--provision"]
    return command


def stream_command(command, events, stdin=None, transfer=False):
    errors = []
    final_rate = None
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace", bufsize=1, stdin=stdin) as process:
        for line in process.stdout:
            update = TRANSFER_UPDATE.fullmatch(line) if transfer else None
            if update and 0 <= int(update[1]) <= 100:
                # afcclient labels the rate MB/s and calculates it using 1,048,576 bytes per unit.
                percent, rate = int(update[1]), update[2]
                events.put(("transfer", (percent, rate)))
                if percent == 100:
                    final_rate = rate
                continue
            events.put(("log", line))
            if line.lstrip().lower().startswith("error:"):
                errors.append(line.strip())
        code = process.wait()
    if final_rate and not code and not errors:
        events.put(("log", f"USB transfer averaged {final_rate} MiB/s.\n"))
    return code, errors


class AFC:
    def __init__(self, executable, device, bundle_id):
        self.device_command = [executable, "-u", device]
        self.command = self.device_command + ["--container", bundle_id, "--"]

    def call(self, *args, missing_ok=False, device_scope=False):
        command = self.device_command + ["--"] if device_scope else self.command
        result = subprocess.run(command + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, errors="replace", timeout=30)
        output = result.stdout.strip()
        if missing_ok and re.search(r"Failed to get file info .*\(8\)\s*$", output):
            return ""
        if result.returncode or re.search(r"^\s*error:", output, re.IGNORECASE | re.MULTILINE):
            raise nxsign.SigningError(output or f"afcclient {args[0]} failed with exit {result.returncode}.")
        return output

    def file_info(self, path):
        output = self.call("info", path, missing_ok=True)
        if not output:
            return None
        info = {key: afc_number(output, key) for key in ("st_size", "st_mtime", "st_birthtime")}
        if info["st_size"] is None or not re.search(r'"st_ifmt"\s*:\s*"S_IFREG"', output):
            raise nxsign.SigningError(f"Expected a regular file at {path}.")
        return info

    def size(self, path):
        info = self.file_info(path)
        return info["st_size"] if info else None

    def free_bytes(self):
        # Some House Arrest sessions omit volume details. Fall back to the USB AFC volume.
        for device_scope in (False, True):
            try:
                output = self.call("devinfo", device_scope=device_scope)
            except (nxsign.SigningError, OSError, subprocess.SubprocessError):
                continue
            free = afc_number(output, "FSFreeBytes")
            if free is not None:
                return free
        return None

    def put(self, image, destination, events):
        code, errors = stream_command(self.command + ["put", "-f", str(image), destination], events,
                                      stdin=subprocess.DEVNULL, transfer=True)
        if code or errors:
            raise nxsign.SigningError(errors[-1] if errors else f"afcclient put exited with status {code}.")


def afc_number(output, key):
    match = re.search(rf'"{key}"\s*:\s*(?:"([0-9]+)"|([0-9]+))(?=\s*[,}}\n]|$)', output)
    return int(match.group(1) or match.group(2)) if match else None


def romfs_receipt(identity, remote):
    return {"size": identity.size, "index": f"{identity.index:016x}", "remote": remote}


def can_reuse_romfs(afc, identity, receipt):
    stored = receipt.get("remote")
    if not isinstance(stored, dict) or not stored.get("st_mtime") or stored.get("st_size") != identity.size:
        return False
    if receipt != romfs_receipt(identity, stored):
        return False
    return afc.file_info(ROMFS_PATH) == stored


def check_romfs_space(afc, size, events):
    events.put(("log", "Checking device storage…\n"))
    free = afc.free_bytes()
    if free is None:
        events.put(("log", "AFC did not report free space. Continuing with a staged copy.\n"))
        return
    required = size / 2**30
    available = free / 2**30
    if free < size:
        raise nxsign.SigningError(f"The device has {available:.2f} GiB free. Staging this RomFS needs "
                                 f"{required:.2f} GiB ({size:,} bytes). Free up space and retry the copy.")
    events.put(("log", f"Device storage has {available:.2f} GiB available for the {required:.2f} GiB image.\n"))


def copy_romfs(afc, image, validated, events):
    if not re.search(r'"st_ifmt"\s*:\s*"S_IFDIR"', afc.call("info", "/Documents", missing_ok=True)):
        raise nxsign.SigningError("Could not open the installed app's Documents folder over USB.")

    previous = afc.size(ROMFS_PATH)
    backup = afc.size(ROMFS_BACKUP)
    if backup is not None:
        if previous is None:
            afc.call("mv", ROMFS_BACKUP, ROMFS_PATH)
            if afc.size(ROMFS_PATH) != backup:
                raise nxsign.SigningError("Could not restore the existing image from a previous transfer.")
            previous = backup
        else:
            afc.call("rm", ROMFS_BACKUP)
    if afc.size(ROMFS_STAGE) is not None:
        afc.call("rm", ROMFS_STAGE)

    size = validated.st_size
    check_romfs_space(afc, size, events)
    events.put(("log", f"Copying {image.name} over USB ({size / 2**30:.2f} GiB)…\n"))
    events.put(("transfer_started", size))
    afc.put(image, ROMFS_STAGE, events)
    events.put(("transfer_verifying", None))
    events.put(("log", "Verifying device copy…\n"))
    if afc.size(ROMFS_STAGE) != size:
        raise nxsign.SigningError("The device copy is incomplete. The existing RomFS image is unchanged.")
    if file_revision(image.stat()) != file_revision(validated):
        raise nxsign.SigningError("The local RomFS changed during copying. The existing device image is unchanged.")

    if previous is not None:
        afc.call("mv", ROMFS_PATH, ROMFS_BACKUP)
    try:
        afc.call("mv", ROMFS_STAGE, ROMFS_PATH)
        remote = afc.file_info(ROMFS_PATH)
        if not remote or remote["st_size"] != size or afc.size(ROMFS_STAGE) is not None:
            raise nxsign.SigningError("Could not verify the final RomFS image on the device.")
    except (nxsign.SigningError, OSError, subprocess.SubprocessError):
        if previous is not None:
            try:
                if afc.size(ROMFS_PATH) is None:
                    afc.call("mv", ROMFS_BACKUP, ROMFS_PATH)
            except (nxsign.SigningError, OSError, subprocess.SubprocessError) as error:
                events.put(("log", f"Could not restore the previous image. Retry after reconnecting. {error}\n"))
        raise
    if previous is not None:
        try:
            afc.call("rm", ROMFS_BACKUP)
        except (nxsign.SigningError, OSError, subprocess.SubprocessError) as error:
            events.put(("log", f"RomFS copied. Could not remove the previous image backup. {error}\n"))
    events.put(("log", f"Verified Documents/romfs.img ({size:,} bytes).\n"))
    return remote


def run_job(command, ipa, sync, events):
    signing_finished = False
    romfs_result = None
    try:
        lock_context = nullcontext()
        if sync:
            ipa_revision = file_revision(ipa.stat())
            if read_ipa_details(ipa)[1] != sync.identity or file_revision(ipa.stat()) != ipa_revision:
                raise nxsign.SigningError("The IPA changed after selection. Choose it again to refresh its RomFS identity.")
            executable = shutil.which("afcclient")
            if not executable:
                raise nxsign.SigningError("RomFS transfer needs afcclient. Install it with brew install libimobiledevice.")
            if sync.image:
                events.put(("log", "Validating RomFS against the IPA…\n"))
                validated, index = image_identity(sync.image)
                if (validated.st_size, index) != (sync.identity.size, sync.identity.index):
                    raise nxsign.SigningError("The RomFS image does not match this IPA. Choose the image from the same build.")
            elif sync.force:
                raise nxsign.SigningError("Choose the RomFS image from this build to force a copy.")
            key = hashlib.sha256(f"{sync.device.lower()}:{sync.bundle_id}".encode()).hexdigest()
            lock_context = (Path(tempfile.gettempdir()) / f"nxsign-{key}.lock").open("a")
        with lock_context as lock:
            if sync:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as error:
                    raise nxsign.SigningError("An install or RomFS transfer for this app and device is already running.") from error
                afc = AFC(executable, sync.device, sync.bundle_id)
                receipt_path = sync.receipt_directory / f"{key}.json"
                receipt = {} if sync.force else read_settings(receipt_path)
                if not sync.image and not can_reuse_romfs(afc, sync.identity, receipt):
                    raise nxsign.SigningError("Choose the RomFS image from this build. There is no matching verified image on this device.")
            if command:
                code, _ = stream_command(command, events)
                if code:
                    events.put(("done", JobResult(code, False)))
                    return
                signing_finished = True
                events.put(("signer_finished", None))
            if sync:
                if file_revision(ipa.stat()) != ipa_revision:
                    raise nxsign.SigningError("The IPA changed during signing. Reinstall the intended build before syncing RomFS.")
                events.put(("log", "Checking RomFS on device…\n"))
                if can_reuse_romfs(afc, sync.identity, receipt):
                    events.put(("log", "The matching RomFS is already on this device. Skipping the copy.\n"))
                    romfs_result = "reused"
                elif sync.image:
                    remote = copy_romfs(afc, sync.image, validated, events)
                    romfs_result = "copied"
                    try:
                        write_settings(receipt_path, romfs_receipt(sync.identity, remote))
                    except OSError as error:
                        events.put(("log", f"RomFS copied. Could not record it for future installs. {error}\n"))
                else:
                    raise nxsign.SigningError("The device image changed during installation. Choose the matching local image and copy it.")
    except (nxsign.SigningError, OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        events.put(("log", f"nxsign: {error}\n"))
        if signing_finished and sync:
            events.put(("log", "The app is installed. Choose Copy RomFS only to retry.\n"))
        events.put(("done", JobResult(1, signing_finished)))
        return
    events.put(("done", JobResult(0, signing_finished, romfs_result)))


def action_choices(separate_romfs):
    if not separate_romfs:
        return {label: (key, False) for key, label in MODES.items() if key != "romfs"}
    return {
        "Install and sync RomFS": ("install", True),
        "Install IPA only": ("install", False),
        "Save signed IPA": ("sign", False),
        "Save, install and sync RomFS": ("both", True),
        "Save and install IPA only": ("both", False),
        "Copy RomFS only": ("romfs", False),
    }


def clear_background_focus(event):
    widget = event.widget
    if not isinstance(widget, str) and widget.winfo_class() in {
        "Tk", "Toplevel", "TFrame", "TLabel", "TSeparator", "TProgressbar",
    }:
        widget.winfo_toplevel().focus_set()


def clear_entry_selection(event):
    event.widget.selection_clear()


def apply_theme(root):
    root.configure(background=WINDOW)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=WINDOW, foreground=TEXT, font=UI_FONT, focuscolor=ACCENT,
                    bordercolor=LINE, lightcolor=PANEL, darkcolor=INSET)
    style.configure("Panel.TFrame", background=PANEL)
    style.configure("Surface.TFrame", background=PANEL, borderwidth=1, relief="solid")
    style.configure("Muted.TLabel", foreground=MUTED)
    style.configure("Panel.TLabel", background=PANEL, foreground=TEXT)
    style.configure("Muted.Panel.TLabel", foreground=MUTED)
    style.configure("Accent.Panel.TLabel", foreground=ACCENT)
    style.configure("Warning.Panel.TLabel", foreground=WARNING)
    style.configure("Title.Panel.TLabel", font=("Helvetica Neue", 21, "bold"))
    style.configure("Warning.Title.Panel.TLabel", foreground=WARNING)
    style.configure("Counter.Panel.TLabel", font=("Helvetica Neue", 22, "bold"), foreground=ACCENT)
    style.configure("TSeparator", background=LINE)
    style.configure("TButton", background=BUTTON_FACE, foreground=TEXT, padding=(12, 8),
                    borderwidth=1, relief="raised", bordercolor=BUTTON_EDGE,
                    lightcolor=BUTTON_EDGE, darkcolor=BUTTON_EDGE)
    button_edges = [("disabled", "#485258"), ("focus", ACCENT), ("active", "#8a9a9f")]
    style.map("TButton", background=[("disabled", "#303639"), ("pressed", "#344045"), ("active", "#49575c")],
              foreground=[("disabled", "#9aa5a6")], bordercolor=button_edges,
              lightcolor=button_edges, darkcolor=button_edges)
    style.configure("Primary.TButton", background=ACCENT, foreground=INSET, padding=(16, 13), relief="flat",
                    font=("Helvetica Neue", 15, "bold"))
    style.map("Primary.TButton", background=[("disabled", "#3b4447"), ("pressed", "#78eee3"), ("active", "#8bf0e8")],
              foreground=[("disabled", MUTED), ("!disabled", INSET)])
    for name in ("TEntry", "TCombobox"):
        style.configure(name, padding=(8, 7), borderwidth=1, background=PANEL,
                        fieldbackground=INSET, insertcolor=TEXT, arrowcolor=ACCENT,
                        selectbackground=ACCENT, selectforeground=INSET)
        style.map(name, fieldbackground=[("disabled", "#303639"), ("readonly", INSET)],
                  foreground=[("disabled", MUTED), ("readonly", TEXT)], bordercolor=[("focus", ACCENT)])
    style.configure("BundleId.TEntry", font=MONO_FONT, padding=(0, 2), borderwidth=0, relief="flat")
    style.map("BundleId.TEntry", fieldbackground=[("readonly", PANEL)], foreground=[("readonly", MUTED)])
    style.configure("TCheckbutton", background=PANEL, padding=(0, 4), indicatorcolor=INSET)
    style.map("TCheckbutton", background=[("active", PANEL)], indicatorcolor=[("selected", ACCENT)],
              foreground=[("disabled", MUTED)])
    style.configure("Horizontal.TProgressbar", troughcolor=INSET, background=ACCENT, borderwidth=1,
                    lightcolor=ACCENT, darkcolor=ACCENT, thickness=17)
    style.configure("Vertical.TScrollbar", troughcolor=INSET, background=PANEL, arrowcolor=MUTED)
    root.option_add("*TCombobox*Listbox.background", INSET)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
    root.option_add("*TCombobox*Listbox.selectForeground", INSET)
    root.option_add("*TCombobox*Listbox.font", UI_FONT)


class App:
    def __init__(self, root, settings_path, initial_ipa=None):
        self.root = root
        self.settings_path = settings_path
        self.settings = read_settings(settings_path)
        saved_ids = self.settings.get("bundle_ids")
        self.bundle_ids = saved_ids if isinstance(saved_ids, dict) else {}
        self.ipa = None
        self.romfs_expected = None
        self.original_id = None
        self.previous_suggestion = ""
        self.pending_id = None
        self.pending_sync = None
        self.retry_target = None
        self.events = queue.Queue()
        self.running = False
        self.discovering = False
        self.device_options = {}
        self.identity_options = {AUTO_IDENTITY: ""}
        self.available_teams = []
        self.settings_window = None
        self.team_field = None
        self.identity_field = None
        self.fields = []
        self.job_stages = ()
        self.completed_stages = {}
        self.active_stage = None
        self.failed_stage = None
        self.transfer_size = 0
        self.percent = 0
        self.bar_indeterminate = False
        self.activity_tail_job = None

        self.file_label = tk.StringVar(value="No IPA selected")
        self.target_label = tk.StringVar()
        self.bundle_id = tk.StringVar()
        self.namespace = tk.StringVar(value=self.settings.get("namespace", ""))
        self.identity = tk.StringVar(value=self.settings.get("identity") or AUTO_IDENTITY)
        self.team = tk.StringVar(value=self.settings.get("team", ""))
        self.device = tk.StringVar(value=self.settings.get("device", ""))
        saved_mode = self.settings.get("mode", "install")
        self.mode = tk.StringVar(value=saved_mode if saved_mode in MODES else "install")
        self.provision = tk.BooleanVar(value=bool(self.settings.get("provision", False)))
        self.destination = tk.StringVar()
        self.romfs_path = tk.StringVar()
        self.romfs_summary = tk.StringVar()
        self.copy_after = tk.BooleanVar()
        self.force_copy = tk.BooleanVar()
        self.status = tk.StringVar(value="Ready")
        self.counter = tk.StringVar()
        self.progress_detail = tk.StringVar()

        apply_theme(root)
        self.build_window()
        self.mode.trace_add("write", self.update_controls)
        self.copy_after.trace_add("write", self.update_controls)
        self.namespace.trace_add("write", self.update_bundle_id)
        self.bundle_id.trace_add("write", self.update_target_summary)
        self.device.trace_add("write", self.update_retry)
        self.update_controls()
        root.bind("<Button-1>", clear_background_focus, add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.createcommand("::tk::mac::Quit", self.close)
        root.after(60, self.poll_events)
        root.after_idle(self.refresh_devices)
        threading.Thread(target=discover_signing, args=(self.events,), daemon=True).start()
        if initial_ipa:
            root.after_idle(lambda: self.load_ipa(initial_ipa))

    def build_window(self):
        self.root.title(f"nxsign {APP_VERSION}")
        width, height = 1090, 655
        x = max(0, (self.root.winfo_screenwidth() - width) // 2)
        y = max(0, (self.root.winfo_screenheight() - height) // 2)
        self.root.geometry(f"{width}x{height}+{x}+{y}")
        self.root.minsize(895, 565)
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(1, weight=1)

        header = ttk.Frame(self.root, padding=(22, 12, 22, 10))
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)
        brand = ttk.Frame(header)
        brand.grid(row=0, column=0, sticky="w")
        ttk.Label(brand, text="nxsign", font=("Helvetica Neue", 26, "bold")).grid(row=0, column=0, sticky="w")
        ttk.Label(brand, text=APP_VERSION, style="Muted.TLabel").grid(row=0, column=1, sticky="s", padx=(10, 0), pady=(0, 4))
        self.settings_button = ttk.Button(header, text="Signing settings…", command=self.open_settings)
        self.settings_button.grid(row=0, column=1, sticky="e")
        self.fields.append(self.settings_button)
        ttk.Separator(header).grid(row=1, column=0, columnspan=2, sticky="ew", pady=(10, 0))

        main = ttk.Frame(self.root, padding=(22, 0, 22, 20))
        main.grid(row=1, column=0, sticky="nsew")
        main.columnconfigure(0, minsize=385, weight=4)
        main.columnconfigure(1, minsize=420, weight=6)
        main.rowconfigure(0, weight=1)
        form = ttk.Frame(main, style="Surface.TFrame", padding=16)
        form.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        form.columnconfigure(0, weight=1)
        form.rowconfigure(7, weight=1)
        ttk.Label(form, text="Setup", style="Title.Panel.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 14))

        inputs = ttk.Frame(form, style="Panel.TFrame")
        inputs.grid(row=1, column=0, sticky="ew")
        inputs.columnconfigure(1, weight=1)
        self.entry(inputs, 0, "IPA", self.file_label, readonly=True, track=False)
        choose = ttk.Button(inputs, text="Choose…", command=self.choose_ipa)
        choose.grid(row=0, column=2, padx=(7, 0))
        self.fields.append(choose)
        self.bundle_summary = ttk.Frame(inputs, style="Panel.TFrame")
        self.bundle_summary.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(3, 12))
        self.bundle_summary.columnconfigure(0, weight=1)
        ttk.Label(self.bundle_summary, text="Bundle ID", style="Muted.Panel.TLabel").grid(row=0, column=0, sticky="w")
        self.bundle_id_field = ttk.Entry(self.bundle_summary, textvariable=self.target_label, width=1,
                                        state="readonly", style="BundleId.TEntry")
        self.bundle_id_field.grid(row=1, column=0, sticky="ew")
        self.bundle_id_field.bind("<FocusOut>", clear_entry_selection, add="+")
        self.bundle_summary.grid_remove()

        action = ttk.Frame(form, style="Panel.TFrame")
        action.grid(row=2, column=0, sticky="ew")
        action.columnconfigure(1, weight=1)
        self.device_field = self.entry(action, 0, "Device", self.device, combo=True)
        self.refresh_button = ttk.Button(action, text="Refresh", command=self.refresh_devices)
        self.refresh_button.grid(row=0, column=2, padx=(7, 0))
        self.fields.append(self.refresh_button)
        ttk.Label(action, text="Action", style="Panel.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 9))
        self.mode_combo = ttk.Combobox(action, width=10, state="readonly")
        self.mode_combo.grid(row=1, column=1, columnspan=2, sticky="ew", pady=5)
        self.mode_combo.bind("<<ComboboxSelected>>", self.select_mode)
        self.mode_combo.bind("<FocusOut>", clear_entry_selection, add="+")
        self.fields.append(self.mode_combo)

        self.destination_box = ttk.Frame(form, style="Panel.TFrame")
        self.destination_box.grid(row=3, column=0, sticky="ew")
        self.destination_box.columnconfigure(1, weight=1)
        self.destination_field = self.entry(self.destination_box, 0, "Save to", self.destination)
        self.destination_button = ttk.Button(self.destination_box, text="Choose…", command=self.choose_destination)
        self.destination_button.grid(row=0, column=2, padx=(7, 0))
        self.fields.append(self.destination_button)

        self.romfs_box = ttk.Frame(form, style="Panel.TFrame")
        self.romfs_box.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        self.romfs_box.columnconfigure(1, weight=1)
        self.romfs_field = self.entry(self.romfs_box, 0, "RomFS", self.romfs_path, combo=True)
        self.romfs_button = ttk.Button(self.romfs_box, text="Choose…", command=self.choose_romfs)
        self.romfs_button.grid(row=0, column=2, padx=(7, 0))
        ttk.Label(self.romfs_box, textvariable=self.romfs_summary, style="Muted.Panel.TLabel").grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(5, 2))
        self.force_toggle = ttk.Checkbutton(self.romfs_box, text="Force copy", variable=self.force_copy)
        self.force_toggle.grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))
        self.fields.extend((self.romfs_button, self.force_toggle))

        self.start = ttk.Button(form, style="Primary.TButton", command=self.start_signing)
        self.start.grid(row=8, column=0, sticky="ew", pady=(16, 0))

        activity = ttk.Frame(main, style="Surface.TFrame", padding=16)
        activity.grid(row=0, column=1, sticky="nsew")
        activity.columnconfigure(0, weight=1)
        activity.rowconfigure(7, weight=1)
        self.progress_header = ttk.Frame(activity, style="Panel.TFrame")
        self.progress_header.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        self.progress_header.columnconfigure(0, weight=1)
        self.phase_title = ttk.Label(self.progress_header, textvariable=self.status, style="Title.Panel.TLabel", wraplength=390)
        self.phase_title.grid(row=0, column=0, sticky="w")
        ttk.Label(self.progress_header, textvariable=self.counter, style="Counter.Panel.TLabel").grid(
            row=0, column=1, sticky="e", padx=(12, 0))
        self.progress_bar = ttk.Progressbar(activity, orient="horizontal", length=1, maximum=100)
        self.progress_bar.grid(row=1, column=0, sticky="ew", pady=(5, 0))
        self.progress_detail_label = ttk.Label(activity, textvariable=self.progress_detail,
                                               style="Muted.Panel.TLabel", font=MONO_FONT)
        self.progress_detail_label.grid(row=2, column=0, sticky="w", pady=(7, 2))

        self.stage_row = ttk.Frame(activity, style="Panel.TFrame")
        self.stage_row.grid(row=3, column=0, sticky="ew", pady=(6, 8))
        self.stage_labels = {}
        for column, (key, label) in enumerate(STAGES.items()):
            widget = ttk.Label(self.stage_row, text=label, style="Muted.Panel.TLabel")
            widget.grid(row=0, column=column, sticky="w", padx=(0, 19))
            self.stage_labels[key] = widget
        self.retry_button = ttk.Button(activity, text="Retry RomFS only", command=self.retry_romfs)
        self.retry_button.grid(row=4, column=0, sticky="w", pady=(0, 8))
        self.progress_separator = ttk.Separator(activity)
        self.progress_separator.grid(row=5, column=0, sticky="ew", pady=(0, 9))
        log_header = ttk.Frame(activity, style="Panel.TFrame")
        log_header.grid(row=6, column=0, sticky="ew", pady=(0, 8))
        log_header.columnconfigure(0, weight=1)
        ttk.Label(log_header, text="Activity", style="Panel.TLabel", font=("Helvetica Neue", 16, "bold")).grid(
            row=0, column=0, sticky="w")
        ttk.Button(log_header, text="Copy log", command=self.copy_log).grid(row=0, column=1, sticky="e")
        self.log = tk.Text(activity, width=1, height=8, wrap="word", font=MONO_FONT, padx=10, pady=9,
                           state="disabled", background=INSET, foreground=TEXT, selectbackground=ACCENT,
                           selectforeground=INSET, relief="flat", borderwidth=0, highlightthickness=1,
                           highlightcolor=LINE, highlightbackground=LINE)
        self.log.grid(row=7, column=0, sticky="nsew")
        self.log_scrollbar = ttk.Scrollbar(activity, orient="vertical", command=self.scroll_activity)
        self.log_scrollbar.grid(row=7, column=1, sticky="ns")
        self.log_scrollbar.grid_remove()
        self.log.configure(yscrollcommand=self.update_activity_scrollbar)
        text_bindings = self.log.bind_class("Text")
        for sequence in ("<MouseWheel>", "<TouchpadScroll>", "<Button-4>", "<Button-5>",
                         "<Key-Prior>", "<Key-Next>", "<B1-Motion>"):
            if sequence in text_bindings:
                self.log.bind(sequence, self.cancel_activity_tail, add="+")
        self.paint_stages()
        self.layout_progress()

    def entry(self, parent, row, label, variable, combo=False, readonly=False, track=True):
        ttk.Label(parent, text=label, style="Panel.TLabel").grid(row=row, column=0, sticky="w", padx=(0, 9), pady=4)
        widget = ttk.Combobox if combo else ttk.Entry
        field = widget(parent, width=12, textvariable=variable, state="readonly" if readonly else "normal")
        field.grid(row=row, column=1, sticky="ew", pady=4)
        field.bind("<FocusOut>", clear_entry_selection, add="+")
        if track:
            self.fields.append(field)
        return field

    def open_settings(self):
        if self.running or self.settings_window is not None:
            return
        window = tk.Toplevel(self.root)
        window.withdraw()
        self.settings_window = window
        window.title("Signing settings")
        window.transient(self.root)
        window.resizable(False, False)
        window.bind("<Button-1>", clear_background_focus, add="+")
        pane = ttk.Frame(window, style="Panel.TFrame", padding=20, width=540)
        pane.grid(sticky="nsew")
        pane.columnconfigure(1, minsize=280, weight=1)
        ttk.Label(pane, style="Title.Panel.TLabel", text="Signing settings").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))
        self.team_field = self.entry(pane, 1, "Team ID", self.team, combo=True, track=False)
        self.team_field.configure(values=self.available_teams)
        self.identity_field = self.entry(pane, 2, "Signing identity", self.identity, combo=True, track=False)
        self.identity_field.configure(values=list(self.identity_options))
        self.entry(pane, 3, "Prefix for new games", self.namespace, track=False)
        bundle_field = self.entry(pane, 4, "Bundle ID for this IPA", self.bundle_id, track=False)
        if not self.ipa:
            bundle_field.state(["disabled"])
        ttk.Checkbutton(pane, text="Let Xcode provision if needed", variable=self.provision).grid(
            row=5, column=1, sticky="w", pady=(3, 8))
        ttk.Button(pane, text="Done", command=self.close_settings).grid(row=6, column=1, sticky="e")
        window.protocol("WM_DELETE_WINDOW", self.close_settings)
        window.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - window.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + 58
        window.geometry(f"+{max(0, x)}+{max(0, y)}")
        window.deiconify()
        if not window.winfo_viewable():
            window.wait_visibility()
        window.grab_set()
        self.team_field.focus_set()

    def close_settings(self):
        if self.original_id and not self.bundle_id.get().strip():
            self.previous_suggestion = suggested_bundle_id(self.original_id, self.namespace.get().strip())
            self.bundle_id.set(self.previous_suggestion)
        self.save_preferences()
        self.settings_window.destroy()
        self.settings_window = self.team_field = self.identity_field = None
        self.root.after_idle(self.root.focus_set)

    def choose_ipa(self):
        initial_dir = self.ipa.parent if self.ipa else self.settings.get("last_directory", Path.home() / "Downloads")
        selected = filedialog.askopenfilename(parent=self.root, title="Choose an IPA",
                                              initialdir=str(initial_dir), filetypes=[("iOS app archive", "*.ipa")])
        if selected:
            self.load_ipa(Path(selected))

    def load_ipa(self, path):
        try:
            path = path.expanduser().resolve(strict=True)
            bundle_id, expected = read_ipa_details(path)
        except (OSError, ValueError, zipfile.BadZipFile, nxsign.SigningError) as error:
            messagebox.showerror("Could not open IPA", str(error), parent=self.root)
            return
        self.ipa = path
        self.romfs_expected = expected
        self.original_id = bundle_id
        self.retry_target = None
        self.file_label.set(path.name)
        self.previous_suggestion = suggested_bundle_id(bundle_id, self.namespace.get().strip())
        self.bundle_id.set(self.bundle_ids.get(bundle_id, self.previous_suggestion))
        self.destination.set("")
        images = nearby_images(path, expected)
        self.romfs_field.configure(values=images)
        self.romfs_path.set(images[0] if len(images) == 1 else "")
        self.romfs_summary.set(f"Expected image · {expected.size / 2**30:.2f} GiB" if expected else "")
        if not expected and self.mode.get() == "romfs":
            self.mode.set("install")
        self.copy_after.set(bool(expected))
        self.force_copy.set(False)
        self.job_stages = ()
        self.completed_stages = {}
        self.set_phase("Ready", None, busy=False)
        self.settings["last_directory"] = str(path.parent)
        self.update_controls()

    def update_bundle_id(self, *_):
        if not self.original_id or self.original_id in self.bundle_ids:
            return
        suggestion = suggested_bundle_id(self.original_id, self.namespace.get().strip())
        if self.bundle_id.get() == self.previous_suggestion:
            self.bundle_id.set(suggestion)
        self.previous_suggestion = suggestion

    def update_target_summary(self, *_):
        bundle = self.bundle_id.get().strip()
        self.target_label.set(bundle)
        if bundle:
            self.bundle_summary.grid()
            self.bundle_id_field.xview_moveto(0)
        else:
            self.bundle_summary.grid_remove()
        self.update_retry()

    def choose_destination(self):
        default = self.ipa.with_name(f"{self.ipa.stem}.signed.ipa") if self.ipa else Path("Signed.ipa")
        selected = filedialog.asksaveasfilename(parent=self.root, title="Save signed IPA",
                                                initialdir=str(default.parent), initialfile=default.name,
                                                defaultextension=".ipa", filetypes=[("iOS app archive", "*.ipa")])
        if selected:
            self.destination.set(selected)

    def choose_romfs(self):
        current = self.romfs_path.get().strip()
        initial_dir = Path(current).parent if current else self.ipa.parent
        selected = filedialog.askopenfilename(parent=self.root, title="Choose the nxnative RomFS image",
                                              initialdir=str(initial_dir),
                                              filetypes=[("RomFS images", ("*.img", "*.bin")), ("All files", "*")])
        if selected:
            self.romfs_path.set(selected)

    def select_mode(self, _event):
        mode, sync = action_choices(self.romfs_expected)[self.mode_combo.get()]
        self.copy_after.set(sync)
        self.mode.set(mode)
        self.mode_combo.selection_range(0, "end")

    def refresh_devices(self):
        if self.discovering or self.running:
            return
        self.discovering = True
        self.update_controls()
        threading.Thread(target=discover_devices, args=(self.events,), daemon=True).start()

    def update_controls(self, *_):
        mode = self.mode.get()
        for field in self.fields:
            field.state(["disabled"] if self.running else ["!disabled"])
        syncing = bool(self.romfs_expected and self.copy_after.get() and mode in {"install", "both"})
        choices = action_choices(self.romfs_expected)
        action = next((label for label, value in choices.items() if value == (mode, syncing)), next(iter(choices)))
        self.mode_combo.configure(values=list(choices))
        if self.mode_combo.get() != action:
            self.mode_combo.set(action)
            self.mode_combo.selection_clear()
        if mode == "sign":
            self.device_field.state(["disabled"])
        if self.discovering or mode == "sign":
            self.refresh_button.state(["disabled"])
        self.refresh_button.configure(text="Finding…" if self.discovering else "Refresh")
        if mode in {"sign", "both"}:
            self.destination_box.grid()
        else:
            self.destination_box.grid_remove()
        if self.romfs_expected and (syncing or mode == "romfs"):
            self.romfs_box.grid()
        else:
            self.romfs_box.grid_remove()
        if syncing:
            self.force_toggle.grid()
        else:
            self.force_toggle.grid_remove()
        button_text = {"Install and sync RomFS": "Install and sync",
                       "Save, install and sync RomFS": "Save, install and sync"}.get(action, action)
        self.start.configure(text=button_text)
        self.start.state(["disabled"] if self.running or not self.ipa else ["!disabled"])
        self.update_retry()

    def current_target(self):
        return self.ipa, self.selected_device().lower(), self.bundle_id.get().strip()

    def update_retry(self, *_):
        if not self.running and self.retry_target == self.current_target():
            self.retry_button.grid()
        else:
            self.retry_button.grid_remove()

    def retry_romfs(self):
        if not self.running and self.retry_target == self.current_target():
            self.mode.set("romfs")
            self.start_signing()

    def append_log(self, text, clear=False):
        follow = clear or self.following_activity()
        self.log.configure(state="normal")
        if clear:
            self.log.delete("1.0", "end")
        self.log.insert("end", text)
        self.log.configure(state="disabled")
        if follow:
            self.queue_activity_tail()

    def following_activity(self):
        return self.activity_tail_job is not None or self.log.yview()[1] >= 1.0

    def queue_activity_tail(self):
        if self.activity_tail_job is None:
            self.activity_tail_job = self.root.after_idle(self.follow_activity_tail)

    def follow_activity_tail(self):
        # Text wraps and progress rows can resize the log between queued events.
        self.log.update_idletasks()
        self.log.yview_moveto(1.0)
        self.activity_tail_job = None

    def cancel_activity_tail(self, _event=None):
        if self.activity_tail_job is not None:
            self.root.after_cancel(self.activity_tail_job)
            self.activity_tail_job = None

    def scroll_activity(self, *args):
        self.cancel_activity_tail()
        self.log.yview(*args)

    def update_activity_scrollbar(self, first, last):
        self.log_scrollbar.set(first, last)
        if float(first) > 0 or float(last) < 1:
            self.log_scrollbar.grid()
        else:
            self.log_scrollbar.grid_remove()

    def copy_log(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.log.get("1.0", "end-1c"))

    def selected_device(self):
        value = self.device.get().strip()
        return self.device_options.get(value, value)

    def selected_identity(self):
        value = self.identity.get().strip()
        return self.identity_options.get(value, value)

    def apply_devices(self, options, error):
        current = self.selected_device()
        self.device_options = options
        self.device_field.configure(values=list(options))
        preferred = next((label for label, value in options.items() if value.lower() == current.lower()), current)
        if not preferred and len(options) == 1:
            preferred = next(iter(options))
        self.device.set(preferred)
        self.discovering = False
        self.update_controls()
        if error:
            self.append_log(error + "\n")
        elif not options:
            self.append_log("No iPhone or iPad found. Connect and unlock it, then refresh.\n")

    def apply_signing_options(self, options, teams):
        current = self.selected_identity()
        self.identity_options = options
        self.available_teams = teams
        if self.settings_window is not None:
            self.identity_field.configure(values=list(options))
            self.team_field.configure(values=teams)
        self.identity.set(next((label for label, key in options.items() if key.upper() == current.upper()), current))

    def save_preferences(self):
        self.settings.update({
            "bundle_ids": self.bundle_ids,
            "namespace": self.namespace.get().strip().rstrip("."),
            "team": self.team.get().strip(),
            "identity": self.selected_identity(),
            "device": self.selected_device(),
            "mode": self.mode.get(),
            "provision": self.provision.get(),
        })
        try:
            write_settings(self.settings_path, self.settings)
        except OSError as error:
            self.append_log(f"Could not save preferences: {error}\n")

    def paint_stages(self):
        for key, label in self.stage_labels.items():
            if key not in self.job_stages:
                label.grid_remove()
                continue
            label.grid()
            completed = self.completed_stages.get(key)
            name, style = STAGES[key], "Muted.Panel.TLabel"
            if completed:
                name, style = f"✓ {completed}", "Panel.TLabel"
            elif key == self.failed_stage:
                name, style = f"× {name}", "Warning.Panel.TLabel"
            elif key == self.active_stage:
                style = "Accent.Panel.TLabel"
            label.configure(text=name, style=style)

    def layout_progress(self):
        follow = self.following_activity()
        has_stages = bool(self.job_stages)
        show_summary = self.running or has_stages
        for widget, visible in (
            (self.progress_header, show_summary),
            (self.progress_bar, self.running),
            (self.progress_detail_label, show_summary and bool(self.progress_detail.get())),
            (self.stage_row, has_stages),
            (self.progress_separator, show_summary),
        ):
            if visible:
                widget.grid()
            else:
                widget.grid_remove()
        if follow:
            self.queue_activity_tail()

    def set_phase(self, title, stage, busy=True, failed=False):
        if self.bar_indeterminate:
            self.progress_bar.stop()
        self.bar_indeterminate = busy
        self.active_stage = stage
        self.failed_stage = stage if failed else None
        self.status.set(title)
        self.counter.set("")
        self.progress_detail.set("")
        self.phase_title.configure(style="Warning.Title.Panel.TLabel" if failed else "Title.Panel.TLabel")
        self.progress_bar.configure(mode="indeterminate" if busy else "determinate", value=0)
        if busy:
            self.progress_bar.start(36)
        self.paint_stages()
        self.layout_progress()

    def show_transfer(self, percent, rate):
        if percent < self.percent:
            return
        self.percent = percent
        self.counter.set(f"{percent}%")
        self.progress_bar.configure(value=percent)
        total = self.transfer_size / 2**30
        copied = total * percent / 100
        detail = f"≈ {copied:.2f} / {total:.2f} GiB"
        if rate:
            detail += f"  ·  {rate} MiB/s"
        self.progress_detail.set(detail)
        self.layout_progress()

    def reflect_log_phase(self, message):
        phases = (
            ("Asking Xcode", "Provisioning…", "sign"),
            ("Signing as", "Signing IPA…", "sign"),
            ("Extracting IPA", "Extracting IPA…", "sign"),
            ("Writing signed IPA", "Saving signed IPA…", "sign"),
            ("Installing to", "Installing…", "install"),
            ("Checking RomFS on device", "Checking device image…", "romfs"),
            ("Checking device storage", "Checking device storage…", "romfs"),
        )
        for prefix, title, stage in phases:
            if message.startswith(prefix):
                if stage == "install":
                    self.completed_stages["sign"] = COMPLETED_STAGES["sign"]
                self.set_phase(title, stage)
                break

    def finish_job(self, result):
        mode = self.mode.get()
        self.running = False
        if result.signer_finished:
            self.bundle_ids[self.original_id] = self.pending_id
            self.save_preferences()
        if result.code:
            partial = self.percent if self.active_stage == "romfs" else 0
            if result.signer_finished and self.pending_sync:
                title = "Installed · RomFS copy failed"
                self.retry_target = self.current_target()
            else:
                title = "RomFS copy failed" if mode == "romfs" else "Job failed"
            self.set_phase(title, self.active_stage, busy=False, failed=True)
            detail = f"{partial}% transferred · " if partial else ""
            self.progress_detail.set(f"{detail}Exit {result.code} · See Activity for details")
        else:
            title = {"sign": "Signed IPA saved", "romfs": "RomFS copied", "both": "Saved and installed"}.get(mode, "Installed")
            if result.romfs == "reused":
                self.completed_stages["romfs"] = "Reused"
                title = "Installed · RomFS reused"
            elif result.romfs == "copied":
                self.completed_stages["romfs"] = COMPLETED_STAGES["romfs"]
                if mode != "romfs":
                    title = "Installed and synced"
            self.set_phase(title, None, busy=False)
            if result.romfs == "reused":
                self.progress_detail.set("Matching RomFS already on device")
            self.force_copy.set(False)
            self.append_log("\nFinished.\n")
        self.layout_progress()
        self.update_controls()

    def start_signing(self):
        if not self.ipa or self.running:
            return
        mode = self.mode.get()
        bundle_id = self.bundle_id.get().strip()
        device = self.selected_device()
        sync = None
        command = None
        try:
            if mode == "romfs" or (mode in {"install", "both"} and self.copy_after.get()):
                if not self.romfs_expected:
                    raise ValueError("Choose a separate RomFS IPA that contains a RomFS identity.")
                selected = self.romfs_path.get().strip()
                image = Path(selected).expanduser().resolve(strict=True) if selected else None
                force = mode == "romfs" or self.force_copy.get()
                if image and not image.is_file():
                    raise ValueError("Choose a RomFS image file.")
                if force and not image:
                    raise ValueError("Choose the RomFS image from this build to force a copy.")
                sync = RomFSSync(self.romfs_expected, image, device, bundle_id, force,
                                 self.settings_path.with_name("romfs-receipts"))
            if mode == "romfs":
                if not BUNDLE_ID.fullmatch(bundle_id) or not UDID.fullmatch(device):
                    raise ValueError("Enter the installed app's bundle ID and choose its device.")
            else:
                command = signer_command(self.ipa, bundle_id, mode, device, self.team.get().strip(),
                                         self.selected_identity(), self.provision.get(), self.destination.get().strip())
        except (OSError, ValueError) as error:
            messagebox.showerror("Check installation settings", str(error), parent=self.root)
            return
        self.pending_id = bundle_id
        self.pending_sync = sync
        self.retry_target = None
        self.running = True
        stages = (["sign"] if command else []) + (["install"] if mode in {"install", "both"} else [])
        self.job_stages = stages + (["romfs"] if sync else [])
        self.completed_stages = {}
        self.transfer_size = self.percent = 0
        self.set_phase("Checking RomFS…" if sync else "Checking signing settings…", None)
        self.append_log(f"{self.mode_combo.get()} · {self.ipa.name}\n\n", clear=True)
        self.update_controls()
        self.save_preferences()
        threading.Thread(target=run_job, args=(command, self.ipa, sync, self.events),
                         daemon=True).start()

    def poll_events(self):
        while True:
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                self.append_log(value)
                self.reflect_log_phase(value)
            elif kind == "signer_finished":
                self.completed_stages.update((key, COMPLETED_STAGES[key]) for key in self.job_stages if key != "romfs")
                self.paint_stages()
            elif kind == "transfer_started":
                self.transfer_size = value
                self.set_phase("Syncing RomFS", "romfs", busy=False)
                self.show_transfer(0, None)
            elif kind == "transfer":
                self.show_transfer(*value)
            elif kind == "transfer_verifying":
                self.set_phase("Verifying device copy…", "romfs", busy=False)
                self.progress_bar.configure(value=100)
                self.percent = 100
            elif kind == "devices":
                self.apply_devices(*value)
            elif kind == "signing_options":
                self.apply_signing_options(*value)
            elif kind == "done":
                self.finish_job(value)
        self.root.after(60, self.poll_events)

    def close(self):
        if self.running:
            messagebox.showinfo("Signing in progress", "The job is still running. Check Activity for its progress.",
                                parent=self.root)
            return
        self.save_preferences()
        self.cancel_activity_tail()
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=('Examples\n'
                '  python3.14 nxsign-ui.py\n'
                '  python3.14 nxsign-ui.py "Game.ipa"\n'
                '\nSee README.md for Tk and USB transfer setup.'),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("ipa", nargs="?", type=Path, help="select an IPA on startup")
    args = parser.parse_args()
    if tk is None:
        python_with_tk = shutil.which("python3.14")
        if python_with_tk and Path(python_with_tk).resolve() != Path(sys.executable).resolve():
            os.execv(python_with_tk, [python_with_tk, *sys.argv])
        sys.exit("Tk is unavailable for this Python. See README.md for setup.")
    root = tk.Tk()
    App(root, SETTINGS, args.ipa)
    root.mainloop()


if __name__ == "__main__":
    main()
