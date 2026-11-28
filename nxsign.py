#!/usr/bin/env python3
"""Sign and optionally USB-install a prebuilt iOS IPA on macOS."""

import argparse
import ctypes
import datetime as dt
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile


CODESIGN = "/usr/bin/codesign"
APP_ID = "application-identifier"
TEAM_ID = "com.apple.developer.team-identifier"
GET_TASK = "get-task-allow"
KEYCHAIN = "keychain-access-groups"
MEMORY = "com.apple.developer.kernel.increased-memory-limit"
VIRTUAL_ADDRESS = "com.apple.developer.kernel.extended-virtual-addressing"
BASE_ENTITLEMENTS = {APP_ID, TEAM_ID, GET_TASK, KEYCHAIN}
PROFILE_DIRS = (
    "Library/Developer/Xcode/UserData/Provisioning Profiles",
    "Library/MobileDevice/Provisioning Profiles",
)


class SigningError(Exception):
    pass


def run(*command, capture=False, cwd=None):
    result = subprocess.run(command, capture_output=capture, cwd=cwd)
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip() if capture else ""
        raise SigningError(f"{Path(command[0]).name} exited with status {result.returncode}"
                           + (f"\n{detail}" if detail else "."))
    return result.stdout


def read_entitlements(executable):
    result = subprocess.run(
        [CODESIGN, "--display", "--xml", "--entitlements", "-", executable], capture_output=True
    )
    error = result.stderr.decode(errors="replace").strip()
    if result.returncode and "code object is not signed at all" not in error:
        raise SigningError(f"Could not read entitlements from {executable.name}\n{error}")
    return plistlib.loads(result.stdout) if result.stdout else {}


def signing_identities(requested):
    output = run("/usr/bin/security", "find-identity", "-v", "-p", "codesigning", capture=True)
    return {
        fingerprint: name
        for fingerprint, name in re.findall(r'^\s*\d+\) ([0-9A-F]{40}) "(.+)"',
                                             output.decode(), re.MULTILINE)
        if name.startswith(("Apple Development:", "iPhone Developer:"))
        and (requested is None or requested.upper() == fingerprint or requested == name)
    }


def read_profile(path):
    # Read and check the CMS contents without consulting the login keychain for
    # chain trust. The unmodified Apple profile is embedded for iOS to validate.
    return plistlib.loads(run("/usr/bin/openssl", "smime", "-verify", "-inform", "DER",
                              "-noverify", "-in", path, capture=True))


def profile_tokens_match(allowed, requested):
    if type(allowed) is not type(requested):
        return False
    if isinstance(allowed, str) and allowed.endswith("*"):
        return not requested.endswith("*") and requested.startswith(allowed[:-1])
    if isinstance(allowed, list):
        return all(any(profile_tokens_match(option, value) for option in allowed)
                   for value in requested)
    if isinstance(allowed, dict):
        return all(key in allowed and profile_tokens_match(allowed[key], value)
                   for key, value in requested.items())
    return allowed == requested


def make_entitlements(original, allowed, app_identifier, team):
    result = {key: value for key, value in original.items() if key not in BASE_ENTITLEMENTS}
    result.update({APP_ID: app_identifier, TEAM_ID: team, GET_TASK: True})
    groups = original.get(KEYCHAIN, [])
    if groups or KEYCHAIN in allowed:
        old_app = original.get(APP_ID)
        result[KEYCHAIN] = [app_identifier if group == old_app else group for group in groups]
        if not groups:
            result[KEYCHAIN] = [app_identifier]
    return result


def select_profile(args, bundle_id, original, embedded):
    identities = signing_identities(args.identity)
    if not identities:
        return None, ["No matching Apple Development identity with a usable private key. "
                      "Check Xcode > Settings > Apple Accounts > Manage Certificates."]

    paths = [args.profile] if args.profile else [
        profile for directory in PROFILE_DIRS
        for profile in sorted((Path.home() / directory).glob("*.mobileprovision"))
    ]
    if embedded and not args.profile:
        paths.append(embedded)

    matches = []
    reasons = []
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    for path in paths:
        try:
            profile = read_profile(path)
        except (SigningError, ValueError, plistlib.InvalidFileException) as exc:
            if args.profile:
                raise SigningError(f"Could not read {path}\n{exc}") from exc
            continue
        label = profile.get("Name", path.name)
        allowed = profile.get("Entitlements", {})
        pattern = allowed.get(APP_ID, "")
        prefix, _, _ = pattern.partition(".")
        team = allowed.get(TEAM_ID, "")
        app_identifier = f"{prefix}.{bundle_id}"
        if not prefix or not team or (args.team and team != args.team):
            if args.profile:
                reasons.append(f"{label} belongs to a different team or has no App ID.")
            continue
        if not profile_tokens_match(pattern, app_identifier):
            if args.profile:
                reasons.append(f"{label} does not cover {bundle_id}.")
            continue
        devices = profile.get("ProvisionedDevices", [])
        fingerprints = [hashlib.sha1(cert).hexdigest().upper()
                        for cert in profile.get("DeveloperCertificates", [])]
        usable = sorted(set(fingerprints) & identities.keys())
        expiration = profile.get("ExpirationDate")
        if "iOS" not in profile.get("Platform", []) or allowed.get(GET_TASK) is not True or not devices:
            reasons.append(f"{label} is not an iOS development profile for registered devices.")
            continue
        if not expiration or expiration.replace(tzinfo=None) <= now:
            reasons.append(f"{label} is expired.")
            continue
        if args.device and args.device.lower() not in {udid.lower() for udid in devices}:
            reasons.append(f"{label} does not include device {args.device}.")
            continue
        if not usable:
            reasons.append(f"{label} does not include a matching development certificate.")
            continue
        entitlements = make_entitlements(original, allowed, app_identifier, team)
        missing = [key for key, value in entitlements.items()
                   if key not in allowed or not profile_tokens_match(allowed[key], value)]
        if missing:
            reasons.append(f"{label} does not grant {', '.join(missing)}.")
            continue
        # Prefer the original App ID, then an explicit profile, then later expiry.
        rank = (original.get(APP_ID) == app_identifier, pattern == app_identifier)
        matches.append((rank, expiration.replace(tzinfo=None), team, path, usable[0], entitlements, label))

    if not matches:
        return None, list(dict.fromkeys(reasons)) or [f"No cached profile covers {bundle_id}."]
    matches.sort(reverse=True, key=lambda match: match[:2])
    rank, expiration, team, path, fingerprint, entitlements, label = matches[0]
    if len({match[2] for match in matches if match[0] == rank}) > 1:
        raise SigningError("Multiple signing teams qualify. Select one with --team or --profile.")
    return (path, fingerprint, entitlements, label, expiration), []


def provision(args, bundle_id, original, work):
    capabilities = {key: value for key, value in original.items() if key not in BASE_ENTITLEMENTS}
    unsupported = capabilities.keys() - {MEMORY, VIRTUAL_ADDRESS}
    if unsupported:
        raise SigningError("Supply a compatible --profile for " + ", ".join(sorted(unsupported)) + ".")
    if not shutil.which("xcodegen"):
        raise SigningError("--provision needs XcodeGen on PATH. You can also supply --profile.")
    project = work / "provision"
    project.mkdir()
    (project / "main.c").write_text("int main(void) { return 0; }\n")
    (project / "Provision.entitlements").write_bytes(plistlib.dumps(capabilities))
    spec = {
        "name": "NXProvision",
        "targets": {
            "NXProvision": {
                "type": "application",
                "platform": "iOS",
                "deploymentTarget": "16.0",
                "sources": ["main.c"],
                "settings": {
                    "PRODUCT_BUNDLE_IDENTIFIER": bundle_id,
                    "DEVELOPMENT_TEAM": args.team,
                    "CODE_SIGN_STYLE": "Automatic",
                    "CODE_SIGN_ENTITLEMENTS": "Provision.entitlements",
                    "GENERATE_INFOPLIST_FILE": "YES",
                },
            },
        },
    }
    (project / "project.json").write_text(json.dumps(spec))
    run("xcodegen", "generate", "--spec", "project.json", "--quiet", cwd=project)
    destination = f"id={args.device}" if args.device else "generic/platform=iOS"
    flags = ["-allowProvisioningDeviceRegistration"] if args.device else []
    print(f"Asking Xcode to provision {bundle_id} for team {args.team}.", flush=True)
    run("/usr/bin/xcodebuild", "-project", "NXProvision.xcodeproj", "-scheme", "NXProvision",
        "-configuration", "Debug", "-destination", destination, "-derivedDataPath", "build",
        "-allowProvisioningUpdates", *flags, "-quiet", "build", cwd=project)
    profile = project / "build/Build/Products/Debug-iphoneos/NXProvision.app/embedded.mobileprovision"
    if not profile.is_file():
        raise SigningError("Xcode finished without embedding an iOS development profile.")
    return profile


def index_archive(archive):
    members = {}
    for entry in archive.infolist():
        name = entry.filename.rstrip("/")
        parts = name.split("/")
        if not name or any(part in {"", ".", ".."} for part in parts) or "\\" in name:
            raise SigningError(f"Invalid IPA entry {entry.filename!r}.")
        if parts[0] == "__MACOSX":
            continue
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if mode not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise SigningError(f"Unsupported IPA entry type for {entry.filename!r}.")
        path = PurePosixPath(name)
        if path in members:
            raise SigningError(f"Duplicate IPA entry {entry.filename!r}.")
        members[path] = entry
    return members


def app_info(archive, members):
    apps = {PurePosixPath(*path.parts[:2]) for path in members
            if len(path.parts) >= 2 and path.parts[0] == "Payload" and path.parts[1].endswith(".app")}
    if len(apps) != 1:
        raise SigningError("Expected exactly one .app directly inside the IPA's Payload directory.")
    app = apps.pop()
    info_entry = members.get(app / "Info.plist")
    if info_entry is None:
        raise SigningError(f"{app} is missing Info.plist.")
    info = plistlib.loads(archive.read(info_entry))
    platforms = info.get("CFBundleSupportedPlatforms", ["iPhoneOS"])
    if "iPhoneOS" not in platforms:
        raise SigningError(f"{app} is not an iOS device app.")
    executable = info.get("CFBundleExecutable", "")
    if not executable or "/" in executable or app / executable not in members:
        raise SigningError(f"{app} is missing its declared executable.")
    return app, info


def extract(archive, entry, target):
    if entry.is_dir():
        target.mkdir(parents=True, exist_ok=True)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with archive.open(entry) as source, target.open("xb") as output:
        shutil.copyfileobj(source, output, length=4 * 1024 * 1024)
    target.chmod(0o644 | ((entry.external_attr >> 16) & 0o111))


def sign_app(app, bundle_id, profile, work):
    path, fingerprint, entitlements, _, _ = profile
    info_path = app / "Info.plist"
    info = plistlib.loads(info_path.read_bytes())
    if info.get("CFBundleIdentifier") != bundle_id:
        info["CFBundleIdentifier"] = bundle_id
        info_path.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    executable = app / info["CFBundleExecutable"]
    executable.chmod(executable.stat().st_mode | 0o111)
    nested = []
    for item in app.rglob("*"):
        if item.is_dir() and item.suffix in {".app", ".appex", ".xpc"}:
            raise SigningError(f"{item.relative_to(app)} requires separate signing and provisioning.")
        if (item.is_dir() and item.suffix == ".framework") or (item.is_file() and item.suffix == ".dylib"):
            nested.append(item)
    # Finder and file providers can add extended attributes to fresh bundles.
    run("/usr/bin/xattr", "-cr", app)
    for item in sorted(nested, key=lambda entry: len(entry.parts), reverse=True):
        run(CODESIGN, "--force", "--sign", fingerprint, "--timestamp=none", item)
    shutil.copyfile(path, app / "embedded.mobileprovision")
    entitlements_file = work / "sign.entitlements"
    entitlements_file.write_bytes(plistlib.dumps(entitlements))
    run(CODESIGN, "--force", "--sign", fingerprint, "--timestamp=none", "--generate-entitlement-der",
        "--entitlements", entitlements_file, app)
    run(CODESIGN, "--verify", "--deep", "--strict", app)
    if read_entitlements(app) != entitlements:
        raise SigningError("The signed app's entitlements differ from the requested entitlements.")


def save_ipa(root, output, work, overwrite):
    temporary = work / "signed.ipa"
    with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
        for item in sorted(root.rglob("*")):
            archive.write(item, item.relative_to(root).as_posix())
    if overwrite:
        temporary.replace(output)
        return
    # Atomically publish on the output volume and refuse an existing path.
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    if rename(os.fsencode(temporary), os.fsencode(output), 0x00000004):  # RENAME_EXCL
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise SigningError(f"Output already exists at {output}. Use --overwrite or --output.")
        raise OSError(error, os.strerror(error), output)


def parse_args():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=("Examples\n"
                '  python3 nxsign.py "Game.ipa" --inspect\n'
                '  python3 nxsign.py "Game.ipa"\n'
                '  python3 nxsign.py "Game.ipa" --device UDID --install-only\n'
                "\nSee README.md for signing setup and provisioning."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("ipa", type=Path, help="input IPA from nxnative")
    parser.add_argument("--inspect", action="store_true", help="show bundle ID and signing entitlements")
    parser.add_argument("--profile", type=Path, help="explicit iOS development .mobileprovision file")
    parser.add_argument("--identity", help="Apple Development identity name or SHA-1 fingerprint")
    parser.add_argument("--team", help="10-character Apple developer team ID")
    parser.add_argument("--provision", action="store_true", help="allow Xcode provisioning if no profile matches")
    parser.add_argument("--bundle-id", help="bundle ID to use for the signed app")
    parser.add_argument("--increased-memory-limit", action="store_true",
                        help="request Increased Memory Limit for an older IPA that lacks it")
    parser.add_argument("--device", help="install to the device with this hardware UDID")
    parser.add_argument("--install-only", action="store_true", help="install without writing a signed IPA")
    parser.add_argument("-o", "--output", type=Path, help="signed IPA destination")
    parser.add_argument("--overwrite", action="store_true", help="replace an existing signed output")
    args = parser.parse_args()
    if args.team and not re.fullmatch(r"[A-Z0-9]{10}", args.team):
        parser.error("--team expects a 10-character Apple developer team ID.")
    if args.device and not re.fullmatch(r"(?:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})", args.device):
        parser.error("--device expects the hardware UDID shown by xcrun devicectl list devices.")
    if args.provision and (not args.team or args.profile):
        parser.error("--provision requires --team and cannot be combined with --profile.")
    if args.install_only and (not args.device or args.output or args.overwrite):
        parser.error("--install-only requires --device and cannot be combined with output options.")
    return args


def main():
    args = parse_args()
    ipa = args.ipa.expanduser().resolve(strict=True)
    output = None
    if not (args.install_only or args.inspect):
        requested = args.output or ipa.with_name(f"{ipa.stem}.signed.ipa")
        requested = requested.expanduser()
        output = requested.parent.resolve(strict=True) / requested.name
        if output.resolve() == ipa or (output.exists() and output.samefile(ipa)):
            raise SigningError("Choose an output path different from the input IPA.")
        if output.is_dir() or output.is_symlink() or (output.exists() and not args.overwrite):
            raise SigningError(f"Cannot write to {output}. Choose another --output or use --overwrite on a file.")
    if args.profile:
        args.profile = args.profile.expanduser().resolve(strict=True)
    temp_parent = None if args.inspect else (output or ipa).parent
    with tempfile.TemporaryDirectory(prefix=".nxsign-", dir=temp_parent) as temporary, zipfile.ZipFile(ipa) as archive:
        work = Path(temporary)
        members = index_archive(archive)
        app, info = app_info(archive, members)
        bundle_id = args.bundle_id or info.get("CFBundleIdentifier", "")
        if not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", bundle_id):
            raise SigningError("Supply a valid reverse-DNS bundle identifier with --bundle-id.")
        executable = info["CFBundleExecutable"]
        preview = work / "preview"
        extract(archive, members[app / executable], preview / executable)
        original = read_entitlements(preview / executable)
        print(f"Bundle ID: {info.get('CFBundleIdentifier', '(missing)')}", flush=True)
        if args.inspect:
            print(plistlib.dumps(original).decode().strip())
            return
        if args.increased_memory_limit:
            original[MEMORY] = True
        embedded = None
        if app / "embedded.mobileprovision" in members and not args.profile:
            embedded = work / "source.mobileprovision"
            extract(archive, members[app / "embedded.mobileprovision"], embedded)
        profile, reasons = select_profile(args, bundle_id, original, embedded)
        if profile is None and args.provision:
            args.profile = provision(args, bundle_id, original, work)
            profile, reasons = select_profile(args, bundle_id, original, None)
        if profile is None:
            raise SigningError("No usable signing profile for " + bundle_id + ".\n"
                               + "\n".join(reasons)
                               + "\nUse --profile or --provision --team TEAM_ID to obtain one.")
        _, _, entitlements, label, expiration = profile
        print(f"Signing as {entitlements[APP_ID]} using {label} (expires {expiration.date()}).", flush=True)
        if original.get(APP_ID) not in {None, entitlements[APP_ID]} or bundle_id != info.get("CFBundleIdentifier"):
            print("The App ID is changing. iOS may treat this as a separate app with separate saves.", flush=True)
        root = work / "archive"
        print("Extracting IPA…", flush=True)
        for path, entry in members.items():
            extract(archive, entry, root.joinpath(*path.parts))
        sign_app(root / app, bundle_id, profile, work)
        if output:
            print("Writing signed IPA…", flush=True)
            save_ipa(root, output, work, args.overwrite)
            print(f"Signed IPA: {output}", flush=True)
        if args.device:
            print(f"Installing to {args.device}…", flush=True)
            run("/usr/bin/xcrun", "devicectl", "device", "install", "app", "--device", args.device,
                "--timeout", "1800", root / app)


if __name__ == "__main__":
    try:
        main()
    except (SigningError, OSError, ValueError, plistlib.InvalidFileException, zipfile.BadZipFile) as error:
        print(f"nxsign: {error}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
