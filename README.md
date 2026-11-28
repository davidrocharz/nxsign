# nxsign

Sign, save, and USB-install prebuilt iOS and iPadOS IPAs from [nxnative](https://github.com/seedds/nxnative) on macOS. nxsign uses your Apple Development identity in Keychain and your Xcode signing setup. The Tk desktop interface adds device selection, live install progress, and RomFS sync for `--romfs separate` builds.

## Requirements

- A Mac with Python 3.10 or later and full Xcode with iOS device support. Python 3.14 is the tested version for the desktop interface.
- An Apple developer account, an **Apple Development** certificate with its private key in Keychain, and a compatible iOS development provisioning profile. Add your account in **Xcode → Settings → Apple Accounts**. Use **Manage Certificates** there if you need to create a certificate.
- For USB installs, connect and unlock the device, trust the Mac, and enable [Developer Mode](https://developer.apple.com/documentation/xcode/enabling-developer-mode-on-a-device). The profile must include the device.
- Tk for the desktop interface, XcodeGen for automatic provisioning, and `afcclient` from libimobiledevice for separate RomFS transfers. Install the Homebrew packages for the workflows you use.

```sh
brew install python@3.14 python-tk@3.14
brew install xcodegen
brew install libimobiledevice
```

Check the active Xcode, signing identity, and device UDID in your Terminal.

```sh
xcodebuild -version
security find-identity -v -p codesigning
xcrun devicectl list devices
```

## Desktop interface

Run from the checkout with both scripts in the same directory.

```sh
python3.14 nxsign-ui.py
python3.14 nxsign-ui.py "/path/to/Game.ipa"
```

Choose an IPA, a device, and an action. To save a signed IPA, choose **Save signed IPA** or **Save and install**. If you need a specific identity, team, or bundle ID, open **Signing settings**. The effective bundle ID appears under the selected IPA. You can enable **Let Xcode provision if needed** when choosing a team. Settings and verified RomFS receipts are stored in `~/Library/Application Support/nxsign`.

For a separate RomFS build, choose **Install and sync RomFS**. The UI looks for a matching-size image beside the IPA or under the game’s build directory. You can also select the image yourself. nxsign checks the image’s size and index identity against the IPA’s `romfs.id` before copying. It streams the image over USB into the installed app’s `Documents/romfs.img`, checks available storage when the device reports it, and verifies the staged copy before replacing the previous image.

After a verified transfer, nxsign can reuse the device image on later installs for that device and bundle ID when the IPA’s identity and the recorded device file metadata still match. Use **Force copy** to replace it anyway, **Install IPA only** to leave the image in place, or **Copy RomFS only** to transfer without reinstalling. If the install succeeds and the transfer fails, **Retry RomFS only** applies to the same app and device.

## Command line

```sh
# Show the IPA's bundle ID and requested entitlements.
python3 nxsign.py "Game.ipa" --inspect

# Save Game.signed.ipa beside the input.
python3 nxsign.py "Game.ipa"

# Install without writing a second IPA.
python3 nxsign.py "Game.ipa" --device "$DEVICE_UDID" --install-only
```

Run either script with `--help` for its full options. The signer looks for compatible development profiles in Xcode’s current and legacy caches and in the IPA. Use `--profile /path/to/Development.mobileprovision` to supply one explicitly or `--identity` to select a specific certificate by name or fingerprint. For large builds, allow space for the extracted app and the signed IPA if saving one.

If no matching profile is available, add `--provision` and your team ID. This asks Xcode to provision a temporary project through the developer account configured in Xcode. If Apple rejects the supplied bundle ID, pick a stable ID in your own namespace.

```sh
python3 nxsign.py "Game.ipa" \
  --bundle-id com.example.nxnative.game \
  --team "$APPLE_TEAM_ID" --provision \
  --device "$DEVICE_UDID" --install-only
```

Keep the same effective bundle ID and signing team/App ID prefix for subsequent updates if you want to keep access to the existing save container. A different bundle ID installs as a separate app. When migrating an app signed by another tool, back up its saves first.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| No matching signing identity | `security find-identity -v -p codesigning` should list an Apple Development identity. Make sure the matching private key is available in Keychain. |
| No usable profile | Check the bundle ID, team, signing certificate, device registration, and requested entitlements. Use a compatible profile or opt into Xcode provisioning. |
| Bundle ID unavailable in Xcode | Choose a unique ID you control and keep using it for the same title. |
| Requested entitlement denied | Provision a profile that grants it. This can matter for nxnative builds that request Increased Memory Limit. |
| Device missing | Connect and unlock it, confirm trust and Developer Mode, then refresh the device list. |
| RomFS mismatch or insufficient storage | Use the image from the same build. Leave enough device space for the staged image alongside the existing one. |

The signing workflow targets an IPA with one iOS/iPadOS app and optional embedded frameworks or dylibs.

## Development

The smoke tests use synthetic fixtures and run without an Apple account, connected device, or GUI session.

```sh
python3 -m unittest discover -s tests -v
```

## License and credits

MIT. See [LICENSE](LICENSE). The separate RomFS workflow follows [nxnative](https://github.com/seedds/nxnative), with the applicable upstream notice in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The desktop interface draws visual inspiration from [hekate’s Nyx UI](https://github.com/CTCaer/hekate).
