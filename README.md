# irlume-passkey

A software bridge that lets any browser use an [Irlume](https://github.com/archledger/irlume) IR camera as the user check for a passkey.

The bridge creates a virtual FIDO2 security key. Chrome, Firefox, and other browsers already talk CTAP2 to that kind of device. When a site asks for a passkey, the bridge asks `irlumed` for a live IR face match, then signs. It never asks Irlume to release the login password.

Browsers show the device as a security key named **Irlume IR Passkey**. The prompt that usually says to touch the key means: look at the camera.

## What you need

- Linux with `/dev/uhid`
- `irlumed` running, an enrolled face, and the **secure** tier (an IR camera). An RGB-only camera is refused: Irlume limits that tier to the lock screen, and this bridge asks for the greeter class (`login`)
- The seat user can open `/dev/uhid`

Check the current machine:

```sh
irlume-passkey status
```

## Install

Latest release, no Rust toolchain required:

```sh
curl -fsSL https://github.com/sglkc/irlume-passkey/releases/latest/download/install.sh | sh
```

From a checkout, `./install.sh` builds the release binary instead. That needs Rust 1.80 or newer. `~/.local/bin` must be on `PATH`.

The script installs the binary, the udev rule, the `uhid` module, and a systemd user service. Re-running it replaces the binary and restarts the service. Passkeys already in `~/.local/share/irlume-passkey/` are left in place.

```sh
irlume-passkey status
```

The release archive is `x86_64-unknown-linux-gnu`. On another architecture, clone the repo and run `./install.sh`.

## Manual install

```sh
cargo build --release
install -m 755 target/release/irlume-passkey ~/.local/bin/
sudo install -m 644 packaging/70-irlume-passkey.rules /etc/udev/rules.d/
sudo install -m 644 packaging/irlume-passkey.conf /etc/modules-load.d/irlume-passkey.conf
sudo modprobe uhid
sudo udevadm control --reload-rules
sudo udevadm trigger --settle --action=change --name-match=uhid
install -m 644 packaging/irlume-passkey.service "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/"
systemctl --user enable --now irlume-passkey.service
```

`/dev/uhid` is a root-only placeholder until the `uhid` module is loaded. The udev rule puts that node in group `input` and tags it for the active seat. `irlume-passkey run` starts the bridge in the foreground instead of the user service.

In the browser, register or sign in with a passkey and choose the security key. A notification asks you to look at the camera. Irlume's own anti-spoof checks still decide the match.

`irlume-passkey list` shows stored passkeys. `irlume-passkey remove --rp example.com` deletes every passkey for that site.

## How a ceremony works

1. The browser sends `authenticatorMakeCredential` or `authenticatorGetAssertion` over HID.
2. The bridge sends CTAP keepalives so the browser waits out the camera.
3. It calls `irlumed` on `/run/irlume.sock` with `Health`, then `Authenticate` for the current user and service `login`.
4. A grant requires `tier == secure`, a reported IR camera, loaded IR presentation-attack detection, and `granted && live`.
5. The bridge signs with a P-256 key kept in `$XDG_DATA_HOME/irlume-passkey/credentials.json` (mode `0600`).

Silent discovery (`up: false`, used by passkey autofill) does not open the camera. It only lists discoverable credentials. The signature that actually logs you in still requires a face.

Attestation is `none`. There is no PIN. Resetting the authenticator from a FIDO tool wipes the file after a face match.

## Limits

This is a software authenticator. A process running as you can read the key file. The face check stops the bridge from signing, including for someone who is not at the camera. It does not stop a program that copies the file and signs on its own.

`/dev/uhid` is group `input`, mode `0660`, with an extra ACL for the active seat. Anyone in `input` can create a virtual HID device. The face check still gates this bridge.

Linux browsers have no plug-in for a platform authenticator. Sites that request `authenticatorAttachment: "platform"` only, the Windows Hello / Touch ID path, will not offer this device. Sites that accept a security key or leave the attachment unset will.

The vendor id `0x1209` / product id `0xB01A` is a pid.codes test id, not a registered USB product. The AAGUID is `7f3a9c21-4e18-4b6d-9a55-1c0e8d4f2b17`.

## Tests

```sh
cargo test
```

The tests drive the CTAP and CTAPHID state machine and a stand-in for the Irlume socket. They do not open the camera. A browser check needs `/dev/uhid` access, which the udev rule above grants.
