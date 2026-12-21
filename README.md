# fprint-tpm-authenticator

A FIDO2 security key for Linux that uses the laptop's fingerprint reader and TPM 2.0.

Browsers see it as a security key. Every registration and sign-in is confirmed with
your fingerprint through `fprintd`, and the signing keys are generated inside the TPM
and never leave it. It works with passkeys and with security-key second factors.

## Features

- CTAP 2.1 over CTAPHID: `getInfo`, `makeCredential`, `getAssertion`, `getNextAssertion`,
  `clientPIN` (key agreement and tokens from the fingerprint), `credentialManagement`
  and `selection`
- PIN/UV auth protocols one and two, `pinUvAuthToken` from the fingerprint
- `hmac-secret` extension, for PRF and encryption keys in browsers and password managers
- `credProtect` levels 1 to 3, `largeBlobKey` and `authenticatorLargeBlobs` (4 KiB)
- U2F (CTAP1) registration and authentication, for sites and tools that still use it
- Passkey management from the browser or `fido2-token` (libfido2 1.15 or later): list, rename, delete
- ES256 keys bound to the TPM (`fixedTPM`, non-exportable)
- Discoverable credentials (passkeys), up to 100
- A confirmation window for each operation: it names the site, shows the sensor's
  progress and attempts left, and can cancel the request
- Cancellation from the browser
- Privilege separation: a minimal root broker owns `/dev/uhid`; a system user `fpta`
  holds the TPM access, the secrets and the fingerprint check; the per-user daemon
  only relays and shows the window. Your own programs need no TPM access.

Not implemented: a PIN (the fingerprint is the only user verification), enterprise
attestation, `authenticatorConfig` and fingerprint enrollment over CTAP (enroll with
`fprintd-enroll`).

## Requirements

- TPM 2.0 (`/dev/tpmrm0`)
- A fingerprint reader supported by `libfprint`, with an enrolled finger
  (`fprintd-enroll`, then check with `fprintd-verify`)
- systemd, `tpm2-tss`, `libcbor`, OpenSSL, `fprintd`, Qt 6 (`-DFPTA_BUILD_PROMPT=OFF`
  builds without the window and falls back to notifications)

## Installation

### Arch Linux

Each [release](../../releases/latest) includes `fprint-tpm-authenticator-<version>-aur.tar.gz`
with the PKGBUILD:

```sh
mkdir fpta && tar -xzf fprint-tpm-authenticator-*-aur.tar.gz -C fpta
cd fpta && makepkg -si
```

The same PKGBUILD will be published in the AUR, after which an AUR helper such as
`paru` or `yay` installs it with `paru -S fprint-tpm-authenticator`.

### From source

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr \
      -DCMAKE_INSTALL_LIBEXECDIR=lib
cmake --build build
ctest --test-dir build --output-on-failure
sudo cmake --install build
sudo systemd-sysusers   # creates the fpta user; packages do this themselves
```

On Arch you can instead build a package from the checkout:
`cd packaging/arch && makepkg -si`.

### Enable

```sh
sudo modprobe uhid
sudo systemctl enable --now fpta-broker.socket fpta-signer.socket
systemctl --user enable --now fptad.service
```

Then check the installation:

```sh
fpta-hw-check         # registration, sign-in and wrong-finger rejection
fpta-security-check   # permissions, isolation and hostile input
```

Both need `libfido2`; `fpta-security-check` also needs `python`. Read
[SECURITY.md](SECURITY.md) for what fpta does and does not protect against.

### Upgrading from 0.2.0 or earlier

Earlier releases kept the state in `~/.local/share/fpta` and needed your user in the
`tss` group. Move it to the signer once:

```sh
systemctl --user stop fptad.service
sudo systemctl enable --now fpta-signer.socket
sudo systemctl try-restart fpta-broker.service
sudo fpta-migrate "$USER"
systemctl --user start fptad.service
```

Do not start `fptad` before `fpta-migrate`: the signer would create an empty state,
which `fpta-migrate` refuses to overwrite. After one successful sign-in, remove the
old copy and the TPM access, then log out and back in:

```sh
rm -r ~/.local/share/fpta
sudo gpasswd -d "$USER" tss
```

## Usage

Use any site that supports security keys or passkeys. When the browser asks,
choose **security key** (not phone or QR code) and touch the fingerprint sensor
when the fpta window appears. No physical USB key is needed.

![Confirmation window](docs/prompt.png)

Browsers show a generic security-key or USB icon: Linux browsers have no built-in
platform authenticator, so fpta is offered as an external key. Sites that accept
only platform authenticators may not offer it.

## How it works

```text
browser ─ hidraw ─ uhid ─ fpta-broker ─ fptad ─ fpta-signer ─┬─ TPM 2.0
                          (root)        (you)   (user fpta)  └─ fprintd ─ libfprint
```

- **fpta-broker** creates one HID device on the virtual bus with a fixed FIDO report
  descriptor and relays 64-byte reports. It claims no USB vendor or product ID and
  serves only the user active on the seat.
- **fptad** runs as you. It implements CTAPHID, forwards each request to the signer
  and drives the **fpta-prompt** window over the session bus. It links no TPM, crypto
  or CBOR library and holds no keys.
- **fpta-signer** runs as the system user `fpta`, one process per `fptad`
  connection. It identifies the user by the socket's peer credentials, parses CTAP2
  and U2F, asks `fprintd` to verify that user's finger and signs with the TPM. State
  lives in `/var/lib/fpta/<uid>` and is written atomically. The window only displays
  and cancels; the `fprintd` result alone decides.
- A credential ID contains the TPM-wrapped key and an HMAC over the relying party,
  so IDs from other sites or modified IDs are rejected before the TPM is used.

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Tested

| | |
| --- | --- |
| Hardware | HP ProBook 450 G8, ELAN `04f3:0c5e` reader, Intel TPM 2.0 |
| System | Arch Linux, fprintd 1.94.5 |
| Browser | Brave 1.100 |

The automated tests run libfido2 against the daemon with a software TPM (`swtpm`) and
a scripted `fprintd` on a private D-Bus, also under AddressSanitizer and
UndefinedBehaviorSanitizer. A libFuzzer target covers the CTAP2, U2F and CTAPHID
parsers, and a mutation test disables each security check in turn. See
[docs/TESTING.md](docs/TESTING.md). Reports from other hardware and browsers are
welcome.

## Uninstall

```sh
systemctl --user disable --now fptad.service
sudo systemctl disable --now fpta-broker.socket fpta-broker.service fpta-signer.socket
sudo pacman -R fprint-tpm-authenticator
```

Credentials remain in `/var/lib/fpta`. They become unusable after a TPM clear,
and deleting the directory destroys them. Keep another sign-in method on every
account.

## Related projects

[tpm-fido](https://github.com/psanford/tpm-fido),
[fidorium](https://github.com/edg-l/fidorium),
[cv2-fido](https://github.com/myrtree/cv2-fido),
[Credentials for Linux](https://github.com/linux-credentials).

## License

[GPL-3.0-or-later](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md).
