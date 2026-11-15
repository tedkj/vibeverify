# VibeVerify

Checks that a download is the file you meant to get, and reads certificate files in plain words.

Drop a download on it: VibeVerify hashes it (SHA-256, and SHA-512, SHA-1 or MD5 when you ask),
compares it with the publisher's value (pasted, or from a checksum file next to it), checks a
VibeWare signature with VibeWare's key built in, and reads Windows' code signature and where the
file came from (the Mark of the Web). Drop a folder or a `SHA256SUMS` file to check every file in
it, or make one. Drop a certificate file (PEM, DER, P7B, PFX, CSR or a key) to read it: names,
validity, key, fingerprints, the chain as Windows sees it, and whether a private key matches. It
does not scan for viruses and sends no hash anywhere. It is written in Rust with a native Slint
interface, with no browser engine inside: one small exe.

From a command prompt, `VibeVerify.exe <file> [expected-hash]` opens the check, and
`VibeVerify.exe --check <file|folder|SHA256SUMS>` checks without a window and says how it went in
its exit code (`--help` lists them).

## What it keeps on your PC

- Settings and the publisher keys you add, in `%APPDATA%\com.tedkj.vibeverify`.
- A checksum file only where you save one.
- The installer adds a Start menu shortcut, a "Send to" entry in Explorer and an entry in Installed
  apps. Uninstalling removes them and the app, and leaves your settings where they are.

## What it connects to

Everything happens on this computer, with two exceptions, both only when you press them:

- **Look online** in the certificate view lets Windows fetch a certificate's missing issuers.
- **Check this install** in About fetches VibeVerify's signed release list from getvibeware.com to
  compare your install with it.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeverify/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeVerify.exe and its uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (right-click the file, Properties, Digital Signatures). The certificate is new, so
Windows SmartScreen may still warn before it runs. Compare the installer's SHA-256 with the one in
`SHA256SUMS.txt` on the release page (or drop it on VibeVerify, once you have it):

```powershell
Get-FileHash .\VibeVerify_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeverify.exe`. `vendor/` holds Slint's `i-slint-core` 1.18.1
with one small repaint fix; `vendor/README.md` says what changed and why.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeVerify_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository. The script checks that whole folder
against a pinned hash before it runs anything from it. `installer\notices.ps1` writes
`THIRD-PARTY-NOTICES.txt` for each build (every crate the app links, with its licence text), and
the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
