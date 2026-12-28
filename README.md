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
- Its command line's background runs (`VibeVerify-cli.exe start check|sums`) keep their run files,
  locks and temporary files in `%LOCALAPPDATA%\com.tedkj.vibeverify\runs` (run files go after 30
  days). A finished run's file holds the paths it checked.
- The installer adds a Start menu shortcut, a "Send to" entry in Explorer and an entry in Installed
  apps. Uninstalling removes them and the app's files in its install folder. It leaves
  `%APPDATA%\com.tedkj.vibeverify` (your settings and keys) and `%LOCALAPPDATA%\com.tedkj.vibeverify`
  (the command line's run files), so a reinstall finds them. A `VibeVerify-data` folder beside the
  exe stays too, and the uninstaller says where it is. Delete those folders if you want them gone.
- Run from a USB stick (or with a file named `portable` next to the exe) it keeps all of that in
  `VibeVerify-data` beside the exe instead: settings and keys in `config`, the run files in
  `local`. Nothing goes to the PC's profile or registry then, but Windows still records that a
  program ran (Prefetch, recent-programs lists) and the folders its file dialogs opened. A copy on
  the drive that holds Windows or your AppData folder is never taken for a stick: only a file
  named `portable` makes it portable. The keys
  you trust travel with the stick: anyone who holds a stick that can be written can add a key to
  that list, as anyone who can write your profile can, only more easily. A stick that cannot be
  written keeps the settings and keys it has, and changes last until VibeVerify closes.

## What it connects to

Everything happens on this computer, with three exceptions. The first two happen only when you
press them:

- **Look online** in the certificate view lets Windows fetch a certificate's missing issuers.
- **Check this install** in About fetches VibeVerify's signed release list from getvibeware.com to
  compare your install with it. It does not ask whether the signing certificate was revoked, since
  that would need the network. It compares each file with the signed release list instead. An old
  copy of that list can hide that a newer version exists. It cannot make a changed file pass.
- **Windows' code signature check**, which runs on every file you drop, takes revocation lists and
  missing certificates from Windows' cache only. Windows' own automatic root-certificate update is
  not switched off for that check, though, and may contact Windows Update.

## From a script or an AI agent

`VibeVerify-cli.exe`, installed beside `VibeVerify.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeVerify`), is VibeVerify for scripts and AI agents: a console program
that answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command
line), so `$x = & VibeVerify-cli.exe check .\download.iso` in PowerShell waits for it and captures
the answer. `VibeVerify-cli.exe help` describes every command, option, field and error code, so an
agent that has never seen VibeVerify can use it from that alone. Every answer says whether the
command line ran `elevated` (it never elevates itself). `--out <file.json>` also writes the
document to a file, on every outcome but a wrong command line; it is refused before any work when
its name does not end in `.json`, when its folder does not exist, when it would land in
VibeVerify's own data folders (or, elevated, in Windows, Program Files or a Startup folder), or
when a file is already there (unless `--overwrite`). A refusal carries a word in `error.state`,
never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `check <file\|folder\|list>... [--expect <hash>] [--algo sha512\|sha1\|md5]... [--private] [--limit 50] [--download-online]` | The window's checks: hashes against a value given or a checksum file beside it, a minisign signature, Windows' code signature, where the file came from; a folder or a checksum list checks every file the list names |
| `cert <file> [--key <file>] [--limit 20] [--password-stdin] [--online]` | A certificate file in facts: names, validity, key, usages, fingerprints, each chain as Windows builds it (offline unless `--online`, the window's Look online), and whether a private key belongs to it |
| `sums <folder> [--replace] [--download-online]` | Writes `SHA256SUMS` for a folder, as the window's Create does; replaces an existing one only with `--replace` |
| `keys [add <name> --key <RW...>\|--stdin] [remove <key id>]` | The minisign keys VibeVerify trusts: its own and the ones you added; `add` and `remove` change that list as the window's Keys… does |
| `start check\|sums ...`, `status <id>`, `stop <id>`, `runs` | The same in the background for big folders (at most 4 at once), its answer so far, ending it early, and the list |

A background run (`start`) leaves the terminal's job when the job allows it, so it keeps running
after the terminal closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old file is
gone once the run starts.

A verdict is an answer, not an error: `ok` is true and `verdict.code` keeps `VibeVerify.exe
--check`'s numbers (0 verified, 1 failed, 2 nothing to check against, 3 intact but not verified),
with a `reason` word. `proof` says what a match proves: `given` only that the file is the one the
value you passed is for (not who made it: a hash from the same page as the download proves only
that it arrived whole), `signed_list` a checksum list signed with a key you trust, `unsigned` a
list without a signature that counts, `weak` MD5 or SHA-1.

A real run, trimmed where it says `...`:

```text
> VibeVerify-cli.exe check ...\files\one.txt --expect ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
{
  "app": "vibeverify",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "check",
  "ok": true,
  "result": {
    "summary": "one.txt: verified against the value given only (a match says nothing about who made it).",
    "verdict": {
      "code": 0,
      "word": "verified",
      "reason": "given_match"
    },
    "proof": "given",
    "keys_unreadable": false,
    "withheld": [
      "host_url_path",
      "referrer_url_path"
    ],
    "targets": [
      {
        "kind": "file",
        "path": "C:\\...\\files\\one.txt",
        "size": 3,
        ...
        "hashes": {
          "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        },
        ...
        "windows": {
          "state": "not_signable",
          ...
          "revocation_checked": false
        },
        "from": null,
        ...
      }
    ],
    "items_total": 0,
    "more": false
  }
}
```

It judges signatures only with VibeVerify's built-in key and the keys you trust (added in the
window or with `keys add`): a key file beside a download or inside a list is never used.
`keys add` takes the publisher's key only from `--key` or standard input and names the key id it
now trusts; it saves the list in the window's settings the window's way (read afresh, one change,
written whole), and never writes over a settings file it cannot read. A PFX that needs a password
opens with `--password-stdin`, the password read from standard input (never an argument, never
shown or kept); without it, `needs_password`. Where a file came from (its download mark) is given
as scheme and host only, the rest of the address with `--private` (never the query, where a
pre-signed link's token sits). It never takes a `\\server\share` path, not even on a server with a
drive letter mapped to it (use the drive letter), never follows a path in a checksum list out of the
list's folder, never reads a symbolic link or junction (a target, a listed file, a checksum or
signature file beside a download, a certificate or key file: each is refused first), reads a cloud
file that is not on this PC only with `--download-online` (Windows then downloads it), never opens
a window or Explorer, never asks for administrator rights, and sends nothing over the network
itself: certificate chains are built fully offline unless `--online` (then Windows may fetch from
the addresses the certificate itself names, as the window's Look online), and Windows'
code-signature check takes revocation lists and missing certificates from its cache only; Windows'
own automatic root-certificate update is not switched off for that check and may contact Windows
Update (help says so). With VibeVerify's own folders on a server, `check` and `keys` run with the
built-in key alone and say so, and `sums` never writes into those folders (`own_folder`). `VibeVerify.exe` itself is unchanged, its `--check` included.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeverify/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeVerify.exe, VibeVerify-cli.exe and the uninstaller are code signed by "Open
Source Developer Ted Kenneth Johansen" (right-click the file, Properties, Digital Signatures). Compare the installer's
SHA-256 with the one in `SHA256SUMS.txt` on the release page (or drop it on VibeVerify, once you
have it):

```powershell
Get-FileHash .\VibeVerify_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeVerify_<version>_x64-portable.zip`, on the same release page:
the same two signed exes with a file named `portable` beside them, and no installer. Unzip it
anywhere and start `VibeVerify.exe`; it keeps what it saves in `VibeVerify-data` next to the exe.
Its SHA-256 is in `SHA256SUMS.txt` as well. The Send to entry comes with the installer only.

## Building from source

You need Rust 1.99.1 on Windows (the MSVC target). `rust-toolchain.toml` pins that version, so
rustup fetches it for you.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeverify.exe`, its command line at
`target\release\vibeverify-cli.exe`. Slint is used as published
(`vendor/README.md` says why the patched copy it once carried is gone).

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities, and a
handful of "unmaintained" notices for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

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
