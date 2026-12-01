<p align="center">
  <img src="assets/brand/hero.png" alt="Orchard: Mac drives, at home on Windows." width="100%">
</p>

# Orchard

**Mac drives, at home on Windows.**

Orchard is a free, open-source app that lets Windows open Mac-formatted drives. Plug in an APFS or Mac OS Extended (HFS+) drive and it appears in File Explorer with its own drive letter, like any other drive.

[Download the latest release](https://github.com/azharudh33n/orchardfs/releases/latest) · [Report a problem](https://github.com/azharudh33n/orchardfs/issues)

> **v0.1 is read-only.** You can open, copy and preview everything on a Mac drive. Orchard never writes to it, so it cannot damage your data.

## Features

- **APFS**: including case-sensitive volumes, multiple volumes per container, and compressed files.
- **Encrypted APFS**: unlock software-encrypted volumes with their password.
- **Mac OS Extended (HFS+ / HFSX)**: journaled and case-sensitive volumes, hard links, compressed files.
- **Automatic**: Orchard mounts Mac drives as soon as you plug them in, and shows a notification.
- **Safe removal**: eject from the tray menu or use Windows "Safely Remove Hardware".
- **Disk images**: open raw `.img`, `.iso` and read/write `.dmg` images from the command line.
- **Explorer integration**: drive letter, volume name and Orchard drive icon in "This PC".
- **No telemetry.** Orchard sends no telemetry, and the Orchard service makes no network connections. The app window runs in Microsoft Edge WebView2, which can contact Microsoft for its own updates.

<p align="center">
  <img src="assets/screenshots/drives-light-100.png" alt="Orchard window listing Mac drives" width="48%">
  <img src="assets/screenshots/drives-dark-100.png" alt="Orchard window in dark mode" width="48%">
</p>

## Install

1. Download `OrchardSetup-<version>-x64.exe` from [Releases](https://github.com/azharudh33n/orchardfs/releases/latest).
2. Run it and follow the steps. Setup also installs [WinFsp](https://winfsp.dev), which Orchard uses to show drives in Explorer, if it is not already installed.
3. Plug in a Mac drive.

Requirements: Windows 10 (22H2) or Windows 11, 64-bit (x64).

Early releases are not code-signed yet. Windows SmartScreen can show "Windows protected your PC". Select **More info**, then **Run anyway**. Check the file against `SHA256SUMS.txt` on the release page if you want to be sure it is the original.

## Use

- **Open a drive**: plug it in. It appears in File Explorer under "This PC". The Orchard tray icon shows the drive letter.
- **Encrypted APFS drive**: open Orchard from the tray, select **Unlock…** and type the volume password. Orchard does not store the password.
- **Eject**: right-click the tray icon and select **Eject**, or select **Eject** in the Orchard window. Orchard unmounts the drive's volumes, then asks Windows to eject the drive. When Windows refuses (for example, a program still uses the drive), Orchard shows the reason and mounts the volumes again after about 15 seconds. You can also use "Safely Remove Hardware".
- **Settings**: turn off automatic mounting, show hidden Mac files, or start Orchard at sign-in.
- **Uninstall**: remove "Orchard" in Settings > Apps. This removes the service, the program files and the PATH entry. WinFsp stays installed, because other programs can use it. The app's WebView2 data in `%LOCALAPPDATA%\Orchard.App` stays, and the settings and logs in `C:\ProgramData\Orchard` can stay. Delete these folders if you do not need them.

### Command line

Setup adds `orchard.exe` to your PATH.

```powershell
orchard list                          # Mac volumes on all disks (run as Administrator)
orchard ls disk:2 /Users -l           # list a folder on physical disk 2
orchard cp disk:2 /Photos D:\Photos -r
orchard info backup.img               # volumes in a disk image
orchard mount backup.img --letter M   # mount an image until Ctrl+C
```

## Limitations

- Read-only in v0.1. Write support is planned and will be opt-in.
- Compressed `.dmg` images (UDZO, ULFO, sparse bundles) are not supported yet. Convert them on a Mac with `hdiutil convert image.dmg -format UDRW -o image-rw.dmg`.
- Hardware-encrypted internal drives of Macs with a T2 chip or Apple silicon cannot be decrypted off the Mac.
- Fusion drives, Apple RAID and SoftRAID sets are not supported.
- Symbolic links appear as small text files that contain the link target.
- Resource forks and extended attributes are not shown in Explorer or by the command line.
- An unlocked encrypted volume is visible only to the Windows user who unlocked it (and administrators). Unmounting it locks it again. Other Mac volumes are visible to every user signed in to the PC, like a USB stick.
- Explorer shows the file system as `APFS` or `HFS+`. Some programs that expect NTFS may refuse to run files from the drive when elevated.
- Orchard honors your organization's removable storage policy (`Deny_All`, removable disk `Deny_Read`).

## How it works

| Part | What it does |
|---|---|
| `crates/hfsplus`, `crates/apfs`, `crates/decmpfs` | Readers written from Apple's public specifications (TN1150, Apple File System Reference). GPL implementations were not copied. |
| `crates/partition`, `crates/engine` | Find Mac volumes on GPT, Apple Partition Map and MBR disks |
| `crates/winmount` | Presents a volume to Windows through WinFsp, read-only |
| `crates/service` | Background service: detects drives, mounts, unlocks, releases drives for eject |
| `app/` | Tray and desktop app (Tauri) |
| `installer/` | WiX setup that installs everything |

Everything runs in user mode. Orchard installs no kernel driver of its own.

## Build from source

Requirements: Rust (rustup installs the version in `rust-toolchain.toml`), LLVM (for `libclang`), and for the installer the WiX 6 .NET tool and cargo-about (`cargo install cargo-about --locked --features cli --version 0.9.3`).

```powershell
cargo test --workspace --locked
cargo build --release --locked -p orchardfs-cli -p orchardfs-service -p orchardfs-app
pwsh installer\build.ps1
```

`build.ps1` also regenerates `installer/THIRD-PARTY-NOTICES.txt`, the license notices of all crates in the shipped programs.

Tests use real disk images made on macOS (`tests/fixtures`, generated by `scripts/fixtures`).

## License

- Filesystem libraries (`crates/vfs`, `partition`, `hfsplus`, `apfs`, `decmpfs`, `engine`, `windisk`, `ipc`): [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
- Orchard app, service, CLI and mount layer: [GPL-3.0-or-later](LICENSE-GPL).
- These programs link the `winfsp` and `winfsp-sys` crates, which are GPL-3.0-only. So the released programs are distributed under GPL-3.0 (version 3 only).
- Third-party licenses: [`installer/THIRD-PARTY-NOTICES.txt`](installer/THIRD-PARTY-NOTICES.txt). Setup installs this file next to the programs.

Orchard uses [WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos](https://github.com/winfsp/winfsp).

Orchard is an independent project and is not affiliated with, endorsed by, or sponsored by Apple Inc. Apple, Mac, macOS and APFS are trademarks of Apple Inc.
