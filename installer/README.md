# Orchard installer

This folder makes the Windows installer for Orchard with WiX Toolset v6.

| Output | What it is |
|---|---|
| `dist/Orchard-<version>-x64.msi` | The Orchard MSI. Per-machine, x64. Needs WinFsp 2.2 or later. |
| `dist/OrchardSetup-<version>-x64.exe` | The setup program for users. It installs WinFsp (if needed) and then the Orchard MSI. |

Give users `OrchardSetup-<version>-x64.exe`. Use the MSI only for managed deployment (Intune, Group Policy, `msiexec`), after WinFsp is installed.

## Files

| File | Purpose |
|---|---|
| `Orchard.wxs` | The MSI package. |
| `Bundle.wxs` | The Burn bundle (`OrchardSetup.exe`). |
| `build.ps1` | Builds the binaries, gets WinFsp, builds and validates the MSI, builds the bundle. |
| `License.rtf` | License page of the MSI and of the setup program. It includes the WinFsp notice. |
| `THIRD-PARTY-NOTICES.txt` | Installed next to the binaries. WinFsp notice and the licenses of the main Rust crates. |
| `deps/` | Downloaded WinFsp MSI. Not in git. |

## Build

Requirements:

- Windows 10 or 11, x64.
- PowerShell 7.2 or later (`pwsh`).
- Rust stable (MSVC) and LLVM. Set `LIBCLANG_PATH` (for example `C:\Program Files\LLVM\bin`). `winfsp-sys` runs bindgen.
- .NET SDK 8 or later and WiX v6:

  ```powershell
  dotnet tool install --global wix --version 6.0.2
  ```

  `build.ps1` adds the WiX extensions it needs (`WixToolset.Util.wixext`, `WixToolset.UI.wixext`, `WixToolset.BootstrapperApplications.wixext`) with the same version as `wix`.

Build:

```powershell
pwsh installer/build.ps1
```

The script does these steps:

1. Reads the version from `[workspace.package]` in the root `Cargo.toml`.
2. Runs `cargo build --release -p orchardfs-cli -p orchardfs-service -p orchardfs-app`. A package that is not in the workspace yet gives a warning. A missing binary then stops the build.
3. Downloads `winfsp-2.2.26323.msi` from the WinFsp GitHub release `v2.2` into `installer/deps/` and checks its SHA-256 (`36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19`). A wrong hash stops the build.
4. Builds the MSI and runs `wix msi validate` (ICE checks).
5. Builds the bundle.

Intermediate files go to `target/installer/`. Outputs go to `dist/`.

Options:

| Option | Effect |
|---|---|
| `-Stub` | Local test of the installer only. Missing binaries and icons are replaced with placeholders. Output names end in `-stub`. Do not install or ship a stub build: the placeholder service cannot start. |
| `-SkipCargo` | Use the binaries that are already in `target/release`. |
| `-SkipValidation` | Do not run `wix msi validate`. |
| `-ExpectVersion <v>` | Stop when the `Cargo.toml` version is not `<v>`. The release workflow uses it to check the tag. |

`wix msi validate` suppresses ICE43 and ICE57. These checks expect a per-user Start menu. The package is per-machine only (`ALLUSERS=1`), so the shortcut goes to the all-users Start menu and a file key path is correct.

### MSI version

The MSI `ProductVersion` is the `Cargo.toml` version without a pre-release or build suffix (`0.2.0-rc.1` gives `0.2.0`). File names keep the full version. Windows Installer compares only the first three fields, so increase the patch number for each public release.

## Identifiers

Do not change these values. Windows uses them to find an earlier installation and upgrade it.

| What | Value |
|---|---|
| MSI UpgradeCode | `{467E8309-2377-4A70-8B2E-8A539EC751CD}` |
| Bundle UpgradeCode | `{7F1436CA-7AE8-473C-9060-688DE5DF48BD}` |
| Windows service name | `OrchardService` |
| AppUserModelID | `Orchard.App` |
| WinFsp UpgradeCode (detection only) | `{5466A3D8-3AA1-4240-B6A0-3A051940A3EC}` |

## What gets installed

`OrchardSetup.exe`:

1. Looks for an installed WinFsp (any product with the WinFsp UpgradeCode). If WinFsp 2.2 or later is installed, it skips WinFsp. Otherwise it installs the bundled, unmodified `winfsp-2.2.26323.msi` silently with its default features. WinFsp keeps its own entry in Settings > Apps.
2. Installs the Orchard MSI. The MSI has no own entry in Settings > Apps; the entry is "Orchard" (the bundle).
3. Shows a "Launch" button at the end that starts the Orchard app.

The setup window title is "Orchard Setup". The bundle name (in Settings > Apps) is "Orchard".

The Orchard MSI installs:

| Item | Location or value |
|---|---|
| `orchard.exe` (CLI), `orchard-service.exe`, `orchard-app.exe` | `C:\Program Files\Orchard\` |
| `orchard.ico`, `orchard-drive.ico` (drive icon that the service uses) | `C:\Program Files\Orchard\` |
| `LICENSE-GPL.txt`, `LICENSE-MIT.txt`, `LICENSE-APACHE.txt`, `THIRD-PARTY-NOTICES.txt` | `C:\Program Files\Orchard\` |
| Windows service `OrchardService` ("Orchard Service") | LocalSystem, automatic start, started at install. Restarts after the first and second failure (10 s delay, counter resets after 1 day). |
| Start menu shortcut "Orchard" | All-users Start menu, target `orchard-app.exe`, AppUserModelID `Orchard.App` (needed for toast notifications) |
| System `PATH` entry | `C:\Program Files\Orchard\`. Optional feature "Add to PATH", on by default. |
| Registry | `HKLM\SOFTWARE\Orchard`: `InstallDir`, `Version`, `AddedToPath` |
| Add/Remove Programs data | Orchard icon, links to https://github.com/azharudh33n/orchardfs |

The MSI stops when WinFsp is not installed (launch condition on `HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir`). The minimum WinFsp version (2.2) is enforced by the bundle, not by the MSI.

### Command-line options

```powershell
# Silent install, without the PATH entry
OrchardSetup-0.1.0-x64.exe /quiet /norestart AddToPath=0

# MSI only (WinFsp must be installed first)
msiexec /i Orchard-0.1.0-x64.msi /qn ADD_TO_PATH=0
msiexec /i Orchard-0.1.0-x64.msi /qn INSTALLFOLDER="D:\Apps\Orchard"
```

The interactive MSI shows a feature tree with the "Add to PATH" feature and the install folder.

### Autostart of the app

The installer does not add a `Run` entry. The Orchard app registers its own per-user autostart (`tauri-plugin-autostart`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) on first start, and the user can turn it off in the app. Reasons: each user can choose, and the app can turn autostart off without admin rights.

Consequence: after an uninstall, a user's `Run` value can stay and point to a removed file. Windows ignores it. The app should remove its `Run` value when the user turns autostart off.

## Upgrade

A newer MSI or bundle replaces the old version (MajorUpgrade). The old version is removed first. The service is stopped before files are replaced. A custom install folder is kept (read from `HKLM\SOFTWARE\Orchard\InstallDir`). Installing an older version over a newer version is blocked.

## Uninstall

Remove "Orchard" in Settings > Apps (or run `OrchardSetup.exe /uninstall`). This:

- stops and removes the `OrchardService` service,
- removes the files, the Start menu shortcut, the `PATH` entry and `HKLM\SOFTWARE\Orchard`.

WinFsp stays installed, because other programs can use it. Remove it separately in Settings > Apps ("WinFsp 2026") if no other program needs it.

Drive icons: when the service mounts a volume, it writes `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\DriveIcons\<letter>`. The service must remove these keys when it unmounts a volume and when it stops (this is the service's job, not the installer's). Uninstall stops the service before it removes it, so no keys stay when the service does this correctly.

## Licenses and notices

- Orchard app, service and CLI: GPL-3.0-or-later (`LICENSE-GPL`). Filesystem libraries: MIT OR Apache-2.0.
- WinFsp is used under its FLOSS exception. The license page of the installer and `THIRD-PARTY-NOTICES.txt` show: "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos", https://github.com/winfsp/winfsp.
- `THIRD-PARTY-NOTICES.txt` lists the main crates. Replace it with a generated full list (for example with `cargo about`) before v1.0.

## Release

`.github/workflows/release.yml` runs on a `v*` tag. It runs `build.ps1 -ExpectVersion <tag without v>`, writes `SHA256SUMS.txt` and creates a draft GitHub Release with the MSI, the setup program and the checksums. Review the draft and publish it by hand.

Code signing is not set up. The workflow has a disabled placeholder step for SignPath Foundation that lists the signing order: binaries, then the MSI, then the bundle engine (`wix burn detach` / `wix burn reattach`), then the bundle. Unsigned installers get SmartScreen warnings.

## Test before a release

Do these on a clean Windows 11 virtual machine, not on a development computer:

1. Install with `OrchardSetup.exe`. Check: WinFsp installed, `OrchardService` running, Start menu shortcut, `orchard` works in a new terminal.
2. Run `OrchardSetup.exe` again on a machine that has WinFsp 2.2 or later. Check that WinFsp is skipped (log in `%TEMP%\Orchard_*.log`).
3. Install a newer build over an older one. Check the upgrade.
4. Uninstall. Check that files, service, `PATH` entry and `HKLM\SOFTWARE\Orchard` are removed and WinFsp stays.
