# Reverse engineering findings: MacDrive 12.1.0.12

Scope: static inspection of the installer to learn the product's high-level architecture.
No binary was executed. No code was decompiled or copied. Nothing here goes into the project's source.

## Method

| Step | Tool | Result |
|---|---|---|
| PE resources of `MacDrive 12.1.0.12 Setup.exe` (SHA-256 `84fe6427…7b3a`) | REA `inspect_pe_resources` | x64 PE, icons + manifest only |
| Packager identification | string scan | WiX v4+ Burn bootstrapper (`.wixburn` section, `wixtoolset.dutil` paths) |
| Containers | carved `MSCF` cabinets at file offsets `0xd5200` (UX, 247 KB) and `0x112850` (payload, 10.2 MB) | Burn manifest + `MacDrive_12_Setup.msi` |
| MSI tables | Python `msilib` read-only queries | File, ServiceInstall, CustomAction, Property |
| MSI files | OLE stream `cab1.cab` → `expand.exe` | 118 files |
| Driver imports and strings | PE import parser, `strings` | see below |
| Decompilation | REA native provider | not available (Ghidra not configured); not needed for architecture |

## Architecture observed

Bundle: chains the .NET 9 runtime and one per-machine MSI (`ProductName` "MacDrive 12", manufacturer OWC).

Kernel mode:

| Binary | Role (evidence) |
|---|---|
| `MDHFS.SYS` (314 KB) | Full NT filesystem driver for HFS+. Imports Cache Manager (`CcInitializeCacheMap`, `CcCopyWrite`), MCB, oplock and notify APIs. Strings for journal replay, `.HFS+ Private Directory Data`, `.journal_info_block`, Apple partition types. |
| `MDAPFS.SYS` (570 KB) | Full NT filesystem driver for APFS. Registers with `IoRegisterFileSystem`. Imports `cng.sys` (`BCryptDecrypt`, `BCryptDeriveKeyPBKDF2`) for encrypted volumes. Event-log strings about containers, volumes, snapshots; "doesn't currently support APFS volumes with checkpoint map trees". Refuses to run beside Paragon APFS. |
| `MDMOUNT.SYS` | Mount filter (`\Device\MacDriveMountFilter`), registers device interfaces. |
| `MDDISK.SYS` | Disk filter: creates `\Device\HarddiskApmVolume%d` for Apple Partition Map disks, talks to `MountPointManager`. |
| `OWCFSEVENTS.SYS` | Filesystem events (FSEvents-like) for a user service. |
| `AppleRAID.sys`, `SoftRAID.sys` | RAID set support. |
| `OWCVirtualDisk.sys` + CBFS Disk | Virtual disk for mounting `.dmg`/disk images. |

User mode: WPF/.NET apps (`MacDrive.exe`, `MDDiskManager.exe`, `MDDiskRepair.exe`, `ApfsSettings.exe`, `MacDrive Disk Image.exe`), two Windows services (`MacDrive12Service`, `OWCFSEventsService`), Explorer shell extension (`MDShell.dll`, `MDVolumeIcons.dll`), APFS formatter (`MDFormatApfs.dll`), licensing/activation, telemetry (Application Insights), updater.

## What this means for macmount

- The value is in two filesystem engines (HFS+ and APFS) plus seamless detection and mounting.
- macmount replaces the kernel drivers with a user-mode mount layer, the disk filters with raw partition reads from a service, and the WPF UI with a Rust tray app.
- Out of scope for v0.1: RAID, formatting, repair, FSEvents, licensing, telemetry.
