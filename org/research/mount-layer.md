# Research: Windows mount layer and raw disk access (2026-11-30)

Source: Lead Researcher (mount layer) report.

## Recommendation

- WinFsp 2.2 (MSI 2.2.26323, 2026-11-19). Minimum 2.2 (fixes CVE-2026-3006, CVE-2026-7162). Ship the unmodified MSI.
- Rust binding: `winfsp` 0.13.2+winfsp-2.1 (SnowflakePowered/winfsp-rs, GPL-3.0, `FileSystemContext` trait). Alternative MIT binding `winfsp_wrs` 0.4.1 is small (3 stars).
- LocalSystem service opens `\\.\PhysicalDriveN` read-only, parses GPT/APM, mounts each volume at a drive letter. LocalSystem mounts are global (all sessions see them).

## Build notes (`winfsp`)

- `winfsp-sys` runs bindgen every build: needs libclang (`LIBCLANG_PATH`). Present locally at `C:\Program Files\LLVM\bin`.
- Bundled headers/libs by default; WinFsp need not be installed at build time.
- `build.rs`: `winfsp::build::winfsp_link_delayload()`. Runtime: `winfsp_init()`.
- MSRV 1.87.

## Licensing

- WinFsp: GPLv3 + FLOSS exception. Any OSI/FSF-licensed app may link the DLL and bundle the unmodified installer. Conditions: show "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos" + repo link in UI and user docs; no distribution with proprietary software.
- `winfsp` crate is GPL-3.0: any binary linking it is GPL-3.0.

## Install and detect

- `msiexec /i winfsp-2.2.26323.msi /qn /norestart` (admin). Default features `F.Main`, `F.User` suffice.
- Detect: `HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir`; UpgradeCode `{5466A3D8-3AA1-4240-B6A0-3A051940A3EC}`; check `winfsp-x64.dll` version.

## Raw disk

- `CreateFile("\\\\.\\PhysicalDriveN", GENERIC_READ, FILE_SHARE_READ|FILE_SHARE_WRITE, OPEN_EXISTING)`, admin. With `FILE_FLAG_NO_BUFFERING`: sector-aligned offsets, lengths and buffers. Sector size from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`.
- Windows creates no volume for Apple GPT types; read partitions through the PhysicalDrive handle. APM is not parsed by Windows.
- Hot-plug: `CM_Register_Notification` (`CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE`, `GUID_DEVINTERFACE_DISK`), then `CM_Get_Device_Interface_List` for existing disks; `IOCTL_STORAGE_GET_DEVICE_NUMBER` maps interface path to disk number.
- Label via `get_volume_info`. Elevated programs from a WinFsp drive need FileSystemName "NTFS" (WinFsp FAQ).

## Gaps

- `winfsp` crate built against 2.1 SDK; assumed ABI-compatible with 2.2 runtime.
- No recent WinFsp vs Dokany benchmark.
