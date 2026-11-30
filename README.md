# Orchard

**Mac drives, at home on Windows.**

Orchard is a free, open-source app that lets Windows open Mac-formatted disks (APFS and HFS+). Plug in the drive and it appears in File Explorer.

> Status: early development. Not ready for use yet. v0.1 will be read-only.

## Plan for v0.1

- Read APFS and HFS+/HFSX volumes from external drives, SSDs and raw disk images.
- Mount each Mac volume as a drive letter in File Explorer, automatically on plug-in.
- Tray app to see disks, open them and eject them.
- One installer. No kernel driver of our own.

## Licensing

- Filesystem libraries (`crates/vfs`, `crates/partition`, `crates/hfsplus`, `crates/apfs`, `crates/decmpfs`): MIT OR Apache-2.0.
- The Orchard application, service and mount layer: GPL-3.0-or-later (they link WinFsp through winfsp-rs).

Orchard uses [WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos](https://github.com/winfsp/winfsp).

Orchard is an independent project. It is not affiliated with Apple Inc. Mac, APFS and macOS are trademarks of Apple Inc.
