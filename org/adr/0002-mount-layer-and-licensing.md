# ADR 0002: WinFsp mount layer and per-crate licensing

Status: accepted (2026-11-30)

## Decision

- Mount layer: WinFsp >= 2.2 via the `winfsp` crate (winfsp-rs, GPL-3.0).
- Library crates (`vfs`, `partition`, `hfsplus`, `apfs`, `decmpfs`): `MIT OR Apache-2.0`, so other projects can reuse the filesystem readers.
- Crates that link WinFsp (`winmount`, `service`, `cli` if it mounts) and the shipped application: `GPL-3.0-or-later`.
- The installer bundles the unmodified WinFsp MSI. The app's About screen and README show "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos" with a link to https://github.com/winfsp/winfsp.

## Why

- WinFsp is the most active and fastest user-mode filesystem layer on Windows and gives real global drive letters. Dokany has no 2026 release; ProjFS and Cloud Files cannot present a non-NTFS drive.
- `winfsp` is the best-maintained binding. Its GPL-3.0 license only affects binaries that link it; the format readers stay permissive.

## Consequences

- Builds need libclang (bindgen). CI installs or locates LLVM.
- Release binaries are GPL-3.0-or-later; README states this.
