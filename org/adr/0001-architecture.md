# ADR 0001: Architecture

Status: accepted (2026-11-30)

## Decision

User-mode stack, read-only v0.1, Rust workspace:

| Crate | Role |
|---|---|
| `crates/vfs` (`macmount-vfs`) | `BlockDevice` and read-only `Filesystem` traits, `FileDevice`, `SubDevice`, `resolve_path` |
| `crates/partition` | Find HFS+/HFSX/APFS volumes on GPT, APM, MBR or bare devices |
| `crates/hfsplus` | HFS+/HFSX reader implementing `Filesystem` |
| `crates/apfs` | APFS container + volume reader implementing `Filesystem` |
| `crates/decmpfs` | Shared decmpfs decoding (zlib, LZVN, LZFSE) for both filesystems |
| `crates/winmount` | Adapter from `Filesystem` to the user-mode mount layer (see ADR 0002) |
| `crates/cli` (`macmount`) | `list`, `ls`, `cat`, `cp`, `mount` commands |
| `crates/service` | LocalSystem service: disk arrival, raw disk access, auto-mount, named-pipe IPC |
| `app/` | Tauri 2 tray app, Windows 11 look |
| `installer/` | WiX v6 MSI + Burn bundle chaining the mount runtime |

## Rules

- Filesystem crates take a `BlockDevice` and never write to it.
- Filesystem crates are platform-independent and testable on any OS.
- Dirty HFS+ journal: replay into an in-memory overlay, never to disk.
- Clean-room from Apple specs. No porting of GPL/LGPL/CPL code.

## Why

- Kernel drivers need EV/attestation signing and can crash the system.
- A trait boundary lets three engineers work in parallel and lets the CLI test everything without mounting.
