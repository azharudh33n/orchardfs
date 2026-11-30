# Project brief: macmount

## Goal

Build a free, open-source Windows app in Rust that lets users plug in a Mac-formatted disk (HFS+ or APFS) and use it in File Explorer like any other drive.

## Deliverables

1. Public GitHub repository `macmount` with source, README, license and CI.
2. Rust workspace:
   - Filesystem core crates for HFS+/HFSX and APFS (clean-room, from Apple's public specifications).
   - Mount layer that exposes a volume as a Windows drive letter in user mode (no custom kernel driver).
   - Background Windows service that detects Mac disks and mounts them automatically.
   - Tray/desktop app with a modern Windows 11 look to see disks, mount, unmount and eject.
   - CLI tool for power users and for tests (`macmount list`, `ls`, `cp`, `mount`).
3. Windows installer (MSI) that installs everything, including the mount runtime dependency.
4. GitHub Release `v0.1.0` with the installer attached.

## Audience

Windows users who receive or own Mac-formatted external drives, SSDs or disk images and want to read them without paying for commercial tools.
Success: install once, plug in the drive, the files appear in Explorer within a few seconds.

## Constraints

- Language: Rust (stable, x86_64-pc-windows-msvc).
- No kernel driver in v0.1. Kernel drivers need EV/attestation signing and carry high crash risk.
- Clean-room: no code, data or assets from MacDrive or other proprietary products. Reverse engineering was used only to learn the product's high-level architecture (see `re-findings.md`).
- Respect licenses of reference implementations. Do not port GPL code into the project unless the project license allows it.
- Data safety first: v0.1 never writes to Mac volumes.
- No telemetry.

## Definition of Done (v0.1)

1. `cargo build --workspace --release` and `cargo test --workspace` pass on Windows in CI.
2. HFS+ reader passes tests against real images made by `mkfs.hfsplus`: list directories, read files byte-exact (SHA-256 compare), read files with extents overflow, Unicode names, hard links, symlinks.
3. APFS reader passes tests against real images made by `mkapfs` and written with Linux APFS tools: list directories, read files byte-exact, case-insensitive lookup, xattrs.
4. Compressed files (decmpfs zlib/LZVN/LZFSE for HFS+ and APFS) read byte-exact where fixtures can be made; otherwise unit tests with known vectors.
5. Disk detection finds HFS+ and APFS partitions on GPT disks and in raw/`.img`/`.dmg` (raw, uncompressed) image files.
6. Mounted volume works in Explorer: browse, open, copy out, properties show size; write attempts fail cleanly with "write protected".
7. Service auto-mounts a Mac disk on arrival and unmounts on removal; tray app shows status and can eject.
8. MSI installs and uninstalls cleanly on a fresh Windows 11 machine, including the mount runtime.
9. Independent QA report in `org/05-qa-report.md` with PASS/FAIL and evidence for every item above.
10. README explains install, use, limits and safety, with screenshots.

## Assumptions

- Read-only v0.1 is "what is required": safe, covers the main use case (getting files off a Mac disk). Write support is a later milestone behind an explicit opt-in.
- Both HFS+ and APFS are needed in v0.1: modern Macs and SSDs use APFS, older drives and Time Machine disks use HFS+.
- Encrypted APFS (password) is a v0.2 target, unless it fits after the DoD is green.
- Apple RAID, SoftRAID, Fusion drives and Time Machine browsing are out of scope for v0.1.
- Unsigned v0.1 binaries are acceptable for a first public release; code signing is tracked as a follow-up.
- Project name `macmount` is a working name.
