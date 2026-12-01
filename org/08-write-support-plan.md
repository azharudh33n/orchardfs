# Plan: write support (v0.2 and later)

Status: proposed (2026-12-01)

## Goal

Let users change files on Mac drives from Windows (create, edit, delete, rename, move) without ever leaving the drive in a state that macOS reports as damaged.

## Principles

1. **Opt-in, per volume.** Read-only stays the default. The user turns on writing in Settings and confirms it per volume, with a backup warning.
2. **Refuse when unsure.** Any volume feature we do not fully support mounts read-only, with the reason shown.
3. **macOS is the judge.** Every write test ends with Apple's own `fsck_hfs` / `fsck_apfs` on a macOS runner, then mounting the image with `hdiutil` and comparing files to the expected result.
4. **Crash-safe.** Power loss or unplugging at any moment must leave a volume that macOS repairs automatically (journal replay) without data loss of committed changes.

## Scope by release

| Release | Scope |
|---|---|
| v0.2.0-beta | HFS+ and HFSX write, journaled and non-journaled, experimental label |
| v0.2.0 | HFS+ write stable after a beta period with no corruption reports |
| v0.3 (decision after a spike) | APFS write (unencrypted, non-sealed, no snapshots on the volume) |
| Later | APFS write with snapshots present, encrypted APFS write |

Why HFS+ first: its on-disk structures are in-place B-trees plus a journal whose format Orchard already reads. APFS is copy-on-write: every change needs new B-tree nodes, object map updates, space manager and reaper bookkeeping and a new checkpoint. A mistake there can make the whole container unreadable. Paragon and Apple are the only mature APFS writers; `linux-apfs-rw` is still experimental.

## HFS+ write design

### Operations

- Create, delete file and folder; write, extend, truncate; rename and move; set times and Finder hidden flag; symlinks shown as files stay read-only.
- Writing to a compressed file: decompress, write uncompressed, clear `UF_COMPRESSED`, remove `com.apple.decmpfs` and the resource fork.
- Hard links: writes go to the link target (`iNode<n>`); deleting one link updates the link count.
- Extended attributes and resource forks: read-only in v0.2 (Windows has no direct equivalent in Explorer).

### Structures to maintain

- Allocation bitmap file: allocate contiguous runs first, track free block count.
- Catalog B-tree: insert, delete, node split and merge, index updates, header node (free nodes, leaf records), map nodes when the tree grows; thread records; folder valence and folder count.
- Extents overflow B-tree for files with more than 8 extents.
- Volume header and alternate header: free blocks, next catalog ID, file and folder counts, write count, modify date, `lastMountedVersion`, attributes (unmounted bit cleared while mounted, set on clean unmount).
- Names: Windows NFC names converted to TN1150 decomposition; case-insensitive uniqueness on HFS+, binary on HFSX; Orchard's private-use mapping reversed (`U+F03A` back to `:`).
- HFS+ has no sparse files: extending zero-fills new blocks.

### Journaling

- Journaled volumes: every metadata change goes through a journal transaction (block list + blocks), flushed before the in-place writes, then the journal start advanced. Orchard already parses and replays this format; the writer is its mirror.
- File data is written before the transaction that makes it reachable (ordered mode).
- Non-journaled volumes: careful write order plus the "unmounted cleanly" bit; macOS runs `fsck_hfs` on them after an unclean unmount.
- Open decision (research task R1): the `lastMountedVersion` signature Orchard writes, and whether macOS trusts a journal written by a non-Apple implementation. Paragon's behavior is the reference.

### Refuse writing when

Volume not cleanly unmounted and journal not replayable; journal on another device; HFS wrapper volumes; Time Machine backup volumes (`Backups.backupdb`, `.com.apple.timemachine.supported`); allocation block size not a multiple of 512; any B-tree with features we do not parse; disk is a dirty mirror member (Apple RAID); fewer than 1% free blocks.

## Windows integration

- `crates/vfs`: new `WritableBlockDevice` (write, flush) and `FilesystemMut` trait. Read-only volumes keep today's code path.
- `crates/windisk`: write handle with `FSCTL_LOCK_VOLUME` not applicable (Windows creates no volume), so exclusive access is enforced by the service: one writable mount per disk, raw disk opened `GENERIC_READ | GENERIC_WRITE` only for that mount.
- `crates/winmount`: WinFsp write callbacks (`create`, `overwrite`, `write`, `set_file_size`, `rename`, `set_basic_info`, `set_delete`, `cleanup`, `flush`); conservative caching; flush on unmount, eject and service stop.
- Service: writable mount only after explicit user consent stored per volume UUID; flush and clean unmount on Eject, Safely Remove, shutdown (`SERVICE_CONTROL_PRESHUTDOWN`), and sleep (`PBT_APMSUSPEND`).
- App: Settings toggle "Allow writing to Mac drives (experimental)", per-volume "Mount with write access" with a backup warning, badge "Read-only" / "Writable" on every volume.

## Verification

| Layer | Method |
|---|---|
| Unit | B-tree insert/delete/split/merge, bitmap allocation, name conversion, journal writer round trip through Orchard's journal reader |
| Model-based | Random operation sequences (proptest state machine) applied to an Orchard volume and an in-memory model; compare trees after each step |
| macOS oracle | New `write-oracle.yml` on a macOS runner: create image with `hdiutil`, run Orchard's write engine (the library is portable Rust), then `fsck_hfs -fn` must pass, then `hdiutil attach` and compare every file with the model |
| Crash consistency | Record every block write; for random cut points, apply only the prefix, then run `fsck_hfs` and Orchard's replay; committed operations must survive, the volume must be consistent |
| Windows end-to-end | WinFsp mount of an image: Explorer-like operations (copy in, edit in Notepad, rename, delete, Office save pattern with temp file + rename) |
| Hardware | User's Mac drive after a full backup; final check by plugging it into a Mac (Disk Utility First Aid) |

## Team

| Role | Work |
|---|---|
| Filesystem Engineer: HFS+ write | Allocation, B-tree mutation, catalog operations, journal writer |
| Test Infrastructure Engineer | macOS oracle workflow, model-based tests, crash simulator |
| Platform Engineer | Writable block device, WinFsp write callbacks, service write mounts, flush paths |
| UI Engineer | Opt-in flow, warnings, read-only/writable badges |
| Researcher | R1 (journal trust, `lastMountedVersion`), Office/Explorer save patterns on WinFsp |
| Security reviewer, QA Lead | Same gates as v0.1 |

## Definition of Done (v0.2.0-beta)

1. 10,000 random operation sequences: model and volume identical; `fsck_hfs -fn` clean on every final image (HFS+, HFSX, journaled and not).
2. 1,000 crash cut points: volume consistent after replay; every committed operation present.
3. Images written by Orchard mount on macOS with all expected files byte-exact.
4. Explorer and Office save flows work on a WinFsp mount; no data loss on Eject, Safely Remove, shutdown, sleep.
5. Read-only remains the default; writing needs the settings toggle plus per-volume consent; refused volumes show the reason.
6. Security review: no new privilege paths; a crafted drive cannot cause writes outside its own partition.
7. Hardware: a real HFS+ drive written on Windows passes Disk Utility First Aid on a Mac.

## Risks

| Risk | Mitigation |
|---|---|
| Corrupting a user's drive | Opt-in, refusal rules, macOS oracle, crash testing, beta label, backup warning |
| macOS distrusts a non-Apple journal | Research R1 first; fall back to non-journaled-style ordered writes + clean-unmount bit |
| Write caching in WinFsp/Windows loses data on unplug | Write-through for metadata, flush on every cleanup, journal |
| APFS complexity | Separate spike with go/no-go before any APFS write code ships |
| Office/Explorer save patterns (temp files, rename over, ADS) | Dedicated test matrix; alternate data streams rejected cleanly |

## Effort (rough)

HFS+ write engine and tests: the largest part. Windows integration and UI: medium. APFS write: a project of its own, decided after the spike.
