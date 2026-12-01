# 07: Principal review, Orchard v0.1.0

Reviewer: principal reviewer (independent; did not write the code). Date: 2026-12-01. Commit: `6c0f0e7`.

Scope: security (service, mount layer, parsers, app), on-disk correctness spot checks, diff audit, licensing, release readiness. Read-only review. No code was changed.

## Method and evidence

- Read all of `crates/service`, `crates/winmount`, `crates/ipc`, `crates/engine`, `crates/vfs`, `crates/partition`, `crates/decmpfs`, the APFS container/omap/B-tree/keybag/crypto/volume code, the HFS+ B-tree/fork/catalog/journal code, `app/src-tauri`, `installer/`, `.github/workflows/`.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: clean. `cargo test` for vfs, partition, hfsplus, apfs, decmpfs, ipc, engine, service: all pass.
- Robustness harness (outside the repo, in the session scratchpad: `fuzz/src/main.rs`). It records every metadata read during a clean open and walk of a fixture. Then it mutates 1 to 8 bytes or integer fields inside those ranges, and for APFS it recomputes the Fletcher-64 checksum of each changed object, so the mutations get past checksum checks. Then it runs `open_volumes` + full walk + lookup + xattrs + `read`, and for the encrypted fixture it also runs `unlock`. A 512 MiB per-allocation cap and a 30 s watchdog detect huge allocations and hangs.
  - Result: **0 panics, 0 hangs, 0 huge allocations in about 22,200 mutated images** (apfs-basic 5,500, apfs-cs 3,000, apfs-encrypted 1,200 with unlock, hfsplus-basic 5,500, hfsplus-journaled 5,500, hfsx-cs 1,500). Also 300,000 random blocks into the LZFSE/LZVN/zlib decoders: no crash.
  - The parsers are in good shape. The parser findings below are resource-exhaustion paths that random mutation cannot reach (they need a crafted, large structure). None of them is a memory-safety bug.
- `icacls C:\ProgramData` on this machine: `BUILTIN\Users:(CI)(WD,AD,WEA,WA)`. Standard users can create folders under `%ProgramData%` and they own what they create (`CREATOR OWNER:(OI)(CI)(IO)(F)`). `icacls C:\`: `Authenticated Users:(OI)(CI)(IO)(M)`.

## Summary

| ID | Severity | Area | Title |
|---|---|---|---|
| B1 | BLOCKER | service | SYSTEM writes into `%ProgramData%\Orchard`, which standard users can create or plant files in: arbitrary file write as SYSTEM |
| M1 | MAJOR | installer | A custom install folder gives the LocalSystem service binary a user-writable ACL |
| M2 | MAJOR | app/IPC | The app trusts any process that owns the pipe name and sends it the unlock password |
| M3 | MAJOR | service/winmount | No per-user authorization. An unlocked encrypted volume is readable by every local user |
| M4 | MAJOR | parsers/service | A malicious drive can make the service allocate gigabytes or block for minutes on the single worker thread |
| M5 | MAJOR | service | The service picks drive letters without seeing users' mapped network drives (Z:, Y: first) |
| M6 | MAJOR | licensing | Third-party notices cover 13 of about 340 shipped crates |
| M7 | MAJOR (verify) | winmount | Removable-storage policy and USB ASR rules do not apply to re-exposed drives. The drive reports itself as "NTFS" |
| m1-m12 | MINOR | various | see below |
| n1-n10 | NIT | various | see below |

Verdict: **ship-with-fixes**. Do not tag v0.1.0 until B1 and M1-M6 are fixed (or, for M3 and M7, documented). The minimal fix list is at the end.

---

## BLOCKER

### B1. Privileged writes to a folder that standard users control

- Files: `crates/service/src/store.rs:40-43` (`default_dir`), `store.rs:87-93` (`save`: `create_dir_all`, `fs::write(tmp)`, `fs::rename`), `crates/service/src/logging.rs:26` (`create_dir_all` of `logs`), `logging.rs:38-42` (`rotate` rename), `crates/service/src/app.rs:109` (log opened at service start), `installer/Orchard.wxs` (no `CreateFolder`/`PermissionEx` for the data folder).
- Problem: the LocalSystem service creates `%ProgramData%\Orchard` with the ACL inherited from `%ProgramData%`. It then creates, truncates and renames files in it with plain `std::fs` calls, which follow junctions and symbolic links. Nothing checks the owner, the ACL or reparse points.
  1. Before Orchard is installed (or on any machine where the folder does not exist yet), a standard user can create `C:\ProgramData\Orchard` and owns it. The user turns it into a mount point to `\RPC Control` and adds object-manager symlinks such as `state.json.tmp -> \??\C:\Windows\System32\<target>`. The first mount calls `save_state`, and SYSTEM creates or truncates the target with `CREATE_ALWAYS` (`fs::write`). The following `rename` gives the attacker an arbitrary file move as SYSTEM. `logs\service.log` (append, created at every service start) and its rotation rename give the same primitive. This is the standard arbitrary-file-write-to-SYSTEM pattern (CWE-59). Overwriting a system file is a guaranteed denial of service, and published gadgets turn the primitive into code execution.
  2. Even when SYSTEM creates the folder, the inherited `Users:(CI)(WD,AD)` lets any user create files and subfolders inside it. A user can create `state.json` before the service writes it (on a fresh install it does not exist until the first mount). The service trusts that file's `drive_icons` and calls `RegDeleteTreeW(HKLM\...\DriveIcons\<char>)` for each entry at start-up (`core.rs` `clean_drive_icons`). A user can also pre-create `settings.json`, or `*.tmp` files that it holds open to block saves.
- Failure scenario: shared or corporate PC. A standard user plants the junction, then waits for an admin to install Orchard and plug in a Mac drive. The user gets arbitrary file creation or overwrite as SYSTEM.
- Fix (both parts):
  - Installer: create `[CommonAppDataFolder]Orchard` and `...\Orchard\logs` with an explicit protected ACL (`util:PermissionEx`: SYSTEM and Administrators full, Users read or nothing), and remove a pre-existing folder that standard users own or that is a reparse point.
  - Service: at start, open the data folder with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`. Refuse it (log to the Event Log and use defaults) if it is a reparse point or its owner is not SYSTEM or Administrators. Otherwise set a protected DACL on it (`SetSecurityInfo`). Create the temporary file with `CREATE_NEW` + `FILE_FLAG_OPEN_REPARSE_POINT` and use `SetFileInformationByHandle(FileRenameInfo)` on that handle, not a path-based rename. Apply the same rules to `logs\`.

---

## MAJOR

### M1. Custom install folder makes the service binary user-writable

- Files: `installer/Orchard.wxs:115` (`ConfigurableDirectory="INSTALLFOLDER"`, the FeatureTree UI invites a path change), `Orchard.wxs:53`, `Orchard.wxs:62-78` (LocalSystem service from `INSTALLFOLDER`).
- Problem: Windows Installer creates a custom folder with the inherited ACL. Every new folder under `C:\` gets `Authenticated Users: Modify` (see `icacls C:\` above), and so do folders on most secondary drives (`D:\Tools\Orchard`). `orchard-service.exe` and the DLLs it loads from its folder are then replaceable by any user.
- Failure scenario: an admin installs to `C:\Orchard`. A standard user replaces `orchard-service.exe` and gets SYSTEM at the next boot or service restart (the service restarts after a crash).
- Fix: remove `ConfigurableDirectory`, or apply `util:PermissionEx` (SYSTEM/Administrators full, Users read and execute, inheritance protected) to `INSTALLFOLDER`. Also fix n6.

### M2. The app sends the password to whoever owns the pipe name

- Files: `app/src-tauri/src/ipc.rs:112-124` (`open_pipe` opens `\\.\pipe\orchard-service` without checking the server), `app/src-tauri/src/commands.rs:219-238` (`unlock`), `installer/Orchard.wxs:75` (`ThirdFailureActionType="none"`).
- Problem: `FILE_FLAG_FIRST_PIPE_INSTANCE` (`ipc_server.rs:96-98`) protects only while the service runs. When the service is stopped, crashed twice (then it stays down for the rest of the reset period), or being upgraded, any local process can create the pipe. The app connects, does the `Hello` handshake and sends `Unlock { password }` in clear. The default security QoS (none set) also lets the fake server impersonate the client at `SecurityImpersonation` level. That matters when the squatter is a service account that holds `SeImpersonatePrivilege`.
- Failure scenario: shared PC. User B's process waits for the service to stop and squats the pipe. User A types the password of an encrypted Mac drive into Orchard, and user B receives it. The same position lets B feed the UI fake disk lists and errors.
- Fix: in the client, after connecting, call `GetNamedPipeServerProcessId` and check that the PID is the `OrchardService` PID from `QueryServiceStatusEx`. Alternatively, open the server process token and check that its SID is SYSTEM. Open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (`OpenOptionsExt::security_qos_flags`). Set the third failure action to restart.

### M3. No per-user authorization; decrypted volumes are visible to everyone

- Files: `crates/service/src/ipc_server.rs:48` (`IU` gets read/write; no `ImpersonateNamedPipeClient` or client-SID check anywhere), `crates/service/src/core.rs:352-383` (`handle`: Mount, Unmount, Unlock, SetSettings for any caller), `crates/winmount/src/fs.rs:78-113` (`security_descriptor`: Everyone `FILE_ALL_ACCESS` on every file).
- Problem: drive letters from a session-0 service are global. Every interactive user, in any session (fast user switching, RDP), can read every mounted Mac volume. Any of them can also unmount or eject the volumes of other users, change global settings, and run unlimited password guesses (see M4 for the cost to the service). For unencrypted removable media this matches FAT32 behavior. For an **unlocked encrypted** volume it breaks the user's expectation: a password-protected drive becomes readable by every account on the PC. `README.md` does not mention this.
- Failure scenario: user A unlocks an encrypted APFS backup. User B, signed in at the same time, opens `Z:\` and copies A's files.
- Fix (v0.1 minimum): document it in the README Limitations section and in the Unlock dialog. Better: on `Unlock`, get the client SID (`ImpersonateNamedPipeClient` + `OpenThreadToken`, or `GetNamedPipeClientProcessId`) and build the volume security descriptor with access for that SID plus SYSTEM only. Restrict `Unmount`, `Eject` and `SetSettings` to the user who mounted the volume or to Administrators.

### M4. Malicious drive: unbounded memory and long blocking in the privileged service

Random mutation found no crash, but crafted structures can exhaust the service. All of these run on the **single worker thread** (`worker.rs:222-248` `disk_arrived` → `open_volumes`, and `core.rs:454` `unlock`), so while they run, the service answers no IPC and no device event. A memory allocation failure aborts the process (`handle_alloc_error`), which the SCM then restarts at most twice.

1. HFS+ journal replay buffers a whole block list before the size cap. `crates/hfsplus/src/journal.rs:254` bounds `bytes_used` only by the journal size, which in turn is bounded only by the device size (line 220). Line 286 allocates every `binfo` block (up to 65,535 blocks of up to 16 MiB each) before `MAX_OVERLAY_BYTES` is checked at line 302-303, *after* `apply`. A USB stick with a 30 GB journal containing one valid block list makes the service read and hold up to 30 GB. Fix: add each `bsize` to a running total and fail before the `vec!` when `total + bsize > MAX_OVERLAY_BYTES`. Also cap `size` (real journals are 8-512 MiB).
2. APFS checkpoint scan keeps every descriptor block in memory. `crates/apfs/src/container.rs:28` allows 65,536 descriptor blocks, and `container.rs:535-551` keeps every block with a valid checksum, at block sizes up to 64 KiB. That is up to 4 GiB resident, plus 65,536 synchronous reads on arrival. Fix: cap at a realistic value (for example 4,096 blocks), keep only superblock candidates, and re-read mapping blocks for the chosen checkpoint.
3. PBKDF2 cost is controlled by the attacker. `crates/apfs/src/crypto.rs:28` (10,000,000 iterations) × `keybag.rs:36` (32 records) gives up to 3.2 × 10^8 HMAC-SHA256 iterations, minutes per `Unlock`, on the worker thread. Any interactive user can queue Unlock requests against such a volume. Fix: cap the total iterations per unlock (for example 2-4 × 10^6, well above macOS's calibrated counts), and run unlock on its own thread with the result posted back to the worker.
4. Amplification: a GPT with 1,024 entries that all point at the same container (`crates/partition/src/lib.rs:169`), or a container with 100 volume slots (`container.rs:22`), makes `open_volumes` open the container up to 1,024 times. See m2 for the auto-mount side.

- General fix: wrap each per-disk scan in `catch_unwind` with a time budget, so one bad disk is marked unavailable and does not take down the service.

### M5. Drive letters are chosen from the SYSTEM view

- Files: `crates/winmount/src/mount.rs:103-110` (`free_drive_letters` = `GetLogicalDrives`, highest first), `crates/service/src/core.rs:165-190` (`pick_letter`), `crates/service/src/platform.rs:42-44`.
- Problem: in the service, `GetLogicalDrives` returns global letters and SYSTEM's own mappings. It does not return the per-logon-session network drives of interactive users. The default order Z, Y, X, ... is exactly where companies map network drives.
- Failure scenario: the user has `Z:` mapped to `\\server\home`. Orchard mounts the Mac drive at global `Z:`. In the user's session the mapped `Z:` takes precedence, so the Mac drive is invisible in Explorer while the tray says "Z:". The next logon script then fails with "local device name is already in use". This breaks DoD item "files appear in Explorer within a few seconds" on most domain PCs.
- Fix: choose letters low-first after the last fixed disk (D/E/...), as Windows does for USB media. Also exclude letters that any active session has mapped (`WTSEnumerateSessions` + `WTSQueryUserToken` + impersonate + `GetLogicalDrives`), and keep the remembered-letter feature.

### M6. Binary distribution does not carry the required license notices

- Files: `installer/THIRD-PARTY-NOTICES.txt` (lists 13 crates and says "a complete, generated list ... will replace it"), `installer/Orchard.wxs:103-106`.
- Problem: `cargo metadata --filter-platform x86_64-pc-windows-msvc` shows about 340 non-workspace crates reachable from the shipped binaries (180 "MIT OR Apache-2.0", 53 MIT, 18 Unicode-3.0, 13 "Unlicense OR MIT", 5 MPL-2.0 via Tauri: cssparser, selectors, dtoa-short, option-ext; plus BSD-3-Clause, ISC, Zlib, CC0, 0BSD). The count includes some build-only crates. MIT, BSD, ISC and Zlib require their copyright and permission notice in binary copies. MPL-2.0 requires telling recipients where the covered source is. All licenses found are GPLv3-compatible, so this is a notice gap, not a conflict.
- Failure scenario: v0.1.0 ships in breach of the MIT/BSD notice conditions of most of its dependencies, which is visible to any licensing audit.
- Fix: generate the notices file in `build.ps1` with `cargo about generate` (or `cargo-bundle-licenses`) for the three binaries, ship it, and fail the build if generation fails. Also fix n8.

### M7. Policy bypass and file-system name spoofing (confidence: medium; verify)

- Files: `crates/winmount/src/mount.rs:136` (`filesystem_name("NTFS")`), service architecture (SYSTEM reads the raw disk and exposes a global drive).
- Problem: the volume appears as a local fixed NTFS drive. Controls that key off removable or USB volumes probably do not apply to its files. Examples: Defender ASR "Block untrusted and unsigned processes that run from USB", USB-targeted execution policies, and possibly "Removable Storage Access: Deny read" GPOs, which the SYSTEM service is not subject to when it opens `\\.\PhysicalDriveN`. The `lib.rs:27-30` rationale (elevated programs refuse non-NTFS volumes) makes it worse: elevated programs will run binaries from an untrusted Mac stick.
- Failure scenario: an enterprise blocks USB storage by policy. Orchard re-exposes a Mac-formatted stick to every user as a fixed `NTFS` drive.
- Fix: before auto-mounting, read `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices` (`Deny_All`, and `Deny_Read` under the disk class GUID) and refuse to mount if either is set. Test ASR behavior on a WinFsp drive. Report the real name (`HFS+`/`APFS`) unless a measured compatibility problem requires `NTFS`, and document the choice in the README.

---

## MINOR

- **m1. IPC denial of service by any interactive user.** `ipc_server.rs:106` (`PIPE_UNLIMITED_INSTANCES`), `ipc_server.rs:179-186` (one OS thread per connection), `serve_client` has no read timeout (a slow-loris client holds a thread and up to 1 MiB). A subscriber that stops reading blocks in `write_message` (`ipc_server.rs:259-260`) while `Core::emit` keeps pushing into its unbounded `mpsc` queue. Spamming Mount/Unmount creates events, so memory grows without bound. Fix: cap concurrent clients (for example 16), add a read deadline, and use `sync_channel` with a small bound for subscribers (drop the subscriber when it is full).
- **m2. Auto-mount mounts everything an untrusted disk claims.** `core.rs:303-313`. Duplicate GPT entries or a 100-volume container can use every free letter and write a `DriveIcons` key for each. Fix: deduplicate partitions by offset, cap auto-mounts per disk (for example 8), and skip APFS roles such as preboot, recovery and VM, which have no user value.
- **m3. Restart policy and panic containment.** `Orchard.wxs:73-77`: restart twice, then nothing until the 1-day reset. A worker panic ends the process (`app.rs:147`), which is correct, but `disk_arrived` is not wrapped in `catch_unwind`, so a future parser panic on one disk stops the whole service. Fix: catch_unwind per disk (M4), and use "restart" for all three failure actions.
- **m4. Name mapping gaps.** `crates/winmount/src/names.rs:37-41`. U+0000 is not mapped: an HFS+ or APFS name with an embedded NUL reaches Win32 truncated, so "a\0x" lists as "a" and can collide with a real "a". Reserved DOS device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1-9`, `LPT1-9`, also with extensions) are not mapped. On Windows 10, copying such a file out or `orchard cp` (`cli/src/main.rs:449,470`) opens the device instead of creating a file. Mac names that already contain U+F0xx characters, or NFC/NFD twins, give duplicate entries in one listing. Bidi controls (U+202E) allow extension spoofing ("invoice\u202Efdp.exe"). Fix: map U+0000 to U+F000, and map the last character of reserved device-name stems to private-use characters, as is already done for a trailing dot. Consider showing bidi controls visibly.
- **m5. CLI recursion is unbounded.** `cli/src/main.rs:461-471` (`copy_node`) and `503-532` (`tree_dir`) recurse without a visited set or depth cap. A directory cycle (HFS+ directory hard link to an ancestor, or a malicious APFS `drec`) ends in a stack overflow (`tree`) or a huge path (`cp -r`). `orchardfs_hfsplus::walk` already has a seen set and a depth cap; move it to `vfs` and use it.
- **m6. decmpfs inline amplification.** `crates/decmpfs/src/lib.rs` (`MAX_INLINE_SIZE` = 64 MiB; an inline payload is one chunk, so `read_at` decodes the whole file on every call). HFS+ caches only chunks of 256 KiB or less (`MAX_CACHED_CHUNK`). A zlib bomb in an attribute fork makes each 4 KiB Explorer read decode up to 64 MiB. Fix: cap inline uncompressed size at a few MiB (real inline payloads fit in an xattr), or cache the decoded inline payload.
- **m7. Log content.** Volume names, partition names and models come from the disk and are logged raw (`core.rs:281-286` and others). Embedded newlines forge log lines. The logs are readable by all users (inherited `Users:RX`). Fix: log with `?` (Debug escaping) for untrusted strings, and give `logs\` the B1 ACL.
- **m8. The password is not zeroized.** It travels as a `String` through Tauri, `serde_json`, the client and server `BufReader` buffers and `Request`, in both the app and the SYSTEM service. The comment in `app/src-tauri/src/commands.rs:217-218` ("dropped; never kept") is optimistic. Fix: `zeroize::Zeroizing<String>` for the field, and clear the read buffer after parsing an Unlock line.
- **m9. Release and CI supply chain.** Actions are pinned by tag, not SHA: `actions/checkout@v7`, third-party `Swatinem/rust-cache@v2`, `actions/upload-artifact@v4`. `Cargo.lock` is committed, but CI, `release.yml` and `build.ps1:175` build without `--locked`. `rustup ... stable` is unpinned (no `rust-toolchain.toml`). The release job holds `contents: write` for the whole build (split it into build and upload jobs). The release job runs no tests. `dotnet tool install wix` has no hash pin. Fix all of these before tagging.
- **m10. Service runs with full LocalSystem privileges.** Add `RequiredPrivileges` and `ServiceSid="restricted"` (WiX `ServiceConfig`) after measuring what WinFsp and `\\.\PhysicalDrive` access need. This is defense in depth for B1, M4 and any future bug.
- **m11. Clean-room wording.** `README.md` says "clean-room readers written from Apple's public specifications", but `org/research/formats.md:9` allows reading GPL implementations (apfs-fuse, linux-apfs-rw, Linux hfsplus) "for understanding". No copied code or GPL identifiers were found (grep for apfs-fuse, linux, libfs*, xnu, sleuthkit: only benign matches). The process claim is still stronger than the documented practice. Fix: change the README wording ("written from Apple's specifications; other implementations used only for differential testing") or document the separation.
- **m12. Eject scope.** `crates/service/src/devices.rs` `request_eject` climbs up to 4 parents to the nearest removable devnode. On multi-LUN card readers or USB enclosures with several disks, that ejects the siblings too. When `Ok(false)` (nothing removable), the disk is released and never rescanned (`worker.rs` `eject`), so it disappears until it is replugged. Fix: stop at the disk's own removable parent (`CM_Get_Parent` once), and rescan on `Ok(false)`.

## NIT

- **n1.** Stray tracked file `assets/screenshots$1-dark-100.png` (448 KB, a shell-quoting accident). Delete it.
- **n2.** `org/STATUS.md` is stale ("macmount", "not committed", "next steps" already done). `org/00-brief.md` still names `macmount`. Update or mark them as historical.
- **n3.** `crates/winmount/src/mount.rs:85-92`: `MountHandle::drop` repeats what `FileSystemHost::drop` already does (`unmount`, `stop`). The comment claims it makes the order clearer, but the order is the same. Delete it, or keep it and fix the comment.
- **n4.** Speculative public API that the product does not use and real fixtures do not test: APFS `Container::snapshots`, `open_volume_at_snapshot`, `ApfsVolume::sibling_links`, `volume_password_hint` (fixtures only), HFS+ `volume_id`, `journal_replayed`, `walk` (tests and examples only, while the CLI re-implements a weaker walk; see m5). Remove them, or mark them experimental and test them.
- **n5.** `crates/apfs/src/names.rs:49-66` and `volume.rs` `hash_mode`: the reader tries two hash variants ("with/without NUL") and remembers per volume which one matched. The fixtures settle the question. Keep the one that matches and delete the other path and the atomic.
- **n6.** `installer/Bundle.wxs:160`: `LaunchTarget` hard-codes `[ProgramFiles64Folder]Orchard\orchard-app.exe`, which is wrong for a custom folder. It goes away with the M1 fix.
- **n7.** Uninstall leaves `%ProgramData%\Orchard`. Add `util:RemoveFolderEx` (keep settings on upgrade only).
- **n8.** `THIRD-PARTY-NOTICES.txt` lists five library crates under MIT OR Apache-2.0; `README.md` lists eight (adds engine, windisk, ipc). Make them match.
- **n9.** `winfsp`/`winfsp-sys` are SPDX "GPL-3.0" (only). The linked binaries are therefore distributable under GPLv3 only, even though Orchard's own code is GPL-3.0-or-later. Say so in the README License section.
- **n10.** "Show hidden Mac files" takes effect only at the next mount (`core.rs:420`). Say so in the settings UI, or remount.

## Correctness spot checks (passed)

- `nx_superblock_t` offsets (block size 36, block count 40, incompat 64, uuid 72, xp_desc fields 104-140, spaceman 152, omap 160, max_file_systems 180, fs_oid 184, keylocker 1296) and `apfs_superblock_t` offsets (incompat 56, quota 80, alloc 88, root/snap tree types 116/124, omap 128, root 136, snap_meta 152, num_snapshots 216, uuid 240, fs_flags 264, volname 704, role 964, fext 1032/1040) match the Apple File System Reference.
- Omap: newest mapping with xid ≤ the checkpoint xid, deleted flag respected (`omap.rs:393-419`). Checkpoint: newest valid superblock whose descriptor range and mapping blocks validate.
- APFS B-tree: child level must equal parent level − 1, level ≤ 24, child oids are checked for repeats, every TOC/key/value offset is bounds-checked. Recursion is bounded.
- XTS-AES-128: metadata tweak = paddr × (bs/512). Data tweak = crypto_id × (bs/512) + 512-byte unit within the extent. Key unwrap per RFC 3394; PBKDF2-HMAC-SHA256; test vectors present. Gap: the encrypted fixture has only two files under 512 bytes, so multi-unit and multi-block encrypted reads and non-zero offsets are untested on real data. Add a larger encrypted fixture.
- Hashed `drec` lookup: CRC-32C over UTF-32LE NFD (case-folded when insensitive), low 22 bits, with a linear fallback when the miss is not authoritative. It is safe against folding differences between `caseless` and Apple.
- HFS+: BSD info offsets (owner 32, group 36, ownerFlags 41, mode 42, special 44); extents key order (fileID, forkType, startBlock); index descent picks the last key ≤ target; leaf chains have cycle detection; node offset table is validated; hard links via `iNode<n>`/`dir_<n>`; journal endianness and the `binfo[0]` counting quirk handled by size agreement.
- decmpfs: type 3/4/7/8/11/12 layouts, stored-chunk markers, chunk sizes bounded at 1 MiB input and exactly 64 KiB output, decoders wrapped in `catch_unwind`.
- Read-only: `PhysicalDisk` opens with `GENERIC_READ` only; WinFsp `read_only_volume(true)`; `open` rejects write, delete, WRITE_DAC and WRITE_OWNER access; every mutating callback returns `STATUS_MEDIA_WRITE_PROTECTED`; journal replay goes to memory only. No write path was found.
- Licensing per crate matches ADR 0002: libraries are MIT OR Apache-2.0; app, service, cli and winmount are GPL-3.0-or-later. No dependency license is incompatible with GPLv3. The WinFsp notice appears in the README, the app About page (`app/ui/app.js:485`) and THIRD-PARTY-NOTICES. The WinFsp MSI is pinned by SHA-256.
- Tauri: strict CSP (`script-src 'self'`), `core:default` only, the UI writes service strings via `textContent`, `open_link` uses a fixed allow-list, `open_drive` checks the letter. No shell injection path for disk-controlled strings was found.
- IPC input: lines are capped at 1 MiB, JSON is typed, the drive letter is validated, and no request carries a file path. `--image` exists only in `console` mode, so an unprivileged user cannot make the service open arbitrary files or devices over IPC. Passwords are redacted in logs (`request_summary`).

## Minimal fix list for v0.1.0

1. B1: lock down `%ProgramData%\Orchard` (installer ACL + service owner/reparse checks + handle-based temp/rename).
2. M1: remove `ConfigurableDirectory` or ACL-protect `INSTALLFOLDER`.
3. M2: client verifies the pipe server PID/SID, uses `SECURITY_IDENTIFICATION`; restart on every failure.
4. M3: at minimum document that mounted and unlocked volumes are visible to all local users; preferably restrict the SD of unlocked volumes to the unlocking user.
5. M4: cap the journal block list before allocation; cap and stop retaining the APFS descriptor area; cap total PBKDF2 work and move unlock off the worker; catch_unwind per disk.
6. M5: low-first letter choice that also avoids per-session mapped drives.
7. M6: generated, complete third-party notices in the installer.
8. M7: honor RemovableStorageDevices deny policy before mounting; document the "NTFS" name decision (or drop it).
9. m9: `--locked` builds and SHA-pinned actions in the release workflow.

Confidence: high for B1, M1, M4, M5 and M6 (direct code reading, ACLs checked on this machine). High for M2 and M3 as design facts; the exploit details of M2 depend on the timing of when the service is down. Medium for M7 (enforcement of Windows policy against a SYSTEM reader needs testing on a managed machine). The parser robustness claim rests on about 22,200 checksum-aware mutations with no failure, plus code review of the size limits.
