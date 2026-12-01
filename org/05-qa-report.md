# QA report: Orchard v0.1.0

| | |
|---|---|
| Date | 2026-12-01 |
| QA | Independent QA lead (did not build the product) |
| Commit under test | `6c0f0e7` (main, clean working tree) |
| Deliverables under test | `dist/OrchardSetup-0.1.0-x64.exe` SHA-256 `ACB9C307…F794`, `dist/Orchard-0.1.0-x64.msi` SHA-256 `30A76EB8…C6C7` |
| Test machine | Windows 11 Enterprise 10.0.26320 x64, developer PC (not a fresh VM), WinFsp 2.2.26323 already installed |
| Mac hardware | **None connected.** `Get-Disk` showed 5 disks (NVMe/SATA, all NTFS/GPT); elevated `orchard list` reported "No Mac volumes found on 5 disk(s)". Checked at start, middle and end. |
| Evidence | `org/qa-evidence/` (file names are given in each row) |
| Scripts | Independent QA scripts (not from the repo): `compare.py`, `fuzz.py`, `pipe.ps1`, `mounttest.ps1`, `forcedel.ps1`, `uia.ps1`, `shot.ps1`, elevated session scripts. They are in the session scratch folder, not in the repo. |

## Verdict

**No blockers found. Not ready to call v0.1.0 "done"**, because the physical-drive items (DoD 5 for GPT disks, DoD 7 arrival/removal) and the fresh-machine install (DoD 8 with WinFsp install) are **NOT RUN**. Run them with a real Mac drive and a clean VM before you tag the release.

Everything that could be tested without hardware passed: byte-exact reads of all 5 readable fixtures (3,379/3,379 manifest entries), write protection, encrypted unlock (service and app), install, and uninstall. There is 1 major finding (a security hardening issue in the service data folder) and 8 minor findings.

## Summary table (blockers first)

| ID | Severity | Finding | Component |
|---|---|---|---|
| — | blocker | None found | — |
| F-01 | **major** (security) | A standard user can create files in `%ProgramData%\Orchard`. The LocalSystem service reads `settings.json`/`state.json` from that folder and writes them through a predictable `<name>.tmp` file and a rename. | installer (folder ACL) / `crates/service/src/store.rs` |
| F-02 | minor | Explorer and Win32 report the file system of a mounted Mac volume as **"NTFS"**. | `crates/winmount` (WinFsp FileSystemName) |
| F-03 | minor | README says "Orchard makes no network connections". The app's WebView2 network process opened a TLS connection to a Microsoft address. | `app/` (WebView2 config) or README |
| F-04 | minor (security/UX) | After you unmount an unlocked encrypted volume, it stays unlocked in the service. Any interactive user can mount it again without the password. Its state shows `unmounted`, not `locked`. | `crates/service` core |
| F-05 | minor | README claims "resource forks" for HFS+. They (and xattrs) are not visible to the user: there are no alternate data streams on the mount and no CLI command. Only the library reads them. | `crates/winmount`, `crates/cli`, or README |
| F-06 | minor | `dist/SHA256SUMS.txt` lists only the `-stub` artifacts, and the stub artifacts are in `dist/`. README tells users to check against `SHA256SUMS.txt`. | release/installer build |
| F-07 | minor | CI (`ci.yml`) does not run `cargo build --workspace --release`, which DoD 1 asks for. Only `release.yml` (on a tag) builds release binaries. | CI |
| F-08 | minor | Uninstall leaves `C:\ProgramData\Orchard\` (settings.json, logs) and `%LOCALAPPDATA%\Orchard.App\` (WebView2 profile, 204 files). This is not documented. | installer / docs |
| F-09 | minor (docs) | `installer/README.md` says the app registers autostart (HKCU Run) on first start. In fact the default is Off and no Run value is written until the user turns it on. | docs / app |
| N-01 | nit | A truncated image gives "no Mac volumes found" and not "image is truncated". | engine/cli |
| N-02 | nit | `orchard-service console --pipe orchard-qa` fails (os error 123). The full `\\.\pipe\…` path is required, and `--help` says "Pipe name". | service cli |
| N-03 | nit | GitHub Release `v0.1.0` does not exist yet (`gh release list` is empty). This is brief deliverable 4, not a DoD item. | release |

## Definition of Done (org/00-brief.md)

| # | DoD item | Result | Evidence |
|---|---|---|---|
| 1 | `cargo build --workspace --release` and `cargo test --workspace` pass on Windows in CI | **PASS (partial, see F-07)** | Locally: `cargo test --workspace` gives **138 passed, 0 failed, 4 ignored** (`01-cargo-test.txt`). `cargo clippy --workspace --all-targets -- -D warnings` gives EXIT=0 (`01-clippy.txt`). `cargo build --workspace --release` gives exit 0. The 2 ignored WinFsp mount tests run with `--ignored`: 2 passed. CI: the HEAD run `46630476956` succeeded (Windows fmt+clippy+test, Linux portable crates), and the previous run also succeeded. Run `46628764727` (rename commit) failed on `cargo fmt` and a workspace-dependency error, and later commits fixed it. CI has no release build step (F-07). |
| 2 | HFS+ reader against real images: dirs, byte-exact SHA-256, extents overflow, Unicode, hard links, symlinks | **PASS** | Images were made by macOS `hdiutil`/newfs (better than `mkfs.hfsplus`). Independent `orchard cp -r` + `compare.py` (SHA-256 + size of every entry): hfsplus-basic 676/676, hfsplus-journaled 676/676, hfsx-cs 676/676 (`02-reader-cli.txt`). `fragmented.bin` (640 KiB) is byte-exact. Unicode NFD-stored names come out as NFC and NFC lookup works. Hard links `hard-a/b` have equal content (nlink and xattrs are asserted in `crates/hfsplus/tests/fixtures.rs`). Symlinks are text files that hold the target. Caveat: I did not prove on my own that `fragmented.bin` really uses the extents-overflow file. |
| 3 | APFS reader: dirs, byte-exact, case-insensitive lookup, xattrs | **PASS** | apfs-basic 677/677, apfs-cs 677/677. Case-insensitive: `cat /mixed-case.txt` works on apfs-basic and hfsplus-basic and gives "not found" (exit 1) on apfs-cs and hfsx-cs, as expected. xattrs are verified only at library level by the cargo fixture tests (`list_xattrs`/`get_xattr` against the manifest hex); they are not visible to the user (F-05). |
| 4 | Compressed files (decmpfs zlib/LZVN/LZFSE) byte-exact | **PASS (LZVN by fixture; zlib/LZFSE by unit tests only)** | `compressed/compressed-large.txt` (macOS `UF_COMPRESSED`, LZVN according to the decoder errors in the fuzz run) gives SHA-256 `1f2e6f32…d80b`, 2,627,759 bytes, which matches the manifest on APFS, HFS+ and HFSX. zlib/LZFSE are covered only by the `orchardfs-decmpfs` unit tests (11 passed). I did not check their test vectors myself. |
| 5 | Disk detection: HFS+/APFS partitions on GPT disks and in raw `.img`/`.dmg` | **PASS for images / NOT RUN for physical GPT disks** | All 6 fixtures (GPT + 1 volume) are detected (`orchard info`). Copies renamed `.dmg` and `.iso` are detected (`02-image-formats.txt`). A simulated compressed UDIF gives a clear "not supported; convert with hdiutil" message. Physical: elevated `orchard list` correctly reports no Mac volumes on 5 non-Mac GPT disks (negative case only). **No Mac drive was available.** |
| 6 | Explorer: browse, open, copy out, properties show size, writes fail with "write protected" | **PASS (with F-02)** | `04-mount-*.txt`, `04-explorer-Y-hfsplus.png`. The drive shows as "ORCHARD (Y:)" in This PC with capacity 67,067,904 bytes and the correct free space. `Copy-Item -Recurse` of the whole volume compares 677/677 (APFS) and 676/676 (HFS+). 13 PowerShell and 5 cmd write paths, plus `Remove-Item -Force`, `[IO.File]::Delete`, `rd /s`, ADS writes and attribute/time changes, all fail with **"The media is write protected."** and the content does not change afterwards. Files open read-only, and a ReadWrite open is refused. The file system is shown as "NTFS" (F-02). |
| 7 | Service auto-mounts on arrival, unmounts on removal; tray app shows status and can eject | **NOT RUN (arrival/removal) / PASS (status, eject, unmount, unlock)** | No hardware. In service dev mode (console with `--image`) the volumes are auto-mounted at start and listed. Through the app: Eject and Unmount work, DriveIcons keys are added on mount and removed on unmount/eject, and a stale key from a killed service is removed at the next start (`05-app.txt`, `05-elevated-service-console-session.txt`). Not run: the tray right-click menu, the toast on mount, and "Safely Remove Hardware". |
| 8 | MSI installs and uninstalls cleanly on a fresh Windows 11, including the mount runtime | **PASS on this PC / NOT RUN on a fresh machine** | Install: exit 0, 8 s, WinFsp detected and skipped (`03-install.txt`). Reinstall of the same version: exit 0, no-op. Uninstall: exit 0, 3.4 s. The service, files, shortcut, PATH entry, `HKLM\SOFTWARE\Orchard`, DriveIcons and the pipe are all removed. WinFsp stays (the Launcher service is still running). No pending reboot (`08-uninstall.txt`). Leftovers: F-08. **The WinFsp-install branch (clean machine) and a real upgrade from an older version were not tested.** |
| 9 | Independent QA report with PASS/FAIL and evidence | **PASS** | This document and `org/qa-evidence/`. |
| 10 | README explains install, use, limits, safety, with screenshots | **PASS (content inaccuracies F-03, F-05)** | README has Install, Use, CLI, Limitations, read-only safety note, licensing, and 3 images (`assets/brand/hero.png`, `assets/screenshots/drives-{light,dark}-100.png`, all tracked in git). |

## README features and claims

| Claim (README.md) | Result | Evidence / note |
|---|---|---|
| v0.1 is read-only; never writes | PASS | All write attempts refused (DoD 6). After all the mounts, unlocks, write attempts and service sessions, the SHA-256 of all 6 mounted image files still equals `gzip -dc` of the original fixtures (for example apfs-basic `8417426d…`, apfs-encrypted `5c991969…`, hfsplus-journaled `61b318ef…`). |
| APFS incl. case-sensitive volumes | PASS | apfs-cs 677/677, case-sensitive lookup is correct |
| APFS multiple volumes per container | NOT RUN | No multi-volume fixture |
| APFS compressed files | PASS | LZVN file byte-exact |
| Encrypted APFS: unlock with password | PASS | Service IPC: wrong password gives `wrong_password`, correct password gives `ok`, and the files match the manifest. App UI: "Wrong password. Try again.", then "ORCHARD unlocked and mounted at X:". CLI refuses: "encrypted volume: password required" (exit 1). |
| "Orchard does not store the password" | PASS (on disk) / see F-04 | 0 hits for the real or wrong passwords in ProgramData, the service logs, the console output, or the app profile (204 files). The log shows `password: <hidden>`. The unlocked key stays in memory after unmount (F-04). |
| HFS+/HFSX journaled and case-sensitive | PASS | hfsplus-journaled, hfsx-cs |
| HFS+ hard links | PASS | Content is equal; nlink is checked in the library tests |
| HFS+ compressed files | PASS | |
| HFS+ resource forks | **FAIL (minor, F-05)** | `Get-Item -Stream *` on `rsrc.txt` returns nothing. The CLI has no fork command. |
| Automatic mount on plug-in + notification | NOT RUN | No hardware; toast not verified |
| Eject from tray menu / Safely Remove Hardware | PARTIAL | Eject from the app window passes. Tray menu and Safely Remove: NOT RUN. |
| Disk images: raw `.img`, `.iso`, read/write `.dmg` | PASS | `02-image-formats.txt` |
| Compressed `.dmg` not supported (limitation) | PASS | Clear message with the conversion hint |
| Explorer: drive letter, volume name, Orchard drive icon | PASS (registry) | Letter and label "ORCHARD" pass. `DriveIcons\<L>\DefaultIcon` = `C:\Program Files\Orchard\orchard-drive.ico` while mounted. I could not see the icon itself because the elevated test service's letters were not visible to the non-elevated session (harness limit). |
| No telemetry, no network connections | **FAIL (minor, F-03)** | OrchardService: 0 TCP/UDP. orchard-app.exe: 0. Its WebView2 NetworkService child: 1 TCP 443 to `2620:1ec:33:1::11` (`07-security.txt`). |
| Setup installs WinFsp if missing | NOT RUN | WinFsp was already present. The skip branch passes (log `Condition ... evaluates to false`). |
| Setup adds `orchard.exe` to PATH | PASS | New-shell PATH resolves `C:\Program Files\Orchard\orchard.exe`, `orchard --version` = 0.1.0 |
| `orchard list` (Administrator) | PASS | Non-elevated: lists disks with "not readable without Administrator rights", exit 1. Elevated: "No Mac volumes found on 5 disk(s)". |
| `orchard ls/cp/info/mount` | PASS on images; `disk:N` NOT RUN with Mac media | `02-reader-cli.txt`, `04-*` |
| `mount` "until Ctrl+C" | PARTIAL | Stopping the process unmounts the drive (the letter is gone at once). Ctrl+C itself was not sent. |
| Symlinks appear as small text files with the target | PASS | `link-to-hello` = "hello.txt" (9 bytes), the dangling and absolute links also work |
| Settings: auto-mount, show hidden, start at sign-in | PASS | Values persist in `settings.json` and survive an app restart. Run key is added and removed. Show-hidden takes effect at the next mount. |
| Hidden Mac files hidden by default | PASS | `hidden.txt` has the Hidden attribute by default. `--show-hidden` / the setting clears it. |
| About: WinFsp notice, Apple disclaimer | PASS | `05-app-settings.png`, `05-app.txt` |
| Requirements Windows 10 22H2 | NOT RUN | Only Windows 11 is available |
| Build from source (cargo test, release build) | PASS | `pwsh installer\build.ps1` NOT RUN: it would overwrite the `dist/` deliverables under test |

## Test areas in detail

### 1. Build and test
- `cargo test --workspace`: 138 passed, 0 failed, 4 ignored (2 fixture writers and 2 WinFsp mount tests). `cargo test -p orchardfs-winmount --test mount -- --ignored` gives 2 passed (`mount_fixtures_match_manifests`, `mount_memory_fs`).
- `cargo clippy --workspace --all-targets -- -D warnings` finished with EXIT=0.
- `gh run list -R azharudh33n/orchardfs --limit 5` shows success for `46630476956` (HEAD, README) and `46630399340`, failure for `46628764727` (rename commit: `cargo fmt` and `orchardfs-vfs` was missing from `workspace.dependencies`; fixed in later commits), and success for the 2 older runs.
- Installed binaries are byte-identical to `target\release` built from HEAD.

### 2. Reader correctness
- `orchard info` for all 6 fixtures: correct fs type, case sensitivity, size, and free space. The encrypted fixture is "unavailable: encrypted volume: password required".
- `orchard cp <img> / <dir> -r` takes about 0.3–0.5 s per image. `compare.py` checks every manifest entry by SHA-256 and size (dirs exist, symlink content = target) and finds no missing and no extra files.
- `ls -l`, `tree`, `cat`, NFC/NFD lookup and case-folding lookup all pass. `sparse.bin` (8 MiB + 3) and `fragmented.bin` are byte-exact.

### 3. Install
See `03-install.txt`. Service `OrchardService` is Running, Auto, LocalSystem, with restart-on-failure 10 s ×2 and a reset of 1 day. Start-menu shortcut, PATH, `HKLM\SOFTWARE\Orchard` and the ARP entry are correct. WinFsp is not reinstalled (InstallDate is still 20261130).

### 4. Mount behaviour
- `orchard mount <img> --letter X|Y|W` (installed CLI): the 600-file `many/` directory lists 600 entries. Unicode names (`café`, `日本語`, `emoji-😀`, `Ünïcödé dir`) open and read correctly. The hidden-file behaviour is correct. The case-sensitive HFSX mount refuses `mixed-case.txt`. Symlinks are read-only files with `LinkType` empty.
- `fsutil hardlink list` gives "Error 50: The request is not supported" (acceptable; hard links are not shown as NTFS links).
- `Get-Volume` and `fsutil fsinfo volumeinfo` do not see the WinFsp drive. `[IO.DriveInfo]`, `Get-PSDrive`, Win32_LogicalDisk and the Explorer Shell do.

### 5. Tray app
See `05-app.txt` and the screenshots. The app connects to the real service (it shows version 0.1.0, while the mock reports `0.1.0-mock`). It reconnects by itself after the service restarts.

### 6. Robustness
- `fuzz.py`: 120 corrupted or truncated copies (6 images × 20; byte flips in the first MiB, random flips, 4 KiB bursts, truncation) × `info`/`tree`/`cp -r` = 360 runs. Result: **0 crashes, 0 hangs**, 136 clean errors (e.g. "bad checksum on object at block 0x6b3", "decmpfs: lzvn: invalid match distance"), and 224 successful runs where the corruption hit unused space (`06-robustness-fuzz.txt`).
- Clean errors in about 15–40 ms for: a nonexistent image or path, cat of a directory, cp of a directory without `-r`, a text file, an all-zero file, an empty file, a bad `--volume`, `disk:0` without admin, a drive letter in use, and an invalid letter (`06-robustness-cli-errors.txt`).
- Note: HFS+ has no checksums, so corruption inside file data cannot be detected. This is expected for the format.

### 7. Security
- Pipe `\\.\pipe\orchard-service` DACL `D:P(A;;FA;;;OW)(A;;0x12019b;;;IU)(A;;FA;;;SY)(A;;FA;;;BA)`: protected, with no Everyone, Anonymous or Network entry. INTERACTIVE gets read/write data but not create-pipe-instance. **PASS.**
- Password not logged or stored: **PASS** (see above).
- Network: service PASS; app see F-03.
- Data folder: F-01.

### 8. Uninstall
See `08-uninstall.txt`. Uninstall is clean apart from the leftovers in F-08.

## Bug details

### F-01 (major, security): service data folder can be written by standard users
- **Repro:** Install Orchard. As a non-elevated standard user, run `[IO.File]::WriteAllText('C:\ProgramData\Orchard\qa-probe.txt','x')`.
- **Expected:** Access denied. Only SYSTEM and Administrators should be able to create files where the LocalSystem service keeps its state.
- **Actual:** The file is created, owned by the user. The folder inherits `BUILTIN\Users: Write` (create files and folders) from `C:\ProgramData`. `state.json` does not exist until the first mount, so a user can plant `state.json`, or pre-create `state.json.tmp`/`settings.json.tmp`. The service writes these through a fixed temp name and then renames (`store.rs` lines 85–93). A planted, user-owned `.tmp` file becomes the user-owned `state.json` after the rename. The user can then tamper with the service state (for example the `drive_icons` list, which the service deletes from HKLM), and the predictable temp path is a known primitive for redirecting SYSTEM file writes. Existing files are protected (an append to `settings.json` is denied).
- **Suggested direction (not a fix):** Create `%ProgramData%\Orchard` in the MSI with an explicit protected DACL (SYSTEM/Administrators full control, Users read), or have the service set it at start and refuse files it does not own.
- **Component:** installer (`Orchard.wxs`) and `crates/service/src/store.rs`.

### F-02 (minor): mounted Mac volume reports file system "NTFS"
- **Repro:** `orchard mount fx\hfsplus-journaled.img --letter Y`, then `[IO.DriveInfo]'Y'` and the Explorer Properties of the drive.
- **Expected:** "APFS"/"HFS+" (or another non-NTFS name).
- **Actual:** `DriveFormat: NTFS`. Shell `System.Volume.FileSystem` = `NTFS`, type "Local Disk". This misleads users and support, and tools can assume NTFS semantics.
- **Component:** `crates/winmount` (WinFsp `FileSystemName`).

### F-03 (minor): "Orchard makes no network connections" is not true for the app process tree
- **Repro:** Start `orchard-app.exe` and leave it open for a few minutes. Find the `msedgewebview2.exe` child with `--utility-sub-type=network.mojom.NetworkService --webview-exe-name=orchard-app.exe`, then run `Get-NetTCPConnection -OwningProcess <pid>`.
- **Expected:** No connections (README "No telemetry").
- **Actual:** 1 established TCP connection to `2620:1ec:33:1::11:443` (Microsoft), created at 16:35:21 while the app was open. It most likely comes from WebView2 runtime background traffic (variations or component updates), not Orchard code, but users see it as Orchard's.
- **Component:** `app/` (WebView2 environment options, e.g. disabling background networking) or a change to the README wording.

### F-04 (minor): unlocked encrypted volume can be re-mounted without the password
- **Repro:** In service dev mode with `apfs-encrypted.img`, send `unlock` with the correct password, then `unmount img0/p1/v0`, then `mount img0/p1/v0` with no password.
- **Expected:** After an explicit unmount, the volume goes back to `locked` and a new password is needed (or the docs say that it stays unlocked until the drive is removed).
- **Actual:** `mount` returns `ok`, and `list_disks` shows `"state":"unmounted"` for an encrypted volume. On a shared PC, any interactive user can mount another user's unlocked volume.
- **Component:** `crates/service` (core unlock and key lifetime).

### F-05 (minor): resource forks and xattrs are not available to users
- **Repro:** `orchard mount fx\hfsplus-journaled.img --letter Y`, then `Get-Item Y:\rsrc.txt -Stream *`.
- **Expected (README "resource forks"):** The fork can be reached (for example as a named stream `rsrc.txt:AFP_Resource` or `:com.apple.ResourceFork`), or the CLI can copy it.
- **Actual:** No streams are listed and the CLI has no option for it. The manifest has `com.apple.ResourceFork` for `rsrc.txt`.
- **Component:** `crates/winmount` (named streams), `crates/cli`, or README wording.

### F-06 (minor): stale SHA256SUMS and stub artifacts in `dist/`
- **Repro:** `Get-Content dist\SHA256SUMS.txt`.
- **Actual:** The file has only `Orchard-0.1.0-x64-stub.msi` and `OrchardSetup-0.1.0-x64-stub.exe`. The real setup has SHA-256 `ACB9C30731F7834FA87B0FEC4A02EEA98D42820E383B430B7049D49CA6D4F794` and the MSI has `30A76EB808E667ADBEC98B08BFFC3B36AEEF33C12CC821CE0F7D81FC7B68C6C7`.
- **Expected:** Checksums for the files that will be shipped, and no stub files next to them.
- **Component:** `installer/build.ps1` / release process. The release workflow creates its own sums, but do not upload `dist/` as it is.

### F-07 (minor): CI does not build release
- `.github/workflows/ci.yml` runs only fmt, clippy and test. DoD 1 asks for `cargo build --workspace --release` in CI. **Component:** CI.

### F-08 (minor): uninstall leftovers
- After `OrchardSetup /uninstall /quiet`, `C:\ProgramData\Orchard\settings.json` and `logs\service.log` remain, and so does `%LOCALAPPDATA%\Orchard.App\` (WebView2 profile). Remove them or document them in `installer/README.md` "Uninstall". **Component:** installer and docs.

### F-09 (minor, docs): autostart statement does not match the product
- `installer/README.md` ("Autostart of the app") says the app registers HKCU Run on first start. In fact the default is Off, and Run is written only when the user turns it on (and removed when the user turns it off, which works). **Component:** docs (or the app, if the intent is On by default).

## NOT RUN and why

| Item | Why | Who/when |
|---|---|---|
| Physical Mac drive: detection on GPT (DoD 5), auto-mount on arrival and unmount on removal (DoD 7), `ls/cp disk:N`, Safely Remove Hardware, tray Eject, toast, drive icon in Explorer, large-file `cat` (>8 MiB) | No Mac-formatted drive was connected during the session | CEO with the user and the real drive |
| Fresh Windows 11 install incl. the WinFsp install branch (DoD 8) | Dev PC with WinFsp already installed | Clean VM before release |
| Upgrade from an older version (MajorUpgrade) | No older build | Next release |
| Windows 10 22H2 | Not available | Optional |
| APFS multi-volume container, Fusion/RAID (out of scope) | No fixture | Add a fixture |
| `pwsh installer\build.ps1` | Would overwrite the deliverables under test | Release engineer |
| `mount` stopped with real Ctrl+C | The harness can only stop the process (that also unmounted cleanly) | Manual |

## Environment after QA
- Orchard is **uninstalled**. WinFsp 2.2 is still installed and running. No DriveIcons keys or Orchard services remain.
- Leftovers created by the product (F-08): `C:\ProgramData\Orchard\` (needs admin to delete) and `%LOCALAPPDATA%\Orchard.App\`.
- No Mac drive or fixture was written to. All mounts and corruptions used copies in the session scratch folder. No source code was changed and nothing was committed.

## Confidence
- **High** for reader correctness, write protection, CLI robustness, encrypted unlock, install and uninstall on this PC. Every claim is backed by independent hashes or logs.
- **Medium** for the Explorer drive icon and the app/service integration. They were exercised through the service dev mode and UI Automation, not with a real drive and the LocalSystem service mounting globally.
- **None** for hardware arrival/removal and fresh-machine install, which were NOT RUN.

## Addendum: hardware and fixed-build verification (2026-12-01, CEO with the user)

Build: `main` after the security, hardening, hygiene and eject fixes, installed with `dist\OrchardSetup-0.1.0-x64.exe` on this PC.

| Check | Result | Evidence |
|---|---|---|
| Physical Mac drive read (`orchard list/info/ls disk:5`, elevated) | PASS | USB UAS enclosure (JMicron 152D:0578), GPT, APFS volume "Azharudheen Mac", 700 GB, case-insensitive |
| Bulk copy from physical drive (`orchard cp -r`) | PASS | 6,814 files, 4.39 GB; 342/342 JSON parse; 398/400 sampled images decode (2 failures: paths > 260 chars for the image tool, JPEG headers valid) |
| Service auto-mount of a present disk at service start | PASS | I: "Azharudheen Mac", file system `APFS`, used/free correct, visible to the non-elevated user session |
| Drive content through the mount | PASS | 20 random files: SHA-256 equal to the CLI copy |
| Write protection on the physical drive | PASS | `New-Item I:\...` → "The media is write protected." |
| Data folder ACL after install | PASS | `C:\ProgramData\Orchard`: SYSTEM F, Administrators F, Users RX, not inherited |
| Auto-mount on plug-in (device arrival) | PASS | after replug: I: mounted, DriveIcons label set |
| Eject (service release + PnP eject in user session) | PASS (after fix) | service `eject` → Ok, I: gone; `CM_Request_Device_EjectW` on the USB parent → CR_SUCCESS; DriveIcons entry removed. The first build's service-side eject failed ("veto type 0") and was fixed by moving the PnP eject to the app. |
| Safely Remove from the user session while mounted | PASS | service released the disk on query-remove; device ejected |
| Service log after upgrade over an old `logs` folder | FIXED | "cannot open the log: Access is denied" with a pre-existing logs folder; installer now applies the protected ACL to `logs` too |

Not run: tray-menu click itself (the same commands were driven over IPC), a clean-VM install including the WinFsp install step, Windows 10, multi-volume APFS containers on hardware.
