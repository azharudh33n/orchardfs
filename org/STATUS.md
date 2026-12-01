# Status (paused 2026-12-01)

## Done and committed (github.com/azharudh33n/orchardfs, main)

- Brief, RE findings, research, ADRs 0001-0002, org chart.
- `crates/vfs`, `crates/partition`, fixture generator (`scripts/fixtures/`, `.github/workflows/fixtures.yml`).

## Done on disk, NOT committed

- `crates/ipc` (orchardfs-ipc): service/app protocol, 3 tests pass.
- `crates/hfsplus` + `crates/decmpfs` (HFS+ engineer: 41 tests pass, clippy clean; synthetic images only).
- `crates/apfs` (APFS engineer: 27 tests pass, clippy clean; synthetic images only).

## Interrupted mid-work (agents stopped when PC shut down; check state before resuming)

- Platform engineer: `crates/engine`, `crates/windisk`, `crates/winmount`, `crates/cli`.
- Brand + UI engineer: `assets/brand/`, `app/` (Tauri 2), may have added `"app/src-tauri"` to root `members`.
- Release engineer: FINISHED. `.github/workflows/ci.yml`, `release.yml`, `installer/` (WiX 6.0.2 MSI + Burn bundle chaining WinFsp 2.2, `installer/build.ps1`). Stub build validates; real build waits for `orchard-app`, `orchardfs-cli`, `orchardfs-service`. Upgrade codes in `installer/README.md`. Follow-ups: commit `Cargo.lock` + use `--locked`, add VERSIONINFO to exes, run actionlint, clean-VM install test.

## Next steps

1. Check fixture run https://github.com/azharudh33n/orchardfs/actions/runs/46486356485 (6 images incl. `apfs-encrypted`). If green: `gh run download 46486356485 -R azharudh33n/orchardfs -n fixtures -D tests/fixtures`, run `cargo test --workspace`, fix reader mismatches against real images.
2. Inspect each interrupted crate (`cargo build/test/clippy`), then re-hire agents with their original briefs to finish.
3. Rename packages `macmount-*` to `orchardfs-*`.
4. Service engineer: `crates/service` (OrchardService, CM_Register_Notification, IPC server with DACL, DriveIcons, eject).
5. Independent QA, principal review, tag v0.1.0.

## Environment

- WinFsp 2.2.26323 installed on this PC.
- libclang at `C:\Program Files\LLVM\bin`.
