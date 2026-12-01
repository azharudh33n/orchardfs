# Retro: Orchard v0.1.0

Shipped 2026-12-01: https://github.com/azharudh33n/orchardfs/releases/tag/v0.1.0

## What worked

- **Real fixtures from macOS early.** A GitHub Actions macOS runner made HFS+/HFSX/APFS/encrypted-APFS images with Apple's own tools and a manifest. Every reader and mount test checked against them byte-exact. This caught real-format details (APFS hash variants, crypto_id units) that spec reading alone missed.
- **Contract first.** `vfs` traits and the `ipc` protocol were written before hiring, so the HFS+, APFS, platform, service and UI engineers worked in parallel with few conflicts.
- **Independent QA and principal review.** The reviewer found the one blocker (SYSTEM writes to a user-creatable ProgramData folder) and seven majors that the builders missed. Separate fix lanes with disjoint files finished in one pass.
- **Hardware test with the user.** Found the only bug no automated test could: `CM_Request_Device_EjectW` fails from session 0. Fixed by ejecting from the user's session.

## What underperformed

- Fixture workflow needed two runs (APFS container too small for a second volume).
- Agents sharing one working tree: transient build breaks while another lane was mid-edit, and a `rust-toolchain.toml` added mid-run raced rustup installs. Next time: worktrees per lane or pin the toolchain before hiring.
- Release workflow first run failed (`cargo-about` needs `--features cli`). A dry run of the release job before tagging would have caught it.
- QA evidence first committed with local profile paths. Scrub evidence before committing.
- Service log upgrade-path bug (pre-existing `logs` folder ACL) surfaced only on a reinstall over QA leftovers.

## Hire differently next time

- Add a "release dry run" step to the release engineer's success criteria.
- Give the security reviewer the installer from day one; most findings were in privileged-service and installer design.
- Hardware access plan in the brief (which disk, when the user can replug).

## Follow-ups (v0.2 candidates)

- Code signing (SignPath Foundation application).
- Clean-VM install test incl. the WinFsp install branch; Windows 10.
- Compressed `.dmg` (UDZO/ULFO), multi-volume APFS on hardware, snapshots in the UI.
- Opt-in write support (HFS+ first).
- WebView2 background networking (QA F-03), per-user hiding under removable-storage policy, card-reader eject scope (review m12).
