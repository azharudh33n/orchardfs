# Org chart

| Role | Mission | Workstream | Reports to | Depends on |
|---|---|---|---|---|
| CEO / Architect (main session) | Brief, ADRs, workspace skeleton, integration, sign-off | All | User | Research |
| Lead Researcher: mount layer | Choose user-mode mount layer, Rust binding, raw disk access | Research | CEO | — |
| Lead Researcher: formats | Specs, licenses, crates, fixture strategy for HFS+/APFS | Research | CEO | — |
| Lead Researcher: Windows UX | UI stack, service/IPC, installer, signing, CI | Research | CEO | — |
| Fixture Engineer | Build HFS+ and APFS test images with known content + manifest of SHA-256 | Test data | CEO | Formats research |
| Filesystem Engineer: HFS+ | `macmount-hfsplus` crate, read-only, spec-driven, tested on fixtures | Core | CEO | Fixtures, block-device API |
| Filesystem Engineer: APFS | `macmount-apfs` crate, read-only, spec-driven, tested on fixtures | Core | CEO | Fixtures, block-device API |
| Platform Engineer | Disk detection, partition parsing, mount adapter, Windows service, CLI | Platform | CEO | Core crates' VFS trait |
| Desktop/UI Engineer | Tray app with Windows 11 look, IPC client, notifications | UI | CEO | Service IPC contract |
| Release Engineer | GitHub Actions CI, MSI installer chaining the mount runtime, release | Delivery | CEO | All builds |
| QA Lead (fresh agent) | Test every DoD item, evidence report | Quality | CEO | All deliverables |
| Principal Reviewer (fresh agent) | Adversarial review + Karpathy-rule diff audit | Quality | CEO | QA pass |

Smallest team that covers the DoD. The two filesystem engineers and the platform engineer work in parallel on separate crates behind a shared trait defined by the Architect first.
