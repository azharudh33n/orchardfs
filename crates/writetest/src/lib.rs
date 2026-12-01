//! Verification harness for Orchard write support.
//!
//! * [`model`]: an in-memory tree with the `FilesystemMut` semantics and the
//!   volume's name rules ([`names`]).
//! * [`ops`]: proptest strategies for operation sequences (tricky names,
//!   sparse extends, large and fragmenting writes, many siblings, renames
//!   incl. case-only, attributes, sync, remount).
//! * [`runner`]: applies each op to the model and to the volume and compares
//!   answers, listings, file bytes and whole trees; reopens read-only at the
//!   end.
//! * [`crash`]: records device writes and flushes and checks the volume at
//!   random cut points with cache reordering.
//! * [`fsck`]: HFS+ invariant checker (a subset of `fsck_hfs`).
//! * [`export`]: images and manifests for the macOS `fsck_hfs` oracle.
//! * [`reffs`]: a reference filesystem with injectable bugs, so the harness
//!   can prove it catches them.
//!
//! See `tests/` for budgets and environment variables.

#![forbid(unsafe_code)]

pub mod crash;
pub mod device;
pub mod export;
pub mod fsck;
pub mod model;
pub mod names;
pub mod ops;
pub mod prop;
pub mod reffs;
pub mod runner;
pub mod target;
pub mod tree;
