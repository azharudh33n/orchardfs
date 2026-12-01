//! Orchard Service: a LocalSystem Windows service that finds Mac disks,
//! mounts their volumes as drive letters and serves the Orchard app over a
//! named pipe (protocol: `orchardfs_ipc`).
//!
//! Threads (see [`app::run`]):
//!
//! * **worker** ([`worker`]): owns all state ([`core::Core`]) and handles one
//!   [`worker::Command`] at a time: IPC requests, device arrival/removal,
//!   shutdown. No locks; everything else talks to it through a channel.
//! * **pipe accept** + one thread per client ([`ipc_server`]).
//! * Windows thread-pool threads run the device notification callbacks
//!   ([`devices`]); they only post commands to the worker.
//! * One short-lived thread per running unlock ([`worker`]): the password
//!   check can take seconds and must not stall IPC or device events.
//!
//! Security model (see the modules for details):
//!
//! * Who may do what over the pipe: [`core`] (module documentation).
//! * Pipe limits and client identity: [`ipc_server`].
//! * Data folder and log file safety: [`securedir`], [`store`].
//! * Privileges the process gives up at start: [`privileges`].

pub mod cli;
pub mod core;
pub mod logging;
pub mod store;

#[cfg(windows)]
pub mod app;
#[cfg(windows)]
pub mod devices;
#[cfg(windows)]
pub mod ipc_server;
#[cfg(windows)]
pub mod platform;
#[cfg(windows)]
pub mod privileges;
#[cfg(windows)]
pub mod securedir;
#[cfg(windows)]
pub mod unlock;
#[cfg(windows)]
pub mod winsec;
#[cfg(windows)]
pub mod worker;
