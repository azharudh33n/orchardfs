//! `orchard-service`: the Orchard Windows service.
//!
//! * `orchard-service` or `orchard-service run`: entry point for the Service
//!   Control Manager (the MSI registers the service without arguments).
//! * `orchard-service console [--image FILE]...`: same logic in the
//!   foreground, for debugging. Ctrl+C stops.
//! * `orchard-service install | uninstall`: developer use only.

use std::process::ExitCode;

use clap::Parser;
use orchardfs_service::cli::{Cli, Cmd};

#[cfg(windows)]
fn main() -> ExitCode {
    use orchardfs_service::app;

    let cli = Cli::parse();
    let result: Result<(), String> = match cli.command.unwrap_or(Cmd::Run) {
        Cmd::Run => app::run_service().map_err(|e| {
            format!(
                "{e}. This program runs as the Orchard Service; \
                 use `orchard-service console` to run it in a terminal"
            )
        }),
        Cmd::Console {
            images,
            no_disks,
            pipe,
            data_dir,
            verbose,
        } => {
            let mut config = app::Config {
                physical: !no_disks,
                images,
                ..Default::default()
            };
            if let Some(p) = pipe {
                config.pipe_name = p;
            }
            if let Some(d) = data_dir {
                config.data_dir = d;
            }
            app::run_console(config, verbose).map_err(|e| e.to_string())
        }
        Cmd::Install => app::install().map_err(|e| format!("install failed: {e}")),
        Cmd::Uninstall => app::uninstall().map_err(|e| format!("uninstall failed: {e}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("orchard-service: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> ExitCode {
    let _ = Cli::parse();
    eprintln!("orchard-service runs on Windows only");
    ExitCode::FAILURE
}
