//! Command line of `orchard-service`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "orchard-service",
    version,
    about = "Orchard Service: mounts Mac drives in File Explorer"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Cmd>,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Run as a Windows service (started by the Service Control Manager).
    Run,
    /// Run in the foreground for debugging. Ctrl+C stops and unmounts.
    Console {
        /// Treat a disk image file as an extra disk (repeatable).
        #[arg(long = "image", value_name = "FILE")]
        images: Vec<PathBuf>,
        /// Do not scan or watch physical disks.
        #[arg(long)]
        no_disks: bool,
        /// Pipe name (default: the service pipe).
        #[arg(long, value_name = "NAME")]
        pipe: Option<String>,
        /// Folder for settings, state and logs (default: %ProgramData%\Orchard).
        #[arg(long, value_name = "DIR")]
        data_dir: Option<PathBuf>,
        /// Debug logging.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Register the service (developer use; the installer does this).
    Install,
    /// Stop and remove the service (developer use).
    Uninstall,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_arguments_means_service_mode() {
        // The MSI registers the service without arguments.
        assert!(Cli::try_parse_from(["orchard-service"])
            .unwrap()
            .command
            .is_none());
    }

    #[test]
    fn console_with_images() {
        let cli = Cli::try_parse_from([
            "orchard-service",
            "console",
            "--image",
            "a.img",
            "--image",
            "b.img",
            "--no-disks",
        ])
        .unwrap();
        match cli.command {
            Some(Cmd::Console {
                images, no_disks, ..
            }) => {
                assert_eq!(images, [PathBuf::from("a.img"), PathBuf::from("b.img")]);
                assert!(no_disks);
            }
            _ => panic!("expected console"),
        }
    }
}
