//! `tracing` setup: a small rolling log file, plus stdout in console mode.
//!
//! On Windows the log folder and file are opened through
//! `crate::securedir` (no junctions or links followed, trusted owner,
//! appends only to a regular single-link file, rotation by handle rename).
//! Strings that come from a disk (names, models) are passed through
//! [`crate::core::log_safe`] before they are logged.

use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::Mutex;

use tracing::level_filters::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Size at which `service.log` is renamed to `service.log.1`.
const MAX_LOG_BYTES: u64 = 1 << 20;
const LOG_NAME: &str = "service.log";
const OLD_LOG_NAME: &str = "service.log.1";

#[cfg(windows)]
type LogDir = crate::securedir::Dir;

/// Other systems: a plain folder (the service runs on Windows only).
#[cfg(not(windows))]
struct LogDir(std::path::PathBuf);

#[cfg(not(windows))]
impl LogDir {
    fn open(path: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(path)?;
        Ok(Self(path.to_path_buf()))
    }

    fn open_append(&self, name: &str) -> io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.0.join(name))
    }

    fn rename_file(&self, _file: &std::fs::File, name: &str) -> io::Result<()> {
        std::fs::rename(self.0.join(LOG_NAME), self.0.join(name))
    }
}

/// Append-only log file that keeps at most two files of `max` bytes.
pub struct RollingFile {
    dir: LogDir,
    file: Option<std::fs::File>,
    len: u64,
    max: u64,
}

impl RollingFile {
    /// Open `<dir>\service.log`, creating the folder if needed.
    pub fn open(dir: &Path, max: u64) -> io::Result<Self> {
        let dir = LogDir::open(dir)?;
        let file = dir.open_append(LOG_NAME)?;
        let len = file.metadata()?.len();
        Ok(Self {
            dir,
            file: Some(file),
            len,
            max,
        })
    }

    fn rotate(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = self.dir.rename_file(&file, OLD_LOG_NAME);
        }
        self.file = self.dir.open_append(LOG_NAME).ok();
        self.len = 0;
    }
}

impl Write for RollingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.len > 0 && self.len + buf.len() as u64 > self.max {
            self.rotate();
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log file not open"))?;
        let n = file.write(buf)?;
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), |f| f.flush())
    }
}

/// Log to `<log_dir>\service.log` (when given), and to stdout when
/// `console`. Returns why the log file could not be opened, if it could not.
pub fn init(log_dir: Option<&Path>, console: bool, verbose: bool) -> Option<String> {
    let mut problem = None;
    let file = log_dir.and_then(|dir| match RollingFile::open(dir, MAX_LOG_BYTES) {
        Ok(f) => Some(f),
        Err(e) => {
            let msg = format!("cannot open the log in {}: {e}", dir.display());
            eprintln!("{msg}");
            problem = Some(msg);
            None
        }
    });
    let file_layer = file.map(|f| {
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(Mutex::new(f))
    });
    let stdout_layer = console.then(|| {
        tracing_subscriber::fmt::layer()
            .with_ansi(io::stdout().is_terminal())
            .with_writer(io::stdout)
    });
    let level = if verbose {
        LevelFilter::DEBUG
    } else {
        LevelFilter::INFO
    };
    let _ = tracing_subscriber::registry()
        .with(level)
        .with(file_layer)
        .with(stdout_layer)
        .try_init();

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!("panic: {info}");
        default_hook(info);
    }));
    problem
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn log_file_rolls_over() {
        let dir = std::env::temp_dir().join(format!("orchard-service-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join(LOG_NAME);
        let mut f = RollingFile::open(&dir, 100).unwrap();
        f.write_all(&[b'a'; 80]).unwrap();
        f.write_all(&[b'b'; 80]).unwrap();
        f.flush().unwrap();
        drop(f);
        assert_eq!(fs::read(&path).unwrap(), [b'b'; 80]);
        assert_eq!(fs::read(dir.join(OLD_LOG_NAME)).unwrap(), [b'a'; 80]);
        // Reopening appends.
        let mut f = RollingFile::open(&dir, 100).unwrap();
        f.write_all(b"c").unwrap();
        drop(f);
        assert_eq!(fs::read(&path).unwrap().len(), 81);
        fs::remove_dir_all(&dir).unwrap();
    }
}
