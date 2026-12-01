//! `tracing` setup: a small rolling log file, plus stdout in console mode.

use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing::level_filters::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Size at which `service.log` is renamed to `service.log.1`.
const MAX_LOG_BYTES: u64 = 1 << 20;

/// Append-only log file that keeps at most two files of [`MAX_LOG_BYTES`].
pub struct RollingFile {
    path: PathBuf,
    file: Option<File>,
    len: u64,
    max: u64,
}

impl RollingFile {
    pub fn open(path: &Path, max: u64) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            file: Some(file),
            len,
            max,
        })
    }

    fn rotate(&mut self) {
        self.file = None;
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        let _ = fs::rename(&self.path, old);
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .ok();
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

/// Log to `<log_dir>\service.log`, and to stdout when `console`.
/// A log file that cannot be opened is reported on stderr and skipped.
pub fn init(log_dir: &Path, console: bool, verbose: bool) {
    let path = log_dir.join("service.log");
    let file = match RollingFile::open(&path, MAX_LOG_BYTES) {
        Ok(f) => Some(f),
        Err(e) => {
            eprintln!("cannot open {}: {e}", path.display());
            None
        }
    };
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_file_rolls_over() {
        let dir = std::env::temp_dir().join(format!("orchard-service-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("service.log");
        let mut f = RollingFile::open(&path, 100).unwrap();
        f.write_all(&[b'a'; 80]).unwrap();
        f.write_all(&[b'b'; 80]).unwrap();
        f.flush().unwrap();
        drop(f);
        assert_eq!(fs::read(&path).unwrap(), [b'b'; 80]);
        assert_eq!(fs::read(dir.join("service.log.1")).unwrap(), [b'a'; 80]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
