//! Service runtime and the Service Control Manager shell.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use tracing::{error, info, warn};
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_WARNING_TYPE,
};
use windows_service::service::PowerEventParam;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::core::Core;
use crate::devices::InterfaceWatch;
use crate::platform::WindowsPlatform;
use crate::store::Store;
use crate::worker::{self, Command, WorkerConfig};
use crate::{ipc_server, logging, privileges};

pub const SERVICE_NAME: &str = "OrchardService";
pub const DISPLAY_NAME: &str = "Orchard Service";
/// How long the service control handler waits for writable volumes to be
/// synced when the system goes to sleep.
const SUSPEND_SYNC_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Config {
    pub data_dir: PathBuf,
    pub pipe_name: String,
    /// Watch and mount physical disks.
    pub physical: bool,
    pub images: Vec<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            data_dir: Store::default_dir(),
            pipe_name: orchardfs_ipc::PIPE_NAME.to_string(),
            physical: true,
            images: Vec::new(),
        }
    }
}

/// Write a warning to the Windows Application event log (source
/// `OrchardService`), for problems that may keep the log file from working.
fn event_log_warning(message: &str) {
    // SAFETY: the strings are NUL-terminated and outlive the calls; the
    // handle is deregistered once.
    unsafe {
        let Ok(source) = RegisterEventSourceW(PCWSTR::null(), &HSTRING::from(SERVICE_NAME)) else {
            return;
        };
        let text = HSTRING::from(message);
        let _ = ReportEventW(
            source,
            EVENTLOG_WARNING_TYPE,
            0,
            1,
            None,
            0,
            Some(&[PCWSTR(text.as_ptr())]),
            None,
        );
        let _ = DeregisterEventSource(source);
    }
}

/// Open the data folder and the log. Problems (an unsafe data folder, no
/// log file) are logged and, for the service, also sent to the event log.
fn start_logging(config: &Config, console: bool, verbose: bool) -> Store {
    let (store, store_problem) = Store::open(&config.data_dir);
    let log_problem = logging::init(store.log_dir().as_deref(), console, verbose);
    for problem in [store_problem, log_problem].into_iter().flatten() {
        error!("{problem}");
        if !console {
            event_log_warning(&format!("Orchard Service: {problem}"));
        }
    }
    store
}

/// Run until a [`Command::Shutdown`] arrives on `rx`, then unmount
/// everything and return.
pub fn run(
    config: Config,
    store: Store,
    tx: Sender<Command>,
    rx: Receiver<Command>,
) -> io::Result<()> {
    info!(
        version = env!("CARGO_PKG_VERSION"),
        data_dir = %config.data_dir.display(),
        persistent = store.persistent(),
        pipe = %config.pipe_name,
        "Orchard Service starting"
    );
    let server = ipc_server::start(&config.pipe_name, tx.clone())?;
    // Register for arrivals before the worker lists the present disks, so
    // none is missed; duplicates are ignored.
    let interfaces = if config.physical {
        match InterfaceWatch::register(tx.clone()) {
            Ok(w) => Some(w),
            Err(e) => {
                error!("no disk arrival notifications: {e}");
                None
            }
        }
    } else {
        None
    };
    let worker = worker::spawn(
        move || Core::new(WindowsPlatform::new(), store),
        WorkerConfig {
            physical: config.physical,
            images: config.images,
        },
        tx,
        rx,
    );
    let result = worker
        .join()
        .map_err(|_| io::Error::other("the worker thread panicked"));
    drop(interfaces);
    server.stop();
    result
}

/// `orchard-service console`: run in the foreground until Ctrl+C.
pub fn run_console(config: Config, verbose: bool) -> io::Result<()> {
    let store = start_logging(&config, true, verbose);
    let (tx, rx) = mpsc::channel();
    let ctrl_c = tx.clone();
    ctrlc::set_handler(move || {
        let _ = ctrl_c.send(Command::Shutdown);
    })
    .map_err(io::Error::other)?;
    run(config, store, tx, rx)
}

/// `orchard-service run`: hand the process to the Service Control Manager.
pub fn run_service() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    // First, before anything else runs: give up privileges the service
    // never needs (see `privileges`).
    let dropped = privileges::drop_unneeded();
    let config = Config::default();
    let store = start_logging(&config, false, false);
    match dropped {
        Ok(names) => info!(removed = ?names, "privileges removed"),
        Err(e) => warn!("cannot remove privileges: {e}"),
    }
    if let Err(e) = service_body(config, store) {
        error!("service failed: {e}");
    }
}

fn service_body(config: Config, store: Store) -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel();
    let stop = tx.clone();
    let status = service_control_handler::register(SERVICE_NAME, move |control| match control {
        // Preshutdown comes before Windows stops services and gives them
        // time: writable volumes are synced and closed cleanly then.
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            let _ = stop.send(Command::Shutdown);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(PowerEventParam::Suspend) => {
            // Windows gives about two seconds before sleeping. Sync the
            // writable volumes in that time; the mounts stay.
            let (done, wait) = mpsc::channel();
            if stop.send(Command::Sync(Some(done))).is_ok()
                && wait.recv_timeout(SUSPEND_SYNC_TIMEOUT).is_err()
            {
                warn!("writable volumes not synced before sleep within the time limit");
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(_) | ServiceControl::Interrogate => {
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let set = |state, accept, exit: u32, wait: Duration| {
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        })
    };
    set(
        ServiceState::Running,
        ServiceControlAccept::STOP
            | ServiceControlAccept::SHUTDOWN
            | ServiceControlAccept::PRESHUTDOWN
            | ServiceControlAccept::POWER_EVENT,
        0,
        Duration::ZERO,
    )?;
    if let Err(e) = run(config, store, tx, rx) {
        // Exit without reporting "stopped": the SCM treats this as a crash
        // and applies the recovery actions (restart) set by the installer.
        error!("{e}; exiting so the service restarts");
        std::process::exit(1);
    }
    set(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        0,
        Duration::ZERO,
    )?;
    info!("Orchard Service stopped");
    Ok(())
}

/// Developer install (the MSI does the real one). Needs administrator rights.
pub fn install() -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe().map_err(windows_service::Error::Winapi)?,
        launch_arguments: vec!["run".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
    service.set_description("Mounts Mac drives (APFS, HFS+) in File Explorer.")?;
    Ok(())
}

/// Stop and delete the service. Needs administrator rights.
pub fn uninstall() -> windows_service::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        for _ in 0..50 {
            if service.query_status()?.current_state == ServiceState::Stopped {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    service.delete()
}
