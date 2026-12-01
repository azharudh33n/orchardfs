//! Tauri commands called by the frontend.

use std::process::Command;

use orchardfs_ipc::{Request, Response, Settings, VolumeState};
use orchardfs_windisk::EjectOutcome;
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_autostart::ManagerExt;

use crate::ipc::{self, IpcError, Service, Snapshot};

pub const REPO_URL: &str = "https://github.com/azharudh33n/orchardfs";

#[derive(Debug, Serialize)]
pub struct CmdError {
    /// `not_running`, `service`, `protocol`, `io` or `app`.
    kind: &'static str,
    pub(crate) message: String,
}

impl From<IpcError> for CmdError {
    fn from(e: IpcError) -> Self {
        let kind = match e {
            IpcError::NotRunning => "not_running",
            IpcError::Service(_) => "service",
            IpcError::Protocol(_) => "protocol",
            IpcError::Untrusted(_) => "untrusted",
            IpcError::Io(_) => "io",
        };
        Self {
            kind,
            message: e.to_string(),
        }
    }
}

fn app_error(message: impl Into<String>) -> CmdError {
    CmdError {
        kind: "app",
        message: message.into(),
    }
}

fn expect_ok(r: Response) -> Result<(), CmdError> {
    match r {
        Response::Ok => Ok(()),
        other => Err(app_error(format!(
            "Unexpected answer from the Orchard service: {other:?}"
        ))),
    }
}

#[derive(Serialize)]
pub struct AppInfo {
    version: String,
}

#[tauri::command]
pub fn app_info(app: AppHandle) -> AppInfo {
    AppInfo {
        version: app.package_info().version.to_string(),
    }
}

#[tauri::command]
pub fn snapshot(service: State<'_, Service>) -> Snapshot {
    service.snapshot()
}

#[tauri::command]
pub fn retry(service: State<'_, Service>) {
    service.retry();
}

/// Mount a volume, read-only unless `writable`. The service refuses write
/// access when writing is off in Settings or the volume has a write refusal.
#[tauri::command]
pub async fn mount(app: AppHandle, volume_id: String, writable: bool) -> Result<(), CmdError> {
    expect_ok(
        ipc::request_async(Request::Mount {
            volume_id,
            letter: None,
            writable,
        })
        .await?,
    )?;
    ipc::refresh_disks(&app).await;
    Ok(())
}

/// Unmount a mounted volume and mount it again at the same letter, writable
/// or read-only. If the new mount fails, mount it again as it was, so the
/// drive does not disappear, and report why.
#[tauri::command]
pub async fn remount(app: AppHandle, volume_id: String, writable: bool) -> Result<(), CmdError> {
    let volume = app
        .state::<Service>()
        .snapshot()
        .disks
        .into_iter()
        .flat_map(|d| d.volumes)
        .find(|v| v.id == volume_id)
        .ok_or_else(|| app_error("The volume is no longer connected."))?;
    let VolumeState::Mounted { letter } = volume.state else {
        return Err(app_error(format!("{} is not mounted.", volume.name)));
    };
    let was_writable = volume.writable;
    expect_ok(
        ipc::request_async(Request::Unmount {
            volume_id: volume_id.clone(),
        })
        .await?,
    )?;
    let mount = |writable| {
        ipc::request_async(Request::Mount {
            volume_id: volume_id.clone(),
            letter: Some(letter),
            writable,
        })
    };
    let result = match mount(writable).await {
        Ok(r) => expect_ok(r),
        Err(e) => Err(e.into()),
    };
    if let Err(e) = result {
        let back = matches!(mount(was_writable).await, Ok(Response::Ok));
        ipc::refresh_disks(&app).await;
        let how = if was_writable {
            "writable"
        } else {
            "read-only"
        };
        let after = if back {
            format!("It is mounted {how} at {letter}: again.")
        } else {
            "Select Mount to open it again.".to_string()
        };
        return Err(CmdError {
            kind: e.kind,
            message: format!("Couldn't remount {}: {} {after}", volume.name, e.message),
        });
    }
    ipc::refresh_disks(&app).await;
    Ok(())
}

/// Unlock an encrypted volume and mount it. The password is passed straight to
/// the service and dropped; it is never logged or kept.
#[tauri::command]
pub async fn unlock(app: AppHandle, volume_id: String, password: String) -> Result<(), CmdError> {
    match ipc::request_async(Request::Unlock {
        volume_id,
        password,
        letter: None,
    })
    .await?
    {
        Response::WrongPassword => Err(CmdError {
            kind: "wrong_password",
            message: "Wrong password. Try again.".into(),
        }),
        other => {
            expect_ok(other)?;
            ipc::refresh_disks(&app).await;
            Ok(())
        }
    }
}

#[tauri::command]
pub async fn unmount(app: AppHandle, volume_id: String) -> Result<(), CmdError> {
    expect_ok(ipc::request_async(Request::Unmount { volume_id }).await?)?;
    ipc::refresh_disks(&app).await;
    Ok(())
}

/// Eject a disk. The service unmounts its volumes and releases it; then
/// this process asks Windows to eject the device, because Windows refuses
/// that from the service (session 0). Returns the text to show on success;
/// a refused eject is an error with the reason.
pub async fn eject_disk(app: &AppHandle, disk_id: String) -> Result<String, CmdError> {
    let disk = app
        .state::<Service>()
        .snapshot()
        .disks
        .into_iter()
        .find(|d| d.id == disk_id);
    let model = disk
        .as_ref()
        .map_or_else(|| "The drive".to_string(), |d| d.model.clone());
    let instance_id = disk.and_then(|d| d.device_instance_id);
    expect_ok(ipc::request_async(Request::Eject { disk_id }).await?)?;
    ipc::refresh_disks(app).await;
    let Some(instance_id) = instance_id else {
        return Ok(format!("{model} was released."));
    };
    let outcome =
        tauri::async_runtime::spawn_blocking(move || orchardfs_windisk::eject_device(&instance_id))
            .await
            .map_err(|e| app_error(format!("Couldn't eject {model}: {e}")))?;
    match outcome {
        Ok(EjectOutcome::Ejected) => Ok(format!("You can unplug {model} now.")),
        Ok(EjectOutcome::NotRemovable) => Ok(format!(
            "{model} was released. It isn't a removable drive, so Windows can't eject it."
        )),
        Err(reason) => Err(app_error(format!("Couldn't eject {model}: {reason}."))),
    }
}

#[tauri::command]
pub async fn eject(app: AppHandle, disk_id: String) -> Result<String, CmdError> {
    eject_disk(&app, disk_id).await
}

#[tauri::command]
pub async fn set_settings(app: AppHandle, settings: Settings) -> Result<Settings, CmdError> {
    expect_ok(
        ipc::request_async(Request::SetSettings {
            settings: settings.clone(),
        })
        .await?,
    )?;
    let saved = settings.clone();
    ipc::update(&app, move |s| s.settings = Some(saved));
    Ok(settings)
}

/// Open a mounted volume in File Explorer.
#[tauri::command]
pub fn open_drive(letter: char) -> Result<(), CmdError> {
    open_drive_letter(letter)
}

pub fn open_drive_letter(letter: char) -> Result<(), CmdError> {
    if !letter.is_ascii_uppercase() {
        return Err(app_error(format!("{letter:?} is not a drive letter.")));
    }
    Command::new("explorer.exe")
        .arg(format!("{letter}:\\"))
        .spawn()
        .map(drop)
        .map_err(|e| app_error(format!("Couldn't open File Explorer: {e}")))
}

/// Open one of the fixed project links in the default browser.
#[tauri::command]
pub fn open_link(target: String) -> Result<(), CmdError> {
    let url = match target.as_str() {
        "source" => REPO_URL.to_string(),
        "issues" => format!("{REPO_URL}/issues"),
        "license" => "https://www.gnu.org/licenses/gpl-3.0.html".to_string(),
        "winfsp" => "https://github.com/winfsp/winfsp".to_string(),
        "writing" => format!("{REPO_URL}#writing-to-mac-drives"),
        _ => return Err(app_error("Unknown link.")),
    };
    Command::new("explorer.exe")
        .arg(url)
        .spawn()
        .map(drop)
        .map_err(|e| app_error(format!("Couldn't open the browser: {e}")))
}

#[tauri::command]
pub fn autostart_enabled(app: AppHandle) -> Result<bool, CmdError> {
    app.autolaunch()
        .is_enabled()
        .map_err(|e| app_error(e.to_string()))
}

#[tauri::command]
pub fn set_autostart(app: AppHandle, enabled: bool) -> Result<bool, CmdError> {
    let launcher = app.autolaunch();
    let result = if enabled {
        launcher.enable()
    } else {
        launcher.disable()
    };
    result.map_err(|e| app_error(format!("Couldn't change the sign-in setting: {e}")))?;
    launcher.is_enabled().map_err(|e| app_error(e.to_string()))
}
