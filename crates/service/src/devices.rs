//! Disk devices: enumeration, arrival/removal notifications, safe removal
//! and eject, through the Configuration Manager (`cfgmgr32`).
//!
//! Notification callbacks run on Windows thread-pool threads. They never do
//! real work: they post a [`Command`] to the worker. The one exception is
//! `CM_NOTIFY_ACTION_DEVICEQUERYREMOVE`, where Windows waits for the answer:
//! the callback waits (at most [`QUERY_REMOVE_TIMEOUT`]) until the worker has
//! unmounted the disk's volumes and closed its handles, so the removal can
//! go ahead.
//!
//! `CM_Unregister_Notification` must never run inside a callback; it runs
//! when a watch is dropped, which only the worker thread does.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Registry_PropertyW, CM_Get_Device_Interface_ListW,
    CM_Get_Device_Interface_List_SizeW, CM_Get_Device_Interface_PropertyW, CM_Get_Parent,
    CM_Locate_DevNodeW, CM_Register_Notification, CM_Request_Device_EjectW,
    CM_Unregister_Notification, CM_DEVCAP_REMOVABLE, CM_DRP_CAPABILITIES,
    CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_LOCATE_DEVNODE_NORMAL, CM_NOTIFY_ACTION,
    CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL, CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL,
    CM_NOTIFY_ACTION_DEVICEQUERYREMOVE, CM_NOTIFY_ACTION_DEVICEQUERYREMOVEFAILED,
    CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE, CM_NOTIFY_ACTION_DEVICEREMOVEPENDING,
    CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE,
    CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CONFIGRET, CR_BUFFER_SMALL, CR_SUCCESS, HCMNOTIFICATION,
    PNP_VETO_TYPE,
};
use windows::Win32::Devices::Properties::{DEVPKEY_Device_InstanceId, DEVPROPTYPE};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Ioctl::{GUID_DEVINTERFACE_DISK, IOCTL_STORAGE_GET_DEVICE_NUMBER};
use windows::Win32::System::IO::DeviceIoControl;

use crate::worker::{Command, DeviceEvent};

/// How long a query-remove callback waits for the worker.
pub const QUERY_REMOVE_TIMEOUT: Duration = Duration::from_secs(5);

/// `CTL_CODE(IOCTL_VOLUME_BASE, 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const ERROR_SUCCESS: u32 = 0;

fn cr_error(op: &str, cr: CONFIGRET) -> io::Error {
    io::Error::other(format!("{op} failed (CONFIGRET {})", cr.0))
}

fn check(op: &str, cr: CONFIGRET) -> io::Result<()> {
    if cr == CR_SUCCESS {
        Ok(())
    } else {
        Err(cr_error(op, cr))
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Open a device without read or write access: enough for IOCTLs that
/// only query, and for handle notifications. Needs no administrator rights.
fn open_query(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(0)
        .share_mode(0x1 | 0x2) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .open(path)
}

fn ioctl(file: &File, code: u32, out_len: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; out_len];
    let mut returned = 0u32;
    // SAFETY: the handle is valid while `file` is borrowed; `out` is a live
    // buffer of `out.len()` bytes; the call is synchronous (no OVERLAPPED).
    unsafe {
        DeviceIoControl(
            HANDLE(file.as_raw_handle()),
            code,
            None,
            0,
            Some(out.as_mut_ptr().cast()),
            out.len() as u32,
            Some(&mut returned),
            None,
        )
    }?;
    out.truncate(returned as usize);
    Ok(out)
}

fn le_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Device interface paths of all present disks.
pub fn disk_interfaces() -> io::Result<Vec<String>> {
    for _ in 0..3 {
        let mut len = 0u32;
        // SAFETY: `len` is a live out-parameter; the GUID is a static.
        check("CM_Get_Device_Interface_List_Size", unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut len,
                &GUID_DEVINTERFACE_DISK,
                PCWSTR::null(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        })?;
        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` is a live buffer whose length is passed by the slice.
        let cr = unsafe {
            CM_Get_Device_Interface_ListW(
                &GUID_DEVINTERFACE_DISK,
                PCWSTR::null(),
                &mut buf,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        };
        if cr == CR_BUFFER_SMALL {
            continue; // a disk arrived in between
        }
        check("CM_Get_Device_Interface_List", cr)?;
        return Ok(buf
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect());
    }
    Err(io::Error::other("the disk list kept changing"))
}

/// `N` of `\\.\PhysicalDriveN` for a disk interface path.
pub fn disk_number(interface: &str) -> io::Result<u32> {
    let out = ioctl(&open_query(interface)?, IOCTL_STORAGE_GET_DEVICE_NUMBER, 12)?;
    // STORAGE_DEVICE_NUMBER: DeviceType, DeviceNumber, PartitionNumber.
    le_u32(&out, 4).ok_or_else(|| io::Error::other("short IOCTL_STORAGE_GET_DEVICE_NUMBER reply"))
}

/// Disk numbers holding the Windows system volume. These are never scanned.
pub fn system_disks() -> Vec<u32> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let path = format!(r"\\.\{}", drive.trim_end_matches('\\'));
    match open_query(&path)
        .and_then(|f| ioctl(&f, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, 8 + 24 * 32))
    {
        Ok(out) => parse_disk_extents(&out),
        Err(e) => {
            tracing::warn!("cannot find the system disk ({path}): {e}");
            Vec::new()
        }
    }
}

/// Disk numbers in a VOLUME_DISK_EXTENTS reply: a count at 0, then 24-byte
/// DISK_EXTENTs from offset 8, each starting with the disk number.
fn parse_disk_extents(b: &[u8]) -> Vec<u32> {
    let n = le_u32(b, 0).unwrap_or(0) as usize;
    let mut disks: Vec<u32> = (0..n.min(64))
        .filter_map(|i| le_u32(b, 8 + 24 * i))
        .collect();
    disks.sort_unstable();
    disks.dedup();
    disks
}

/// Read the NUL-terminated symbolic link of an interface event, bounded by
/// the event size.
///
/// # Safety
/// `data` must point to `size` readable bytes of a device interface event.
unsafe fn symbolic_link(data: *const CM_NOTIFY_EVENT_DATA, size: u32) -> String {
    // SAFETY: caller guarantees `data` is valid; addr_of! does not read.
    let start = unsafe { std::ptr::addr_of!((*data).u.DeviceInterface.SymbolicLink) }.cast::<u16>();
    let offset = start as usize - data as usize;
    let max = (size as usize).saturating_sub(offset) / 2;
    // SAFETY: `max` u16s after `start` lie inside the `size` bytes of `data`.
    let units = unsafe { std::slice::from_raw_parts(start, max) };
    let len = units.iter().position(|&c| c == 0).unwrap_or(max);
    String::from_utf16_lossy(&units[..len])
}

/// Disk arrival and removal for the whole system.
pub struct InterfaceWatch {
    notify: HCMNOTIFICATION,
    ctx: *mut Sender<Command>,
}

impl InterfaceWatch {
    pub fn register(tx: Sender<Command>) -> io::Result<Self> {
        let mut filter = CM_NOTIFY_FILTER {
            cbSize: std::mem::size_of::<CM_NOTIFY_FILTER>() as u32,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            ..Default::default()
        };
        filter.u.DeviceInterface.ClassGuid = GUID_DEVINTERFACE_DISK;
        let ctx = Box::into_raw(Box::new(tx));
        let mut notify = HCMNOTIFICATION::default();
        // SAFETY: `filter` and `notify` are live; `ctx` stays valid until
        // Drop, which unregisters first (no callback runs after that).
        let cr = unsafe {
            CM_Register_Notification(
                &filter,
                Some(ctx.cast_const().cast()),
                Some(on_interface),
                &mut notify,
            )
        };
        if cr != CR_SUCCESS {
            // SAFETY: registration failed, so no callback holds `ctx`.
            drop(unsafe { Box::from_raw(ctx) });
            return Err(cr_error("CM_Register_Notification", cr));
        }
        Ok(Self { notify, ctx })
    }
}

impl Drop for InterfaceWatch {
    fn drop(&mut self) {
        // SAFETY: `notify` came from a successful registration. Unregister
        // waits for running callbacks, so `ctx` is unused afterwards.
        unsafe {
            let _ = CM_Unregister_Notification(self.notify);
            drop(Box::from_raw(self.ctx));
        }
    }
}

unsafe extern "system" fn on_interface(
    _notify: HCMNOTIFICATION,
    ctx: *const c_void,
    action: CM_NOTIFY_ACTION,
    data: *const CM_NOTIFY_EVENT_DATA,
    size: u32,
) -> u32 {
    if ctx.is_null() || data.is_null() {
        return ERROR_SUCCESS;
    }
    // SAFETY: `ctx` is the Sender boxed by InterfaceWatch, alive until
    // unregistration; Sender is Sync.
    let tx = unsafe { &*ctx.cast::<Sender<Command>>() };
    let cmd = match action {
        // SAFETY: Windows passes `size` valid bytes of interface event data.
        CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL => {
            Command::DiskArrived(unsafe { symbolic_link(data, size) })
        }
        // SAFETY: as above.
        CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL => {
            Command::DiskRemoved(unsafe { symbolic_link(data, size) })
        }
        _ => return ERROR_SUCCESS,
    };
    let _ = tx.send(cmd);
    ERROR_SUCCESS
}

struct HandleCtx {
    disk_id: String,
    tx: Sender<Command>,
}

/// Removal notifications for one open disk ("Safely Remove", eject, unplug).
/// Holds its own query-only handle to the disk, which Windows uses as the
/// notification target.
pub struct HandleWatch {
    notify: HCMNOTIFICATION,
    ctx: *mut HandleCtx,
    file: Option<File>,
}

impl HandleWatch {
    pub fn register(number: u32, disk_id: &str, tx: Sender<Command>) -> io::Result<Self> {
        let file = open_query(&format!(r"\\.\PhysicalDrive{number}"))?;
        let mut filter = CM_NOTIFY_FILTER {
            cbSize: std::mem::size_of::<CM_NOTIFY_FILTER>() as u32,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE,
            ..Default::default()
        };
        filter.u.DeviceHandle.hTarget = HANDLE(file.as_raw_handle());
        let ctx = Box::into_raw(Box::new(HandleCtx {
            disk_id: disk_id.to_string(),
            tx,
        }));
        let mut notify = HCMNOTIFICATION::default();
        // SAFETY: as in InterfaceWatch::register; the target handle stays
        // open at least until the registration is made.
        let cr = unsafe {
            CM_Register_Notification(
                &filter,
                Some(ctx.cast_const().cast()),
                Some(on_handle),
                &mut notify,
            )
        };
        if cr != CR_SUCCESS {
            // SAFETY: registration failed, so no callback holds `ctx`.
            drop(unsafe { Box::from_raw(ctx) });
            return Err(cr_error("CM_Register_Notification", cr));
        }
        Ok(Self {
            notify,
            ctx,
            file: Some(file),
        })
    }

    /// Close the disk handle but keep listening, to learn whether the
    /// removal completed or failed.
    pub fn close_handle(&mut self) {
        self.file = None;
    }
}

impl Drop for HandleWatch {
    fn drop(&mut self) {
        // SAFETY: as in InterfaceWatch::drop.
        unsafe {
            let _ = CM_Unregister_Notification(self.notify);
            drop(Box::from_raw(self.ctx));
        }
    }
}

unsafe extern "system" fn on_handle(
    _notify: HCMNOTIFICATION,
    ctx: *const c_void,
    action: CM_NOTIFY_ACTION,
    _data: *const CM_NOTIFY_EVENT_DATA,
    _size: u32,
) -> u32 {
    if ctx.is_null() {
        return ERROR_SUCCESS;
    }
    // SAFETY: `ctx` is the HandleCtx boxed by HandleWatch, alive until
    // unregistration; its fields are only read.
    let ctx = unsafe { &*ctx.cast::<HandleCtx>() };
    let post = |event, done| {
        ctx.tx
            .send(Command::Device {
                disk_id: ctx.disk_id.clone(),
                event,
                done,
            })
            .is_ok()
    };
    match action {
        CM_NOTIFY_ACTION_DEVICEQUERYREMOVE => {
            let (done_tx, done_rx) = mpsc::channel();
            if post(DeviceEvent::QueryRemove, Some(done_tx)) {
                let _ = done_rx.recv_timeout(QUERY_REMOVE_TIMEOUT);
            }
        }
        CM_NOTIFY_ACTION_DEVICEQUERYREMOVEFAILED => {
            post(DeviceEvent::QueryRemoveFailed, None);
        }
        CM_NOTIFY_ACTION_DEVICEREMOVEPENDING | CM_NOTIFY_ACTION_DEVICEREMOVECOMPLETE => {
            post(DeviceEvent::Removed, None);
        }
        _ => {}
    }
    ERROR_SUCCESS
}

/// Device instance id (NUL-terminated UTF-16) of a device interface.
fn interface_instance_id(interface: &str) -> io::Result<Vec<u16>> {
    let path = wide(interface);
    let mut ty = DEVPROPTYPE(0);
    let mut size = 0u32;
    // SAFETY: `path` is NUL-terminated; out-parameters are live. A null
    // buffer asks for the size.
    let cr = unsafe {
        CM_Get_Device_Interface_PropertyW(
            PCWSTR(path.as_ptr()),
            &DEVPKEY_Device_InstanceId,
            &mut ty,
            None,
            &mut size,
            0,
        )
    };
    if cr != CR_BUFFER_SMALL {
        return Err(cr_error("CM_Get_Device_Interface_Property", cr));
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: `buf` holds `size` bytes.
    check("CM_Get_Device_Interface_Property", unsafe {
        CM_Get_Device_Interface_PropertyW(
            PCWSTR(path.as_ptr()),
            &DEVPKEY_Device_InstanceId,
            &mut ty,
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            0,
        )
    })?;
    Ok(buf)
}

fn is_removable(devinst: u32) -> bool {
    let mut caps = 0u32;
    let mut len = 4u32;
    // SAFETY: `caps` is a live 4-byte buffer and `len` says so.
    let cr = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            devinst,
            CM_DRP_CAPABILITIES,
            None,
            Some((&mut caps as *mut u32).cast()),
            &mut len,
            0,
        )
    };
    cr == CR_SUCCESS && caps & CM_DEVCAP_REMOVABLE.0 != 0
}

/// Ask Windows to eject the disk: the nearest removable device at or above
/// the disk (for USB, the USB device), as "Safely Remove Hardware" does.
///
/// Returns `Ok(false)` when there is no removable device to eject (e.g. an
/// internal disk); the disk is then only released. `Err` carries the reason
/// Windows refused (veto).
pub fn request_eject(interface: &str) -> Result<bool, String> {
    let instance = interface_instance_id(interface).map_err(|e| e.to_string())?;
    let mut node = 0u32;
    // SAFETY: `instance` is NUL-terminated; `node` is a live out-parameter.
    check("CM_Locate_DevNode", unsafe {
        CM_Locate_DevNodeW(
            &mut node,
            PCWSTR(instance.as_ptr()),
            CM_LOCATE_DEVNODE_NORMAL,
        )
    })
    .map_err(|e| e.to_string())?;
    let mut target = None;
    for _ in 0..4 {
        if is_removable(node) {
            target = Some(node);
            break;
        }
        let mut parent = 0u32;
        // SAFETY: `parent` is a live out-parameter.
        if unsafe { CM_Get_Parent(&mut parent, node, 0) } != CR_SUCCESS {
            break;
        }
        node = parent;
    }
    let Some(target) = target else {
        return Ok(false);
    };
    let mut veto = PNP_VETO_TYPE(0);
    let mut name = [0u16; 512];
    // SAFETY: `veto` and `name` are live; passing them also stops Windows
    // from showing its own veto dialog.
    let cr = unsafe { CM_Request_Device_EjectW(target, Some(&mut veto), Some(&mut name), 0) };
    if cr == CR_SUCCESS {
        return Ok(true);
    }
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    let who = String::from_utf16_lossy(&name[..len]);
    Err(format!(
        "Windows could not eject the disk (veto type {}{}{})",
        veto.0,
        if who.is_empty() { "" } else { ", by " },
        who
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_disk_extents() {
        let mut b = vec![0u8; 8 + 24 * 2];
        b[0..4].copy_from_slice(&2u32.to_le_bytes());
        b[8..12].copy_from_slice(&3u32.to_le_bytes());
        b[32..36].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(parse_disk_extents(&b), [1, 3]);
        assert!(parse_disk_extents(&[]).is_empty());
    }

    #[test]
    fn finds_the_system_disk_and_disk_interfaces() {
        // Query-only access: works without administrator rights.
        let system = system_disks();
        assert!(!system.is_empty(), "no system disk found");
        let interfaces = disk_interfaces().unwrap();
        let numbers: Vec<u32> = interfaces
            .iter()
            .filter_map(|p| disk_number(p).ok())
            .collect();
        assert!(
            system.iter().all(|n| numbers.contains(n)),
            "system disks {system:?} not among {numbers:?}"
        );
    }
}
