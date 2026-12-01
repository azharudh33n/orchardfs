//! Eject a disk the way "Safely Remove Hardware" does.
//!
//! Call [`eject_device`] in the signed-in user's session (the app), not from
//! a service: Windows refuses `CM_Request_Device_Eject` from session 0
//! (veto type 0). The caller first closes its own handles to the disk.

/// Result of a successful [`eject_device`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EjectOutcome {
    /// Windows ejected the device. It can be unplugged now.
    Ejected,
    /// No removable device was found at or above the disk (for example an
    /// internal disk). Nothing was ejected.
    NotRemovable,
}

/// Parents of the disk device searched for a removable device.
#[cfg(windows)]
const MAX_PARENTS: usize = 4;

/// `CR_ACCESS_DENIED`.
const CR_ACCESS_DENIED: u32 = 51;

/// A readable reason for a refused eject: `veto_type` is the
/// `PNP_VETO_TYPE`, `veto_name` the name Windows returned with it, and
/// `configret` the `CONFIGRET` of `CM_Request_Device_Eject`.
pub fn veto_reason(veto_type: i32, veto_name: &str, configret: u32) -> String {
    let name = veto_name.trim();
    let with_name = |text: &str| {
        if name.is_empty() {
            text.to_string()
        } else {
            format!("{text}: {name}")
        }
    };
    match veto_type {
        1 => with_name("a legacy device blocks the removal"),
        2 => "the drive is still being closed. Try again in a moment".into(),
        3 | 5 => with_name("a program is still using the drive"),
        4 => with_name("a Windows service is still using the drive"),
        6 => with_name("a device refused the removal"),
        7 => with_name("a driver refused the removal"),
        8 => "Windows does not allow this device to be removed".into(),
        9 => "the device supplies power to other devices".into(),
        10 => "Windows needs this device and cannot stop it".into(),
        11 => with_name("a legacy driver refused the removal"),
        12 => "you do not have permission to eject this device".into(),
        13 => "the drive was already removed".into(),
        _ if configret == CR_ACCESS_DENIED => {
            "you do not have permission to eject this device".into()
        }
        _ => with_name(&format!(
            "Windows refused the removal (veto type {veto_type}, CONFIGRET {configret})"
        )),
    }
}

/// Eject the disk with Plug and Play device instance id `disk_instance_id`:
/// the nearest removable device at or up to [`MAX_PARENTS`] levels above
/// the disk (for USB, the USB device). `Err` carries a readable reason,
/// from [`veto_reason`] when Windows refused.
#[cfg(windows)]
pub fn eject_device(disk_instance_id: &str) -> Result<EjectOutcome, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Locate_DevNodeW, CM_Request_Device_EjectW, CM_LOCATE_DEVNODE_NORMAL, CR_NO_SUCH_DEVNODE,
        CR_SUCCESS, PNP_VETO_TYPE,
    };

    let id: Vec<u16> = disk_instance_id.encode_utf16().chain(Some(0)).collect();
    let mut node = 0u32;
    // SAFETY: `id` is NUL-terminated and outlives the call; `node` is a
    // live out-parameter.
    let cr =
        unsafe { CM_Locate_DevNodeW(&raw mut node, PCWSTR(id.as_ptr()), CM_LOCATE_DEVNODE_NORMAL) };
    if cr == CR_NO_SUCH_DEVNODE {
        return Err("the drive is no longer connected".into());
    }
    if cr != CR_SUCCESS {
        return Err(format!(
            "Windows cannot find the drive (CONFIGRET {})",
            cr.0
        ));
    }
    let Some(target) = removable_ancestor(node) else {
        return Ok(EjectOutcome::NotRemovable);
    };
    let mut veto = PNP_VETO_TYPE(0);
    let mut name = [0u16; 512];
    // SAFETY: `veto` and `name` are live; the slice passes its length.
    // Passing a veto buffer also stops Windows from showing its own dialog.
    let cr = unsafe { CM_Request_Device_EjectW(target, Some(&raw mut veto), Some(&mut name), 0) };
    if cr == CR_SUCCESS {
        return Ok(EjectOutcome::Ejected);
    }
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    Err(veto_reason(
        veto.0,
        &String::from_utf16_lossy(&name[..len]),
        cr.0,
    ))
}

/// `node`, or the nearest of its first [`MAX_PARENTS`] parents, that has
/// `CM_DEVCAP_REMOVABLE`.
#[cfg(windows)]
fn removable_ancestor(mut node: u32) -> Option<u32> {
    use windows::Win32::Devices::DeviceAndDriverInstallation::{CM_Get_Parent, CR_SUCCESS};

    for _ in 0..=MAX_PARENTS {
        if is_removable(node) {
            return Some(node);
        }
        let mut parent = 0u32;
        // SAFETY: `parent` is a live out-parameter.
        if unsafe { CM_Get_Parent(&raw mut parent, node, 0) } != CR_SUCCESS {
            return None;
        }
        node = parent;
    }
    None
}

#[cfg(windows)]
fn is_removable(node: u32) -> bool {
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Get_DevNode_Registry_PropertyW, CM_DEVCAP_REMOVABLE, CM_DRP_CAPABILITIES, CR_SUCCESS,
    };

    let mut caps = 0u32;
    let mut len = 4u32;
    // SAFETY: `caps` is a live 4-byte buffer and `len` says so.
    let cr = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            node,
            CM_DRP_CAPABILITIES,
            None,
            Some((&raw mut caps).cast()),
            &raw mut len,
            0,
        )
    };
    cr == CR_SUCCESS && caps & CM_DEVCAP_REMOVABLE.0 != 0
}

/// Not supported on this platform.
#[cfg(not(windows))]
pub fn eject_device(_disk_instance_id: &str) -> Result<EjectOutcome, String> {
    Err("ejecting a drive is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_handles_name_the_program() {
        assert_eq!(
            veto_reason(5, r"STORAGE\Volume\{1234}", 23),
            r"a program is still using the drive: STORAGE\Volume\{1234}"
        );
        assert_eq!(
            veto_reason(3, "explorer.exe", 23),
            "a program is still using the drive: explorer.exe"
        );
        assert_eq!(
            veto_reason(4, "  ", 23),
            "a Windows service is still using the drive"
        );
    }

    #[test]
    fn every_known_veto_type_has_its_own_text() {
        let texts: Vec<String> = (1..=13).map(|t| veto_reason(t, "", 23)).collect();
        assert!(texts.iter().all(|t| !t.contains("veto type")), "{texts:?}");
        assert_eq!(texts[11], "you do not have permission to eject this device");
        assert_eq!(texts[12], "the drive was already removed");
    }

    #[test]
    fn unknown_veto_keeps_the_codes() {
        assert_eq!(
            veto_reason(0, "", 23),
            "Windows refused the removal (veto type 0, CONFIGRET 23)"
        );
        assert_eq!(
            veto_reason(0, "", CR_ACCESS_DENIED),
            "you do not have permission to eject this device"
        );
        assert_eq!(
            veto_reason(42, "X", 23),
            "Windows refused the removal (veto type 42, CONFIGRET 23): X"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_missing_device_is_reported_not_ejected() {
        // Locates only; no device is ejected.
        let r = eject_device(r"USBSTOR\DISK&VEN_ORCHARD&PROD_NO_SUCH_DEVICE\0");
        assert!(r.is_err(), "{r:?}");
    }
}
