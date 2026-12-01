//! Remove privileges the service never uses from its process token
//! (defense in depth, review finding m10).
//!
//! LocalSystem holds about 30 privileges. The service needs only:
//!
//! * `SeChangeNotifyPrivilege`: bypass traverse checking (every process
//!   has it; Windows expects it).
//! * `SeCreateGlobalPrivilege`: objects in the global namespace (WinFsp
//!   creates the drive letter there when it runs in session 0).
//! * `SeTcbPrivilege`: kept on purpose. WinFsp tells Explorer in every
//!   session about a new or removed drive letter with
//!   `BroadcastSystemMessage(BSM_ALLDESKTOPS)`, which requires it. Without
//!   it the drive can be late to appear in Explorer.
//! * `SeIncreaseWorkingSetPrivilege`: harmless, every user has it.
//!
//! Everything else is removed (`SE_PRIVILEGE_REMOVED`, which cannot be
//! undone for the life of the process). Removed on purpose, among others:
//! `SeDebugPrivilege`, `SeTakeOwnershipPrivilege`, `SeLoadDriverPrivilege`,
//! `SeAssignPrimaryTokenPrivilege`, `SeBackupPrivilege`,
//! `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeManageVolumePrivilege`,
//! `SeCreateSymbolicLinkPrivilege` and `SeImpersonatePrivilege`.
//!
//! Not needed, and why:
//!
//! * Raw disk reads (`\\.\PhysicalDriveN`, `GENERIC_READ`) and device
//!   queries are granted by the device's ACL, not by a privilege.
//! * Identifying a pipe client (`ImpersonateNamedPipeClient` +
//!   `OpenThreadToken`) works without `SeImpersonatePrivilege`: Windows
//!   then gives the thread an identification-level token, which is enough
//!   to read the client's SID. The Orchard app asks for identification
//!   level anyway (`SECURITY_IDENTIFICATION`).
//! * Registry (`DriveIcons`) and data folder writes are granted by ACLs.
//! * `SeUndockPrivilege`: the service does not eject devices. On Eject it
//!   only releases the disk; the app asks Windows to eject the device in
//!   the user's session.

use std::io;

use windows::core::PWSTR;
use windows::Win32::Foundation::LUID;
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeNameW, TokenPrivileges,
    LUID_AND_ATTRIBUTES, SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    TOKEN_QUERY,
};

use crate::winsec;

/// Privileges the service keeps (see the module documentation).
pub const KEEP: [&str; 4] = [
    "SeChangeNotifyPrivilege",
    "SeCreateGlobalPrivilege",
    "SeIncreaseWorkingSetPrivilege",
    "SeTcbPrivilege",
];

pub fn keep(name: &str) -> bool {
    KEEP.iter().any(|k| k.eq_ignore_ascii_case(name))
}

fn privilege_name(luid: &LUID) -> io::Result<String> {
    let mut buf = [0u16; 128];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 units; `luid` is a valid LUID.
    unsafe { LookupPrivilegeNameW(None, luid, Some(PWSTR(buf.as_mut_ptr())), &mut len) }?;
    Ok(String::from_utf16_lossy(
        &buf[..(len as usize).min(buf.len())],
    ))
}

/// The privileges in the token `h`.
fn list(h: windows::Win32::Foundation::HANDLE) -> io::Result<Vec<LUID_AND_ATTRIBUTES>> {
    let mut len = 0u32;
    // SAFETY: size query; no buffer is written.
    let _ = unsafe { GetTokenInformation(h, TokenPrivileges, None, 0, &mut len) };
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    // SAFETY: `buf` holds at least `len` bytes.
    unsafe {
        GetTokenInformation(
            h,
            TokenPrivileges,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut len,
        )
    }?;
    // SAFETY: the buffer holds a TOKEN_PRIVILEGES with PrivilegeCount entries.
    Ok(unsafe {
        let tp = &*buf.as_ptr().cast::<TOKEN_PRIVILEGES>();
        std::slice::from_raw_parts(tp.Privileges.as_ptr(), tp.PrivilegeCount as usize).to_vec()
    })
}

/// Remove every privilege not in [`KEEP`] from the process token. Returns
/// the names removed.
pub fn drop_unneeded() -> io::Result<Vec<String>> {
    let token = winsec::process_token((TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES).0)?;
    let h = winsec::handle(&token);
    let privileges = list(h)?;
    let mut removed = Vec::new();
    for p in privileges {
        let name = privilege_name(&p.Luid)?;
        if keep(&name) {
            continue;
        }
        let change = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: p.Luid,
                Attributes: SE_PRIVILEGE_REMOVED,
            }],
        };
        // SAFETY: `change` is a valid one-entry TOKEN_PRIVILEGES.
        unsafe { AdjustTokenPrivileges(h, false, Some(&change), 0, None, None) }?;
        removed.push(name);
    }
    Ok(removed)
}

/// Names of the privileges the process token holds now.
pub fn current() -> io::Result<Vec<String>> {
    let token = winsec::process_token(TOKEN_QUERY.0)?;
    let privileges = list(winsec::handle(&token))?;
    privileges.iter().map(|p| privilege_name(&p.Luid)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_list() {
        for name in [
            "SeChangeNotifyPrivilege",
            "SeTcbPrivilege",
            "secreateglobalprivilege",
        ] {
            assert!(keep(name), "{name}");
        }
        for name in [
            "SeDebugPrivilege",
            "SeTakeOwnershipPrivilege",
            "SeLoadDriverPrivilege",
            "SeAssignPrimaryTokenPrivilege",
            "SeImpersonatePrivilege",
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeUndockPrivilege",
        ] {
            assert!(!keep(name), "{name}");
        }
    }
}
