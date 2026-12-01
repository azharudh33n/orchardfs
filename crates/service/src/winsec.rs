//! Small Win32 security helpers: token user and groups, SID strings,
//! security descriptors from SDDL.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::core::{BOOL, HSTRING, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenGroups, TokenUser, ACL,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `NT AUTHORITY\SYSTEM` (LocalSystem).
pub const SYSTEM_SID: &str = "S-1-5-18";
/// `BUILTIN\Administrators`.
pub const ADMINS_SID: &str = "S-1-5-32-544";

const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

pub fn handle(h: &OwnedHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}

/// Take ownership of a handle returned by a Win32 call.
///
/// # Safety
/// `h` must be a valid, open handle that nothing else closes.
pub unsafe fn own(h: HANDLE) -> OwnedHandle {
    // SAFETY: guaranteed by the caller.
    unsafe { OwnedHandle::from_raw_handle(h.0) }
}

/// String form (`S-1-...`) of a binary SID.
///
/// # Safety
/// `sid` must point to a valid SID.
pub unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut out = PWSTR::null();
    // SAFETY: `sid` is valid (caller); `out` receives a LocalAlloc'd string.
    unsafe { ConvertSidToStringSidW(sid, &mut out) }?;
    // SAFETY: on success `out` is a NUL-terminated string, freed once here.
    let s = unsafe { out.to_string() };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(out.0.cast())));
    }
    s.map_err(io::Error::other)
}

/// The token information `class`, in an 8-byte aligned buffer.
fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut len = 0u32;
    // SAFETY: size query; no buffer is written.
    let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` holds at least `len` bytes.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 8) as u32,
            &mut len,
        )
    }?;
    Ok(buf)
}

/// SID of the token's user.
pub fn token_user_sid(token: HANDLE) -> io::Result<String> {
    let buf = token_info(token, TokenUser)?;
    // SAFETY: the buffer holds a TOKEN_USER whose SID points into it.
    unsafe {
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        sid_string(user.User.Sid)
    }
}

/// The token is SYSTEM, or has BUILTIN\Administrators enabled (an elevated
/// administrator; with UAC a filtered token has it as deny-only).
pub fn token_is_admin(token: HANDLE) -> io::Result<bool> {
    if token_user_sid(token)? == SYSTEM_SID {
        return Ok(true);
    }
    let buf = token_info(token, TokenGroups)?;
    // SAFETY: the buffer holds a TOKEN_GROUPS with `GroupCount` entries
    // whose SIDs point into it.
    unsafe {
        let groups = &*buf.as_ptr().cast::<TOKEN_GROUPS>();
        let list = std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
        for g in list {
            if g.Attributes & SE_GROUP_ENABLED != 0
                && g.Attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0
                && sid_string(g.Sid)? == ADMINS_SID
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The process token (query access).
pub fn process_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo handle needs no closing; `token` is a live
    // out-parameter.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            windows::Win32::Security::TOKEN_ACCESS_MASK(access),
            &mut token,
        )
    }?;
    // SAFETY: a fresh token handle owned by nobody else.
    Ok(unsafe { own(token) })
}

/// SID of the account running this process.
pub fn current_user_sid() -> io::Result<String> {
    let token = process_token(TOKEN_QUERY.0)?;
    token_user_sid(handle(&token))
}

/// A security descriptor allocated by Windows (freed with `LocalFree`).
pub struct SecurityDescriptor(pub PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is a self-contained buffer that is never modified
// after creation and is freed once, in Drop.
unsafe impl Send for SecurityDescriptor {}

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is converted to a NUL-terminated string; `sd` is a
        // live out-parameter that receives a LocalAlloc'd buffer.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }?;
        Ok(Self(sd))
    }

    /// The descriptor's DACL (null when it has none).
    pub fn dacl(&self) -> io::Result<*mut ACL> {
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut dacl = std::ptr::null_mut();
        // SAFETY: `self.0` is a valid descriptor; the out-parameters are live.
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) }?;
        Ok(dacl)
    }

    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the buffer came from LocalAlloc and is freed only here.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}
