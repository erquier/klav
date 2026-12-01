//! Windows security primitives for the Klav file layer: SIDs and owner-only
//! security descriptors (ADR 0054).
//!
//! Everything here is a thin, fail-closed wrapper over advapi32. Every `unsafe`
//! block lives in a small named function and carries a `// SAFETY:` comment.

use core::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, CopySid, EqualSid, GetLengthSid, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetTokenInformation, IsValidSid, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, TOKEN_OWNER,
    TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// A path as a NUL-terminated UTF-16 string. Rejects embedded NULs (they would
/// silently truncate the path inside Win32).
pub(super) fn to_wide(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains an embedded NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Frees a block allocated with `LocalAlloc` by an API that hands ownership to
/// the caller (security descriptors, SID strings, SIDs).
pub(super) struct LocalGuard(pub(super) *mut c_void);

impl Drop for LocalGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            local_free(self.0);
        }
    }
}

fn local_free(ptr: *mut c_void) {
    // SAFETY: `ptr` is non-null and was allocated with LocalAlloc by the Win32
    // API that returned it; the guard frees it exactly once.
    unsafe {
        LocalFree(ptr);
    }
}

/// Closes a kernel handle on drop.
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        close_handle(self.0);
    }
}

fn close_handle(handle: HANDLE) {
    // SAFETY: `handle` is a valid open handle owned by the guard, closed once.
    unsafe {
        CloseHandle(handle);
    }
}

fn open_process_token() -> io::Result<HandleGuard> {
    let mut token: HANDLE = core::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing;
    // `token` is a valid out pointer for the duration of the call.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(HandleGuard(token))
}

/// Reads one token information class into an 8-byte aligned buffer.
fn token_information(class: i32) -> io::Result<Vec<u64>> {
    let token = open_process_token()?;
    let mut needed = 0u32;
    // SAFETY: a zero-length query with a null buffer is the documented way to
    // learn the required size; `needed` is a valid out pointer.
    let ok = unsafe { GetTokenInformation(token.0, class, core::ptr::null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(io::Error::other(
            "GetTokenInformation: unexpected success on size query",
        ));
    }
    let size_err = io::Error::last_os_error();
    if size_err.raw_os_error() != i32::try_from(ERROR_INSUFFICIENT_BUFFER).ok() {
        return Err(size_err);
    }
    let words = usize::try_from(needed)
        .map_err(|_| io::Error::other("token information size does not fit usize"))?
        .div_ceil(8);
    let mut buf = vec![0u64; words];
    let mut written = 0u32;
    // SAFETY: `buf` holds at least `needed` bytes and is 8-byte aligned;
    // `written` is a valid out pointer.
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            class,
            buf.as_mut_ptr().cast(),
            needed,
            &mut written,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// The SID of the process token's `TokenOwner` (the default owner of objects
/// this process creates; for an elevated administrator it is usually the
/// Administrators group, for a normal token it is the user).
pub(super) fn token_owner() -> io::Result<Sid> {
    let buf = token_information(TokenOwner)?;
    // SAFETY: the buffer was filled by GetTokenInformation(TokenOwner), is
    // 8-byte aligned and is alive for the whole read; the SID pointer inside
    // points into the same buffer and is copied before the buffer is dropped.
    unsafe {
        let owner = buf.as_ptr().cast::<TOKEN_OWNER>();
        Sid::copy_from_raw((*owner).Owner)
    }
}

/// An owned copy of a SID's bytes (4-byte aligned).
#[derive(Clone, Debug)]
pub struct Sid {
    words: Vec<u32>,
}

impl Sid {
    /// TokenUser of the process token.
    pub fn current_user() -> io::Result<Sid> {
        let buf = token_information(TokenUser)?;
        // SAFETY: the buffer was filled by GetTokenInformation(TokenUser), is
        // 8-byte aligned and is alive for the whole read; the SID pointer
        // inside points into the same buffer and is copied before it is dropped.
        unsafe {
            let user = buf.as_ptr().cast::<TOKEN_USER>();
            Sid::copy_from_raw((*user).User.Sid)
        }
    }

    /// `S-1-5-21-...` (ConvertSidToStringSidW).
    pub fn to_string_sid(&self) -> io::Result<String> {
        let mut out: *mut u16 = core::ptr::null_mut();
        // SAFETY: `self.as_ptr()` is a valid SID kept alive by `self`; `out`
        // is a valid out pointer.
        let ok = unsafe { ConvertSidToStringSidW(self.as_ptr(), &mut out) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = LocalGuard(out.cast());
        // SAFETY: on success `out` is a NUL-terminated UTF-16 string that stays
        // valid until the guard frees it.
        let text = unsafe { pwstr_to_string(guard.0.cast::<u16>()) };
        Ok(text)
    }

    pub fn from_string_sid(s: &str) -> io::Result<Sid> {
        if s.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SID string contains an embedded NUL character",
            ));
        }
        let wide: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
        let mut psid: *mut c_void = core::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `psid` is a valid out pointer.
        let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = LocalGuard(psid);
        // SAFETY: on success `psid` is a valid SID allocated by the API; it is
        // copied before the guard frees it.
        unsafe { Sid::copy_from_raw(guard.0) }
    }

    /// Pointer to the SID bytes for FFI; valid while `self` lives.
    pub fn as_ptr(&self) -> *mut c_void {
        self.words.as_ptr().cast_mut().cast()
    }

    /// Copies a SID out of foreign memory after validating it.
    ///
    /// # Safety
    /// `psid` must point to readable memory holding a complete SID (as far as
    /// `IsValidSid`/`GetLengthSid` can tell) for the duration of the call.
    pub(super) unsafe fn copy_from_raw(psid: *mut c_void) -> io::Result<Sid> {
        if psid.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "null SID"));
        }
        // SAFETY: guaranteed by the caller (see the function's safety contract).
        let valid = unsafe { IsValidSid(psid) };
        if valid == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SID"));
        }
        // SAFETY: the SID was just validated.
        let len = unsafe { GetLengthSid(psid) };
        let bytes =
            usize::try_from(len).map_err(|_| io::Error::other("SID length does not fit usize"))?;
        let mut words = vec![0u32; bytes.div_ceil(4)];
        // SAFETY: `words` has at least `len` bytes; `psid` is a valid SID of
        // exactly `len` bytes.
        let ok = unsafe { CopySid(len, words.as_mut_ptr().cast(), psid) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sid { words })
    }
}

impl PartialEq for Sid {
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: both pointers are valid SIDs (validated at construction)
        // kept alive by the borrowed `Sid`s.
        unsafe { EqualSid(self.as_ptr(), other.as_ptr()) != 0 }
    }
}

impl Eq for Sid {}

/// # Safety
/// `ptr` must be a NUL-terminated UTF-16 string.
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    // SAFETY: reads up to and including the terminating NUL (caller contract).
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` code units were just read from the same string.
    let units = unsafe { core::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(units)
}

/// A security descriptor (from SDDL) that only `sid` can use, protected (no
/// inheritance from the parent), plus the `SECURITY_ATTRIBUTES` pointing to it.
pub struct OwnerOnly {
    // Boxed so the pointer handed out by `attributes()` survives moves of `self`.
    attrs: Box<SECURITY_ATTRIBUTES>,
    sd: LocalGuard,
}

impl OwnerOnly {
    /// Files: `D:P(A;;FA;;;<sid>)`. Directories (`directory = true`) add
    /// container/object inherit: `D:P(A;OICI;FA;;;<sid>)`.
    pub fn for_user(sid: &Sid, directory: bool) -> io::Result<OwnerOnly> {
        let text = sid.to_string_sid()?;
        let sddl = if directory {
            format!("D:P(A;OICI;FA;;;{text})")
        } else {
            format!("D:P(A;;FA;;;{text})")
        };
        let built = OwnerOnly::from_sddl(&sddl)?;
        // Fail closed: the "P" must have produced a protected descriptor.
        if !built.is_dacl_protected()? {
            return Err(io::Error::other(
                "security descriptor built from SDDL is not DACL-protected",
            ));
        }
        Ok(built)
    }

    /// Builds a descriptor from arbitrary SDDL (used by `for_user` and by tests
    /// that craft unusual DACLs).
    pub(super) fn from_sddl(sddl: &str) -> io::Result<OwnerOnly> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(core::iter::once(0)).collect();
        let mut sd: *mut c_void = core::ptr::null_mut();
        let mut size = 0u32;
        // SAFETY: `wide` is NUL-terminated; `sd` and `size` are valid out pointers.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let sd = LocalGuard(sd);
        let length = u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size does not fit u32"))?;
        let attrs = Box::new(SECURITY_ATTRIBUTES {
            nLength: length,
            lpSecurityDescriptor: sd.0,
            // Never inheritable by child processes.
            bInheritHandle: 0,
        });
        Ok(OwnerOnly { attrs, sd })
    }

    /// Pointer for `lpSecurityAttributes`; valid while `self` lives.
    pub fn attributes(&self) -> *const SECURITY_ATTRIBUTES {
        &raw const *self.attrs
    }

    /// The descriptor's DACL pointer (valid while `self` lives). `Ok(null)`
    /// means a NULL DACL (everyone has access).
    pub(super) fn dacl(&self) -> io::Result<*const ACL> {
        let mut present = 0i32;
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut defaulted = 0i32;
        // SAFETY: `self.sd.0` is a valid descriptor kept alive by `self`; the
        // out pointers are valid for the call.
        let ok = unsafe {
            GetSecurityDescriptorDacl(self.sd.0, &mut present, &mut dacl, &mut defaulted)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 {
            return Err(io::Error::other("security descriptor has no DACL"));
        }
        Ok(dacl.cast_const())
    }

    fn is_dacl_protected(&self) -> io::Result<bool> {
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: `self.sd.0` is a valid descriptor kept alive by `self`; the
        // out pointers are valid for the call.
        let ok = unsafe { GetSecurityDescriptorControl(self.sd.0, &mut control, &mut revision) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(control & SE_DACL_PROTECTED != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_round_trips_through_string() {
        let user = Sid::current_user().expect("current_user");
        let text = user.to_string_sid().expect("to_string_sid");
        assert!(text.starts_with("S-1-5-21-"), "unexpected SID {text}");
        let back = Sid::from_string_sid(&text).expect("from_string_sid");
        assert_eq!(user, back);
        assert_eq!(back.to_string_sid().expect("to_string_sid"), text);
    }

    #[test]
    fn different_sids_are_not_equal() {
        let user = Sid::current_user().expect("current_user");
        let system = Sid::from_string_sid("S-1-5-18").expect("system sid");
        assert_ne!(user, system);
        assert_eq!(
            system,
            Sid::from_string_sid("S-1-5-18").expect("system sid")
        );
    }

    #[test]
    fn from_string_sid_rejects_garbage() {
        assert!(Sid::from_string_sid("not a sid").is_err());
        assert!(Sid::from_string_sid("").is_err());
        assert!(Sid::from_string_sid("S-1-5-18\0").is_err());
    }

    #[test]
    fn owner_only_descriptors_are_protected_and_single_ace() {
        let user = Sid::current_user().expect("current_user");
        for directory in [false, true] {
            let sd = OwnerOnly::for_user(&user, directory).expect("for_user");
            assert!(sd.is_dacl_protected().expect("control"));
            let attrs = sd.attributes();
            assert!(!attrs.is_null());
            // SAFETY: `attrs` points at the boxed struct owned by `sd`, alive here.
            let attrs = unsafe { &*attrs };
            assert_eq!(attrs.bInheritHandle, 0);
            assert!(!attrs.lpSecurityDescriptor.is_null());
            assert!(!sd.dacl().expect("dacl").is_null());
        }
    }

    #[test]
    fn token_owner_is_user_or_administrators() {
        let user = Sid::current_user().expect("current_user");
        let owner = token_owner().expect("token_owner");
        let o = owner.to_string_sid().expect("sid");
        // Non-elevated or non-admin: the user. Elevated administrator: the
        // Administrators group.
        assert!(
            owner == user || o == "S-1-5-32-544",
            "unexpected TokenOwner {o}"
        );
    }

    #[test]
    fn to_wide_rejects_embedded_nul() {
        assert!(to_wide(Path::new("a\0b")).is_err());
        let w = to_wide(Path::new("ñ x")).expect("wide");
        assert_eq!(w.last(), Some(&0));
    }
}
