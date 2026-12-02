//! P6 (ADR 0054): protect `klavd`'s own process memory and keep it out of
//! error reports. Ported from the milestone 2 proof of concept `s3`.
//!
//! * [`restrict_process_access`] replaces the process DACL so that other
//!   processes of the same user can query it, wait for it and terminate it,
//!   but cannot read or write its memory, inject threads, duplicate handles
//!   into it, suspend it or rewrite its DACL. The user mask is `0x101401`
//!   (R3): `PROCESS_QUERY_INFORMATION` is in it so `taskkill /F` and
//!   `Stop-Process` can end `klavd`; it gives no memory read (`VM_READ` stays
//!   denied, and a dump needs it). The implicit owner rights
//!   (`READ_CONTROL | WRITE_DAC`) are neutralised with an explicit OWNER
//!   RIGHTS (`S-1-3-4`) ACE that grants `READ_CONTROL` only.
//!   Threads are separate kernel objects with their own DACL (measured: with
//!   only the process DACL a same-user process can still
//!   `OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
//!   THREAD_SUSPEND_RESUME)` every thread of the daemon), so the same function
//!   also sets the primary token's default DACL (inherited by every thread
//!   created later) and rewrites the DACL of every thread that already exists
//!   (R4).
//! * [`exclude_from_error_reports`] adds the executable name to the per-user
//!   WER exclusion list and sets this process's own error mode and WER flags
//!   (R5).
//!
//! Rule of the project: if a protection cannot be applied or verified, the
//! daemon does not start, so every failure is an `Err`.

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
    ERROR_NOT_ALL_ASSIGNED, HANDLE, INVALID_HANDLE_VALUE, LUID, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, IsValidSid,
    LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SE_DACL_PROTECTED, SE_PRIVILEGE_REMOVED, SetTokenInformation, TOKEN_ACCESS_MASK,
    TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_DEFAULT_DACL, TOKEN_PRIVILEGES,
    TOKEN_QUERY, TOKEN_USER, TokenDefaultDacl, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, SYNCHRONIZE, WRITE_DAC};
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI, WerAddExcludedApplication,
    WerGetFlags, WerRemoveExcludedApplication, WerSetFlags,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken, OpenThread,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    THREAD_QUERY_LIMITED_INFORMATION,
};

/// What the current user keeps on the process: see it, wait for it, end it (`0x101401`, R3).
/// `PROCESS_QUERY_INFORMATION` is what `taskkill /F` and `Stop-Process` need on top of
/// `PROCESS_TERMINATE`; it does not give `PROCESS_VM_READ`.
const USER_MASK: u32 =
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE;
const _: () = assert!(USER_MASK == 0x0010_1401);
/// What the current user keeps on each thread (and on every object created later without an
/// explicit security descriptor): see it and wait for it. No context, suspend, terminate.
const THREAD_USER_MASK: u32 = THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
/// What the (implicit) owner keeps: read the DACL, nothing else.
const OWNER_RIGHTS_MASK: u32 = READ_CONTROL;
/// Well-known OWNER RIGHTS SID.
const OWNER_RIGHTS_SID: &str = "S-1-3-4";

/// Error mode bits `exclude_from_error_reports` forces on for this process.
const ERROR_MODE_BITS: u32 = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX;
/// WER flags `exclude_from_error_reports` sets for this process: no heap in reports, no UI.
const WER_FLAGS: u32 = WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI;

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

/// Apply the process DACL (user: `0x101401`, that is query-limited + query + synchronize +
/// terminate; OWNER RIGHTS: read-control only; nobody else). Err if it cannot be applied OR if
/// reading the DACL back does not show exactly that.
///
/// Also (measured necessary in `s3`, R4): sets the primary token's default DACL so every
/// thread created afterwards is protected the same way (user: query-limited + synchronize;
/// OWNER RIGHTS: read-control), then rewrites and verifies the DACL of every thread that already
/// exists. Call it first thing in `main`. Side effect: every object created later WITHOUT an
/// explicit security descriptor (event, mutex, section, child process object, anonymous pipe...)
/// gets that restrictive default DACL, so such objects must pass explicit security attributes.
/// Measured: `CreatePipe` with default security, and so `Stdio::piped()`, fail with error 5.
pub fn restrict_process_access() -> io::Result<()> {
    let user = current_user_sid_string()?;
    apply_process_dacl(&user)?;
    restrict_threads(&user)
}

/// Exclude `exe_name` (file name only, e.g. "klavd.exe") from WER reporting for this user, and
/// set this process's own error mode so no fault dialog or report is raised. The exclusion is by
/// file name, per user, and is not removed when `klavd` exits (R5).
pub fn exclude_from_error_reports(exe_name: &str) -> io::Result<()> {
    let wide = exe_name_to_wide(exe_name)?;
    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call; FALSE = this user only.
    let hr = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
    check_hresult(hr, "WerAddExcludedApplication")?;

    // SAFETY: GetErrorMode/SetErrorMode take and return plain integers.
    let wanted = unsafe { GetErrorMode() } | ERROR_MODE_BITS;
    // SAFETY: see above; the previous mode returned by SetErrorMode is not needed.
    unsafe { SetErrorMode(wanted) };
    // SAFETY: plain integer call.
    let now = unsafe { GetErrorMode() };
    if now & ERROR_MODE_BITS != ERROR_MODE_BITS {
        return Err(io::Error::other(format!(
            "SetErrorMode did not stick: wanted bits {ERROR_MODE_BITS:#x}, mode is {now:#x}"
        )));
    }

    // SAFETY: plain integer argument.
    let hr = unsafe { WerSetFlags(WER_FLAGS) };
    check_hresult(hr, "WerSetFlags")?;
    let mut flags = 0u32;
    // SAFETY: the pseudo handle is always valid and `flags` is a valid out pointer.
    let hr = unsafe { WerGetFlags(current_process(), &mut flags) };
    check_hresult(hr, "WerGetFlags")?;
    if flags & WER_FLAGS != WER_FLAGS {
        return Err(io::Error::other(format!(
            "WerSetFlags did not stick: wanted {WER_FLAGS:#x}, got {flags:#x}"
        )));
    }
    Ok(())
}

/// Undo exclude_from_error_reports's registry change (for tests and uninstall).
pub fn remove_error_report_exclusion(exe_name: &str) -> io::Result<()> {
    let wide = exe_name_to_wide(exe_name)?;
    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the call; FALSE = this user only.
    let hr = unsafe { WerRemoveExcludedApplication(wide.as_ptr(), 0) };
    check_hresult(hr, "WerRemoveExcludedApplication")
}

/// The SDDL (or a description) that restrict_process_access applied, for logs and tests.
pub fn applied_descriptor() -> io::Result<String> {
    let live = read_security(current_process(), DACL_SECURITY_INFORMATION)?;
    sd_to_sddl(live.sd.0, DACL_SECURITY_INFORMATION)
}

/// Opens process `pid` with `access` rights and closes it again: `Ok(())`
/// if Windows allowed it, the OS error if not. For tests and diagnostics.
pub fn probe_open(pid: u32, access: u32) -> io::Result<()> {
    // SAFETY: OpenProcess takes plain integers (no inheritance); a null
    // result means failure and is checked before the handle is used.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // Closed on drop, exactly once.
    drop(OwnedHandle(handle));
    Ok(())
}

/// Removes `SeDebugPrivilege` from this process's token, once per process.
/// For tests only: an elevated administrator (the CI runner) holds it, and
/// it bypasses every DACL this module sets, so a test that probes a
/// restricted process from such a token would measure the privilege, not
/// the protection. Processes started afterwards inherit the reduced token.
/// A token without the privilege is left as it is.
#[doc(hidden)]
pub fn drop_debug_privilege() -> io::Result<()> {
    static DONE: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    DONE.get_or_init(|| remove_privilege("SeDebugPrivilege").map_err(|e| e.to_string()))
        .clone()
        .map_err(io::Error::other)
}

fn remove_privilege(name: &str) -> io::Result<()> {
    let wide = to_wide(name)?;
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `wide` is NUL-terminated and outlives the call; a null system
    // name means the local system; `luid` is a valid out pointer.
    if unsafe { LookupPrivilegeValueW(null(), wide.as_ptr(), &mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = open_own_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    let request = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_REMOVED,
        }],
    };
    // SAFETY: `token` has TOKEN_ADJUST_PRIVILEGES; `request` is a valid
    // TOKEN_PRIVILEGES with one entry; no previous state is asked for.
    let ok = unsafe { AdjustTokenPrivileges(token.0, 0, &request, 0, null_mut(), null_mut()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // AdjustTokenPrivileges succeeds even when it changed nothing:
    // ERROR_NOT_ALL_ASSIGNED then means the token never held the privilege,
    // which is the state wanted.
    let last = io::Error::last_os_error();
    match last.raw_os_error().and_then(|c| u32::try_from(c).ok()) {
        Some(0) | Some(ERROR_NOT_ALL_ASSIGNED) => Ok(()),
        _ => Err(last),
    }
}

// ---------------------------------------------------------------------------
// RAII guards
// ---------------------------------------------------------------------------

/// Memory allocated by the OS that must be released with `LocalFree`.
struct LocalMem(*mut c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from an API documented to return LocalAlloc'd memory
            // (ConvertString*/GetSecurityInfo) and is freed exactly once, here.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// A kernel handle closed on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle was returned by the OS to us and is closed exactly once, here.
            unsafe { CloseHandle(self.0) };
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn win32_error(code: u32) -> io::Error {
    match i32::try_from(code) {
        Ok(c) => io::Error::from_raw_os_error(c),
        Err(_) => io::Error::other(format!("Win32 error {code:#x}")),
    }
}

fn check_hresult(hr: i32, what: &str) -> io::Result<()> {
    if hr < 0 {
        let raw = u32::from_ne_bytes(hr.to_ne_bytes());
        return Err(io::Error::other(format!(
            "{what} failed: HRESULT {raw:#010x}"
        )));
    }
    Ok(())
}

fn to_wide(s: &str) -> io::Result<Vec<u16>> {
    if s.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains an interior NUL",
        ));
    }
    Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
}

fn exe_name_to_wide(exe_name: &str) -> io::Result<Vec<u16>> {
    if exe_name.is_empty() || exe_name.contains(['\\', '/', ':']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exe_name must be a bare file name such as \"klavd.exe\"",
        ));
    }
    to_wide(exe_name)
}

fn current_process() -> HANDLE {
    // SAFETY: GetCurrentProcess has no preconditions; it returns a pseudo handle (-1).
    unsafe { GetCurrentProcess() }
}

/// Read a NUL-terminated UTF-16 string returned by the OS.
fn wide_ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: `p` is non-null and points to a NUL-terminated UTF-16 string produced by the OS
    // that is still alive (the caller holds the owning `LocalMem`); we stop at the NUL.
    let units = unsafe {
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        std::slice::from_raw_parts(p, len)
    };
    String::from_utf16_lossy(units)
}

fn sid_to_string(sid: PSID) -> io::Result<String> {
    // SAFETY: IsValidSid only inspects the buffer `sid` points to; callers pass SIDs that live
    // inside a buffer they keep alive.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::other("invalid SID"));
    }
    let mut out: *mut u16 = null_mut();
    // SAFETY: `sid` was validated above; `out` is a valid out pointer.
    if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = LocalMem(out.cast());
    Ok(wide_ptr_to_string(guard.0.cast()))
}

fn sd_to_sddl(sd: PSECURITY_DESCRIPTOR, info: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
    let mut out: *mut u16 = null_mut();
    // SAFETY: `sd` is a valid security descriptor kept alive by the caller; `out` is a valid
    // out pointer and the optional length pointer may be null.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut out,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = LocalMem(out.cast());
    Ok(wide_ptr_to_string(guard.0.cast()))
}

// ---------------------------------------------------------------------------
// Current user
// ---------------------------------------------------------------------------

fn open_own_token(access: TOKEN_ACCESS_MASK) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo handle is valid, `token` is a valid out pointer.
    if unsafe { OpenProcessToken(current_process(), access, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(token))
}

/// Query a variable-length token information class into a pointer-aligned buffer.
fn query_token_buffer(token: HANDLE, class: i32) -> io::Result<Vec<usize>> {
    let mut needed = 0u32;
    // SAFETY: querying the required size with a null buffer of length 0 is the documented pattern.
    let ok = unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(io::Error::other("GetTokenInformation returned no size"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error().and_then(|c| u32::try_from(c).ok()) != Some(ERROR_INSUFFICIENT_BUFFER) {
        return Err(err);
    }
    // usize elements keep the buffer pointer-aligned, as TOKEN_USER / TOKEN_DEFAULT_DACL require.
    let words = usize::try_from(needed)
        .map_err(io::Error::other)?
        .div_ceil(size_of::<usize>());
    let mut buf = vec![0usize; words.max(1)];
    let bytes = u32::try_from(buf.len() * size_of::<usize>()).map_err(io::Error::other)?;
    // SAFETY: `buf` is writable for `bytes` bytes and `needed` is a valid out pointer.
    let ok =
        unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), bytes, &mut needed) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// String form of the SID of the user running this process (TokenUser).
fn current_user_sid_string() -> io::Result<String> {
    let token = open_own_token(TOKEN_QUERY)?;
    let buf = query_token_buffer(token.0, TokenUser)?;
    sid_to_string(token_user_sid(&buf))
}

fn token_user_sid(buf: &[usize]) -> PSID {
    // SAFETY: `buf` was filled by GetTokenInformation(TokenUser), so it starts with a TOKEN_USER
    // (pointer aligned thanks to usize elements) whose Sid points into the same buffer.
    unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
}

// ---------------------------------------------------------------------------
// SDDL, DACL application and read-back
// ---------------------------------------------------------------------------

fn restricted_sddl(user_sid: &str) -> String {
    format!("D:P(A;;{USER_MASK:#x};;;{user_sid})(A;;RC;;;OW)")
}

fn expected_aces(user_sid: &str) -> Vec<(u32, String)> {
    vec![
        (USER_MASK, user_sid.to_owned()),
        (OWNER_RIGHTS_MASK, OWNER_RIGHTS_SID.to_owned()),
    ]
}

/// DACL for threads and (through the token default DACL) for objects created later: the user
/// keeps query-limited + synchronize, OWNER RIGHTS keeps read-control, nobody else.
fn thread_sddl(user_sid: &str) -> String {
    format!("D:P(A;;{THREAD_USER_MASK:#x};;;{user_sid})(A;;RC;;;OW)")
}

fn expected_thread_aces(user_sid: &str) -> Vec<(u32, String)> {
    vec![
        (THREAD_USER_MASK, user_sid.to_owned()),
        (OWNER_RIGHTS_MASK, OWNER_RIGHTS_SID.to_owned()),
    ]
}

/// The process-object part of the protection (DACL set + read-back verification).
fn apply_process_dacl(user_sid: &str) -> io::Result<()> {
    set_dacl_from_sddl(current_process(), &restricted_sddl(user_sid), true)?;
    verify_live_dacl(&expected_aces(user_sid))
}

/// Parse an SDDL string into a self-relative security descriptor (LocalAlloc'd).
fn parse_sddl(sddl: &str) -> io::Result<LocalMem> {
    let wide = to_wide(sddl)?;
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `wide` is NUL-terminated and outlives the call; `sd` is a valid out pointer; the
    // optional size pointer may be null.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalMem(sd))
}

fn sd_dacl(sd: PSECURITY_DESCRIPTOR) -> io::Result<*mut ACL> {
    let mut present = 0i32;
    let mut dacl: *mut ACL = null_mut();
    let mut defaulted = 0i32;
    // SAFETY: `sd` is a valid descriptor kept alive by the caller; all out pointers are valid.
    if unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // A NULL DACL means "everyone has full access": never acceptable here.
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other(
            "security descriptor has no (or a NULL) DACL",
        ));
    }
    Ok(dacl)
}

/// Replace the DACL of the kernel object `handle` with the DACL parsed from `sddl`.
fn set_dacl_from_sddl(handle: HANDLE, sddl: &str, protected: bool) -> io::Result<()> {
    let sd = parse_sddl(sddl)?;
    let dacl = sd_dacl(sd.0)?;
    let mut info = DACL_SECURITY_INFORMATION;
    if protected {
        info |= PROTECTED_DACL_SECURITY_INFORMATION;
    }
    // SAFETY: `handle` is a valid kernel handle (or pseudo handle) with WRITE_DAC; `dacl` points
    // into `sd`, which is alive until after the call; owner/group/SACL are not requested (null).
    let rc = unsafe {
        SetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            info,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if rc != 0 {
        return Err(win32_error(rc));
    }
    Ok(())
}

/// Security descriptor returned by `GetSecurityInfo`.
struct LiveSecurity {
    sd: LocalMem,
}

fn read_security(handle: HANDLE, info: OBJECT_SECURITY_INFORMATION) -> io::Result<LiveSecurity> {
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is valid and has READ_CONTROL; only the descriptor out pointer is
    // requested (the other out pointers are optional and may be null); the result is
    // LocalAlloc'd and owned by the returned guard.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            info,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(win32_error(rc));
    }
    Ok(LiveSecurity { sd: LocalMem(sd) })
}

/// One decoded ACE of a DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AceInfo {
    ace_type: u8,
    flags: u8,
    mask: u32,
    sid: String,
}

/// Decoded view of a security descriptor's DACL (and owner, when present).
#[derive(Debug)]
#[allow(dead_code)] // `owner` is only read by tests and by Debug output
struct DaclSummary {
    protected: bool,
    owner: Option<String>,
    aces: Vec<AceInfo>,
}

fn read_ace(dacl: *const ACL, index: u32) -> io::Result<AceInfo> {
    let mut ace: *mut c_void = null_mut();
    // SAFETY: `dacl` is a valid ACL kept alive by the caller and `index` < AceCount.
    if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetAce returned a pointer to an ACE inside the ACL; every ACE starts with an ACE_HEADER.
    let header = unsafe { *ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
    if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
        return Ok(AceInfo {
            ace_type: header.AceType,
            flags: header.AceFlags,
            mask: 0,
            sid: String::new(),
        });
    }
    let ace = ace.cast::<windows_sys::Win32::Security::ACCESS_ALLOWED_ACE>();
    // SAFETY: the ACE is an ACCESS_ALLOWED_ACE (checked by type); `SidStart` is the first DWORD of
    // the trailing SID, so its address is the SID pointer; no reference is created.
    let (mask, sid_ptr) = unsafe {
        (
            (*ace).Mask,
            std::ptr::addr_of_mut!((*ace).SidStart).cast::<c_void>(),
        )
    };
    Ok(AceInfo {
        ace_type: header.AceType,
        flags: header.AceFlags,
        mask,
        sid: sid_to_string(sid_ptr)?,
    })
}

fn decode_acl(dacl: *const ACL) -> io::Result<Vec<AceInfo>> {
    // SAFETY: `dacl` is a valid ACL kept alive by the caller; AceCount is a plain field read.
    let count = unsafe { (*dacl).AceCount };
    (0..u32::from(count)).map(|i| read_ace(dacl, i)).collect()
}

fn summarize_sd(sd: PSECURITY_DESCRIPTOR) -> io::Result<DaclSummary> {
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `sd` is a valid descriptor kept alive by the caller; out pointers are valid.
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut owner_ptr: PSID = null_mut();
    let mut defaulted = 0i32;
    // SAFETY: as above.
    if unsafe { GetSecurityDescriptorOwner(sd, &mut owner_ptr, &mut defaulted) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let owner = if owner_ptr.is_null() {
        None
    } else {
        Some(sid_to_string(owner_ptr)?)
    };

    let aces = decode_acl(sd_dacl(sd)?)?;
    Ok(DaclSummary {
        protected: control & SE_DACL_PROTECTED != 0,
        owner,
        aces,
    })
}

fn verify_summary(summary: &DaclSummary, expected: &[(u32, String)]) -> io::Result<()> {
    if !summary.protected {
        return Err(io::Error::other(
            "DACL is not protected (SE_DACL_PROTECTED missing)",
        ));
    }
    verify_aces(&summary.aces, expected)
}

fn verify_aces(aces: &[AceInfo], expected: &[(u32, String)]) -> io::Result<()> {
    if aces.len() != expected.len() {
        return Err(io::Error::other(format!(
            "DACL has {} ACEs, expected {}: {aces:?}",
            aces.len(),
            expected.len(),
        )));
    }
    for (ace, (mask, sid)) in aces.iter().zip(expected) {
        if u32::from(ace.ace_type) != ACCESS_ALLOWED_ACE_TYPE
            || ace.flags != 0
            || ace.mask != *mask
            || ace.sid != *sid
        {
            return Err(io::Error::other(format!(
                "DACL ACE {ace:?} does not match expected mask {mask:#x} for {sid}"
            )));
        }
    }
    Ok(())
}

/// Read the live process DACL back and check it is exactly `expected` and protected.
fn verify_live_dacl(expected: &[(u32, String)]) -> io::Result<()> {
    let live = read_security(
        current_process(),
        DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
    )?;
    verify_summary(&summarize_sd(live.sd.0)?, expected)
}

// ---------------------------------------------------------------------------
// Threads: separate kernel objects, they do NOT follow the process DACL
// ---------------------------------------------------------------------------

/// Protect every thread: future ones through the token default DACL, existing ones one by one.
fn restrict_threads(user_sid: &str) -> io::Result<()> {
    // 1. Threads created from now on take their DACL from the primary token's default DACL.
    set_token_default_dacl(user_sid)?;
    // 2. Threads that already exist (loader / runtime threads, the main thread) are rewritten.
    //    Done after step 1, so a thread created while sweeping is covered by step 1.
    let sddl = thread_sddl(user_sid);
    let expected = expected_thread_aces(user_sid);
    for tid in own_thread_ids()? {
        restrict_one_thread(tid, &sddl, &expected)?;
    }
    // 3. Verify by reading back: a second enumeration also catches threads born during step 2.
    for tid in own_thread_ids()? {
        verify_one_thread(tid, &expected)?;
    }
    Ok(())
}

fn set_token_default_dacl(user_sid: &str) -> io::Result<()> {
    let sd = parse_sddl(&thread_sddl(user_sid))?;
    let dacl = sd_dacl(sd.0)?;
    let token = open_own_token(TOKEN_ADJUST_DEFAULT | TOKEN_QUERY)?;
    let info = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
    let len = u32::try_from(size_of::<TOKEN_DEFAULT_DACL>()).map_err(io::Error::other)?;
    // SAFETY: `token` has TOKEN_ADJUST_DEFAULT; `info` is a valid TOKEN_DEFAULT_DACL whose ACL
    // lives inside `sd`, which outlives the call (the kernel copies the ACL).
    let ok =
        unsafe { SetTokenInformation(token.0, TokenDefaultDacl, (&raw const info).cast(), len) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let buf = query_token_buffer(token.0, TokenDefaultDacl)?;
    // SAFETY: the buffer was filled by GetTokenInformation(TokenDefaultDacl), so it starts with a
    // pointer-aligned TOKEN_DEFAULT_DACL whose ACL pointer targets the same buffer.
    let acl = unsafe { (*buf.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    if acl.is_null() {
        return Err(io::Error::other(
            "token default DACL is NULL after setting it",
        ));
    }
    verify_aces(&decode_acl(acl)?, &expected_thread_aces(user_sid))
}

/// Thread ids of this process, from a Toolhelp snapshot.
fn own_thread_ids() -> io::Result<Vec<u32>> {
    // SAFETY: plain integer arguments; the process id is ignored for TH32CS_SNAPTHREAD.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Err(io::Error::last_os_error());
    }
    let snap = OwnedHandle(snap);
    // SAFETY: plain call.
    let me = unsafe { GetCurrentProcessId() };
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(size_of::<THREADENTRY32>()).map_err(io::Error::other)?,
        cntUsage: 0,
        th32ThreadID: 0,
        th32OwnerProcessID: 0,
        tpBasePri: 0,
        tpDeltaPri: 0,
        dwFlags: 0,
    };
    let mut ids = Vec::new();
    // SAFETY: `snap` is a valid snapshot handle and `entry.dwSize` is set, as required.
    let mut more = unsafe { Thread32First(snap.0, &mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == me {
            ids.push(entry.th32ThreadID);
        }
        // SAFETY: as above.
        more = unsafe { Thread32Next(snap.0, &mut entry) } != 0;
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error().and_then(|c| u32::try_from(c).ok()) != Some(ERROR_NO_MORE_FILES) {
        return Err(err);
    }
    if ids.is_empty() {
        return Err(io::Error::other(
            "thread snapshot lists no thread of this process",
        ));
    }
    Ok(ids)
}

/// Open a thread; `Ok(None)` if it no longer exists (ERROR_INVALID_PARAMETER).
fn open_thread(tid: u32, access: u32) -> io::Result<Option<OwnedHandle>> {
    // SAFETY: plain integer arguments; NULL means failure.
    let h = unsafe { OpenThread(access, 0, tid) };
    if !h.is_null() {
        return Ok(Some(OwnedHandle(h)));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error().and_then(|c| u32::try_from(c).ok()) == Some(ERROR_INVALID_PARAMETER) {
        return Ok(None);
    }
    Err(err)
}

fn restrict_one_thread(tid: u32, sddl: &str, expected: &[(u32, String)]) -> io::Result<()> {
    // Already protected (second call, or created after the token default DACL was set)? Then
    // WRITE_DAC is no longer obtainable, and not needed.
    if let Some(h) = open_thread(tid, READ_CONTROL)? {
        if verify_aces_of(h.0, expected).is_ok() {
            return Ok(());
        }
    } else {
        return Ok(());
    }
    let Some(h) = open_thread(tid, WRITE_DAC | READ_CONTROL)? else {
        return Ok(());
    };
    set_dacl_from_sddl(h.0, sddl, true)?;
    verify_aces_of(h.0, expected)
}

fn verify_one_thread(tid: u32, expected: &[(u32, String)]) -> io::Result<()> {
    let Some(h) = open_thread(tid, READ_CONTROL)? else {
        return Ok(());
    };
    verify_aces_of(h.0, expected)
}

/// Check a thread's DACL by its ACEs only. SE_DACL_PROTECTED is not required here: it only blocks
/// inheritance from a parent container, which a thread object never has, and a thread created
/// after `set_token_default_dacl` gets exactly the expected ACEs from the token default DACL
/// without that bit. Requiring it made `klavd` refuse to start when the OS created a thread (a
/// loader or thread-pool worker) between setting the token default and the sweep. The process
/// DACL keeps the stricter check in `verify_live_dacl`.
fn verify_aces_of(handle: HANDLE, expected: &[(u32, String)]) -> io::Result<()> {
    let live = read_security(handle, DACL_SECURITY_INFORMATION)?;
    verify_aces(&summarize_sd(live.sd.0)?.aces, expected)
}

// ---------------------------------------------------------------------------
// Tests (real OS, real child processes)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{TOKEN_ELEVATION, TokenElevation};

    /// The canonical `S-1-...` form of a SID as SDDL prints it. SDDL writes some SIDs as
    /// aliases: the built-in Administrator account, which `windows-latest` runs as, comes
    /// out as `LA`.
    fn canonical_sid(sddl_sid: &str) -> io::Result<String> {
        let wide: Vec<u16> = sddl_sid.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sid: PSID = null_mut();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call; `sid` is a
        // valid out pointer.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = LocalMem(sid.cast());
        sid_to_string(guard.0.cast())
    }

    /// The SIDs of the ACEs in an SDDL DACL, in canonical form.
    fn ace_sids(sddl: &str) -> Vec<String> {
        sddl.split('(')
            .skip(1)
            .filter_map(|ace| ace.trim_end_matches(')').rsplit(';').next())
            .map(|sid| canonical_sid(sid).unwrap_or_else(|e| panic!("bad SID {sid}: {e}")))
            .collect()
    }
    use windows_sys::Win32::Storage::FileSystem::{WRITE_DAC, WRITE_OWNER};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, GetCurrentThreadId, GetExitCodeProcess, PROCESS_ALL_ACCESS,
        PROCESS_CREATE_PROCESS, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_SET_INFORMATION,
        PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME, PROCESS_VM_OPERATION, PROCESS_VM_READ,
        PROCESS_VM_WRITE, QueryFullProcessImageNameW, THREAD_ALL_ACCESS,
        THREAD_DIRECT_IMPERSONATION, THREAD_GET_CONTEXT, THREAD_IMPERSONATE,
        THREAD_QUERY_INFORMATION, THREAD_RESUME, THREAD_SET_CONTEXT, THREAD_SET_INFORMATION,
        THREAD_SET_LIMITED_INFORMATION, THREAD_SET_THREAD_TOKEN, THREAD_SUSPEND_RESUME,
        THREAD_TERMINATE, TerminateProcess, WaitForSingleObject,
    };

    const DENIED_CODE: i32 = 5; // ERROR_ACCESS_DENIED
    const _: () = assert!(ERROR_ACCESS_DENIED == 5);

    /// The test this binary re-invokes as the child process.
    const CHILD_TEST: &str = "windows::protect::tests::child_entry";
    /// Environment variable that turns `child_entry` on, with the mode.
    const CHILD_MODE: &str = "KLAV_PROTECT_CHILD";
    /// Environment variable with the parent test's pid.
    const CHILD_PARENT_PID: &str = "KLAV_PROTECT_PARENT_PID";

    /// Rights the user must keep on a restricted process.
    const ALLOWED: &[(&str, u32)] = &[
        (
            "PROCESS_QUERY_LIMITED_INFORMATION",
            PROCESS_QUERY_LIMITED_INFORMATION,
        ),
        ("PROCESS_QUERY_INFORMATION (R3)", PROCESS_QUERY_INFORMATION),
        ("SYNCHRONIZE", SYNCHRONIZE),
        ("PROCESS_TERMINATE", PROCESS_TERMINATE),
        (
            "READ_CONTROL (granted by the OWNER RIGHTS ACE)",
            READ_CONTROL,
        ),
        (
            "QUERY_LIMITED|QUERY|SYNCHRONIZE|TERMINATE|READ_CONTROL",
            USER_MASK | READ_CONTROL,
        ),
    ];

    /// Rights that must be refused on a restricted process.
    const DENIED: &[(&str, u32)] = &[
        ("PROCESS_VM_READ", PROCESS_VM_READ),
        ("PROCESS_VM_WRITE", PROCESS_VM_WRITE),
        ("PROCESS_VM_OPERATION", PROCESS_VM_OPERATION),
        ("PROCESS_CREATE_THREAD", PROCESS_CREATE_THREAD),
        ("PROCESS_DUP_HANDLE", PROCESS_DUP_HANDLE),
        ("PROCESS_SET_INFORMATION", PROCESS_SET_INFORMATION),
        ("PROCESS_SUSPEND_RESUME", PROCESS_SUSPEND_RESUME),
        ("PROCESS_CREATE_PROCESS", PROCESS_CREATE_PROCESS),
        ("PROCESS_SET_QUOTA", PROCESS_SET_QUOTA),
        ("PROCESS_ALL_ACCESS", PROCESS_ALL_ACCESS),
        ("WRITE_DAC", WRITE_DAC),
        ("WRITE_OWNER", WRITE_OWNER),
        (
            "MiniDumpWriteDump pair: PROCESS_QUERY_INFORMATION|PROCESS_VM_READ",
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        ),
        (
            "QUERY_LIMITED + VM_READ (mixed, one bad bit)",
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
        ),
    ];

    /// `Err(code)` carries the Win32 error of a failed OpenProcess.
    fn open_process(pid: u32, access: u32) -> Result<OwnedHandle, i32> {
        // SAFETY: OpenProcess takes plain integers; a NULL result means failure.
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(-1));
        }
        Ok(OwnedHandle(h))
    }

    fn is_elevated() -> bool {
        let token = open_own_token(TOKEN_QUERY).expect("open token");
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret = 0u32;
        // SAFETY: `elevation` is a valid out buffer of the size passed.
        let ok = unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                (&raw mut elevation).cast(),
                u32::try_from(size_of::<TOKEN_ELEVATION>()).expect("size"),
                &mut ret,
            )
        };
        assert_ne!(ok, 0, "GetTokenInformation(TokenElevation)");
        elevation.TokenIsElevated != 0
    }

    // ---- child process plumbing ------------------------------------------------------------

    /// Entry point of the child process: a no-op unless the parent test set `KLAV_PROTECT_CHILD`.
    /// Its standard output is the protocol the parent reads, hence the prints.
    #[test]
    #[allow(clippy::print_stdout)]
    fn child_entry() {
        let Ok(mode) = std::env::var(CHILD_MODE) else {
            return;
        };
        if mode == "grandchild" {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            return;
        }
        // libtest printed "test ... " without a newline: start our protocol lines on a fresh line.
        println!();
        let user = current_user_sid_string().expect("user sid");
        // A thread that exists BEFORE the restriction (like loader / runtime threads at startup).
        let pre_thread = park_thread();
        println!("PROTECT-INFO pre_tid={}", pre_thread.0);
        match mode.as_str() {
            "restricted" => {
                restrict_process_access().expect("restrict_process_access");
                // Second call: proves GetCurrentProcess() pseudo handle keeps working with
                // SetSecurityInfo after the DACL was already restricted.
                println!(
                    "PROTECT-INFO second_restrict={:?}",
                    restrict_process_access().map_err(|e| e.to_string())
                );
                println!(
                    "PROTECT-INFO sddl={}",
                    applied_descriptor().expect("applied_descriptor")
                );
            }
            "process_only" => {
                // The OLD behaviour (process DACL only): kept to measure the thread gap.
                apply_process_dacl(&user).expect("apply_process_dacl");
            }
            "no_owner_rights" => {
                let sddl = format!("D:P(A;;{USER_MASK:#x};;;{user})");
                set_dacl_from_sddl(current_process(), &sddl, true).expect("apply DACL without OW");
            }
            "unrestricted" => {}
            other => panic!("unknown KLAV_PROTECT_CHILD mode {other}"),
        }
        // A thread created AFTER the restriction (like tokio workers started later) and the
        // current one (the libtest test thread, created before it).
        let post_thread = park_thread();
        println!("PROTECT-INFO post_tid={}", post_thread.0);
        // SAFETY: plain call.
        println!("PROTECT-INFO cur_tid={}", unsafe { GetCurrentThreadId() });
        // Side effect of the token default DACL: a process created by the daemon gets the default
        // DACL of the creator's token as ITS process DACL.
        let mut grandchild = Command::new(std::env::current_exe().expect("current_exe"))
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_MODE, "grandchild")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn grandchild");
        println!("PROTECT-INFO grandchild_pid={}", grandchild.id());
        // Std's Stdio::piped() creates an anonymous pipe with default security.
        let piped = Command::new(system32("cmd.exe"))
            .args(["/c", "exit", "0"])
            .stdin(Stdio::piped())
            .status()
            .map(|s| s.success())
            .map_err(|e| e.raw_os_error());
        println!("PROTECT-INFO piped_spawn={piped:?}");
        // tokio worker and blocking-pool threads, all started after the restriction.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build()
            .expect("tokio runtime");
        let tids = runtime.block_on(async {
            let mut tasks = Vec::new();
            for i in 0..12u64 {
                tasks.push(tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(5 + i)).await;
                    // SAFETY: plain call.
                    unsafe { GetCurrentThreadId() }
                }));
            }
            tasks.push(tokio::task::spawn_blocking(|| {
                // SAFETY: plain call.
                unsafe { GetCurrentThreadId() }
            }));
            let mut out = std::collections::BTreeSet::new();
            for t in tasks {
                out.insert(t.await.expect("task"));
            }
            out
        });
        println!(
            "PROTECT-INFO tokio_tids={}",
            tids.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        // What klavd does on every connection after its restriction (R6, R7): the server
        // learns the client's user by impersonation, the client learns the server's.
        println!(
            "PROTECT-INFO pipe_identities={:?}",
            runtime.block_on(pipe_identities(&user))
        );
        // Self-side effects and "the daemon opening clients" (question e).
        let parent: u32 = std::env::var(CHILD_PARENT_PID)
            .expect("parent pid")
            .parse()
            .expect("pid");
        println!(
            "PROTECT-INFO open_parent_query_limited={:?}",
            open_process(parent, PROCESS_QUERY_LIMITED_INFORMATION).map(|_| ())
        );
        println!(
            "PROTECT-INFO open_parent_vm_read={:?}",
            open_process(parent, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION).map(|_| ())
        );
        // SAFETY: plain call.
        let me = unsafe { GetCurrentProcessId() };
        println!(
            "PROTECT-INFO open_self_query_limited={:?}",
            open_process(me, PROCESS_QUERY_LIMITED_INFORMATION).map(|_| ())
        );
        println!(
            "PROTECT-INFO open_self_vm_read={:?}",
            open_process(me, PROCESS_VM_READ).map(|_| ())
        );
        let token = open_own_token(TOKEN_QUERY).expect("token");
        let buf = query_token_buffer(token.0, TokenDefaultDacl).expect("default dacl");
        // SAFETY: filled by GetTokenInformation(TokenDefaultDacl), pointer-aligned buffer.
        let acl = unsafe { (*buf.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
        println!(
            "PROTECT-INFO token_default_dacl_aces={}",
            decode_acl(acl).expect("decode").len()
        );
        println!("PROTECT-INFO user={user}");
        println!("PROTECT-INFO elevated={}", is_elevated());
        let live = read_security(
            current_process(),
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
        )
        .expect("read");
        let summary = summarize_sd(live.sd.0).expect("summary");
        println!(
            "PROTECT-INFO owner={:?} protected={}",
            summary.owner, summary.protected
        );
        println!("PROTECT-READY {me}");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        let _ = grandchild.kill();
        let _ = grandchild.wait();
        for (_, t) in [pre_thread, post_thread] {
            t.thread().unpark();
            let _ = t.join();
        }
    }

    /// Spawn a parked thread and return its thread id with its join handle.
    fn park_thread() -> (u32, std::thread::JoinHandle<()>) {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            // SAFETY: plain call.
            tx.send(unsafe { GetCurrentThreadId() }).expect("send tid");
            std::thread::park();
        });
        (rx.recv().expect("tid"), handle)
    }

    /// A Windows tool by its absolute path in `%SystemRoot%\System32`, never by name (a
    /// program of the same name earlier in `PATH` would run instead).
    fn system32(exe: &str) -> std::path::PathBuf {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot is set");
        std::path::Path::new(&root).join("System32").join(exe)
    }

    /// One pipe connection inside this process, as `klavd` handles each one: the server reads
    /// the client's user by impersonation (R6) and the client reads the server's user and
    /// image (R7). Run in the child after the restriction: the impersonation token is created
    /// while the restrictive token default DACL is in force.
    async fn pipe_identities(user: &str) -> Result<(), String> {
        use crate::windows::{peer, pipe};
        let name = format!(r"\\.\pipe\klav-protect-test-{}", std::process::id());
        let mut server = pipe::PipeServer::bind(&name).map_err(|e| format!("bind: {e}"))?;
        let (client, accepted) = tokio::join!(pipe::connect(&name), server.accept());
        let client = client.map_err(|e| format!("connect: {e}"))?;
        let accepted = accepted.map_err(|e| format!("accept: {e}"))?;
        let seen = peer::client_user_sid(&accepted).map_err(|e| format!("client_user_sid: {e}"))?;
        let server_side =
            peer::server_identity(&client).map_err(|e| format!("server_identity: {e}"))?;
        if seen != user || server_side.user_sid != user {
            return Err(format!(
                "users differ: process {user}, client seen {seen}, server seen {}",
                server_side.user_sid
            ));
        }
        Ok(())
    }

    /// `Err(code)` carries the Win32 error of a failed OpenThread.
    fn probe_thread(tid: u32, access: u32) -> Result<OwnedHandle, i32> {
        match open_thread(tid, access) {
            Ok(Some(h)) => Ok(h),
            Ok(None) => Err(i32::try_from(ERROR_INVALID_PARAMETER).unwrap_or(-1)),
            Err(e) => Err(e.raw_os_error().unwrap_or(-1)),
        }
    }

    /// A running child: killed and reaped on drop so a failed assertion never leaks a process.
    struct TestChild {
        child: Child,
        stdin: Option<ChildStdin>,
        /// Kept open so the child's final libtest output does not hit a broken pipe.
        _stdout: BufReader<ChildStdout>,
        pid: u32,
        info: Vec<String>,
    }

    impl TestChild {
        fn spawn(mode: &str) -> TestChild {
            // The parent probes as a plain user would: without SeDebugPrivilege, which an
            // elevated runner holds and which bypasses every DACL. The child inherits the
            // reduced token.
            drop_debug_privilege().expect("drop SeDebugPrivilege");
            // SAFETY: plain call.
            let parent = unsafe { GetCurrentProcessId() };
            let exe = std::env::current_exe().expect("current_exe");
            let mut child = Command::new(exe)
                .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD_MODE, mode)
                .env(CHILD_PARENT_PID, parent.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn child");
            let stdin = child.stdin.take();
            let stdout = child.stdout.take().expect("stdout");
            let pid = child.id();
            let mut info = Vec::new();
            let mut ready = false;
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).expect("read child stdout") == 0 {
                    break;
                }
                let line = line.trim_end().to_owned();
                if let Some(rest) = line.strip_prefix("PROTECT-INFO ") {
                    info.push(rest.to_owned());
                } else if let Some(rest) = line.strip_prefix("PROTECT-READY ") {
                    assert_eq!(rest.trim(), pid.to_string(), "child reported another pid");
                    ready = true;
                    break;
                }
            }
            let guard = TestChild {
                child,
                stdin,
                _stdout: reader,
                pid,
                info,
            };
            assert!(
                ready,
                "child ({mode}) exited before reporting ready; info so far: {:?}",
                guard.info
            );
            guard
        }

        fn info(&self, key: &str) -> &str {
            self.info
                .iter()
                .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
                .unwrap_or_else(|| panic!("no PROTECT-INFO {key} in {:?}", self.info))
        }

        /// Close the child's stdin so it exits by itself.
        fn release(&mut self) {
            drop(self.stdin.take());
        }
    }

    impl Drop for TestChild {
        fn drop(&mut self) {
            drop(self.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn assert_rights(pid: u32, table: &[(&str, u32)], expect_allowed: bool, label: &str) {
        for (name, access) in table {
            match (open_process(pid, *access), expect_allowed) {
                (Ok(_), true) => {}
                (Err(code), false) => {
                    assert_eq!(
                        code, DENIED_CODE,
                        "[{label}] {name}: expected ERROR_ACCESS_DENIED, got {code}"
                    );
                }
                (Ok(_), false) => {
                    panic!("[{label}] {name} ({access:#x}) was GRANTED but must be denied")
                }
                (Err(code), true) => panic!(
                    "[{label}] {name} ({access:#x}) denied with error {code} but must be allowed"
                ),
            }
        }
    }

    fn image_name(pid: u32) -> io::Result<String> {
        let h = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)
            .map_err(io::Error::from_raw_os_error)?;
        let mut buf = vec![0u16; 1024];
        let mut len = u32::try_from(buf.len()).map_err(io::Error::other)?;
        // SAFETY: `buf` is writable for `len` u16 units; `len` is a valid in/out pointer.
        if unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(usize::try_from(len).map_err(io::Error::other)?);
        Ok(String::from_utf16_lossy(&buf))
    }

    fn tasklist_line(pid: u32) -> String {
        let out = Command::new(system32("tasklist.exe"))
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
            .expect("run tasklist");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    // ---- tests -------------------------------------------------------------------------------

    #[test]
    fn restricted_child_allows_only_query_wait_and_terminate() {
        let child = TestChild::spawn("restricted");
        assert_rights(child.pid, ALLOWED, true, "restricted");
        assert_rights(child.pid, DENIED, false, "restricted");

        // QueryFullProcessImageNameW works with the allowed (limited) handle.
        let image = image_name(child.pid).expect("QueryFullProcessImageNameW on restricted child");
        let own = std::env::current_exe().expect("current_exe");
        assert_eq!(image.to_lowercase(), own.to_string_lossy().to_lowercase());

        // Task Manager / tasklist still see the process.
        let line = tasklist_line(child.pid);
        assert!(
            line.contains(&format!("\"{}\"", child.pid)),
            "tasklist does not list the child: {line}"
        );

        // What the child saw from its own side.
        assert_eq!(
            child.info("second_restrict"),
            "Ok(())",
            "restricting twice via the pseudo handle must work"
        );
        assert_eq!(
            child.info("open_parent_query_limited"),
            "Ok(())",
            "daemon must still open OTHER processes"
        );
        assert_eq!(
            child.info("open_parent_vm_read"),
            "Ok(())",
            "daemon's own ability to open others is unaffected"
        );
        assert_eq!(child.info("open_self_query_limited"), "Ok(())");
        assert_eq!(
            child.info("open_self_vm_read"),
            format!("Err({DENIED_CODE})"),
            "self VM_READ is denied (side effect)"
        );
        let sddl = child.info("sddl");
        assert!(sddl.starts_with("D:P("), "unexpected SDDL {sddl}");
        assert!(
            ace_sids(sddl).iter().any(|sid| sid == child.info("user")),
            "user ACE missing in {sddl}"
        );
        assert!(
            sddl.ends_with("(A;;RC;;;OW)"),
            "OWNER RIGHTS ACE missing in {sddl}"
        );
        assert!(
            sddl.contains("(A;;0x101401;;;"),
            "user mask must be 0x101401 (R3) in {sddl}"
        );
        // klavd still identifies its clients, and is identified, after the restriction.
        assert_eq!(child.info("pipe_identities"), "Ok(())");
    }

    /// `probe_open`, the safe probe `klav-daemon`'s integration test uses on `klavd`.
    #[test]
    fn probe_open_reports_what_the_restricted_process_allows() {
        let child = TestChild::spawn("restricted");
        let err = probe_open(child.pid, PROCESS_VM_READ).expect_err("VM_READ must be denied");
        assert_eq!(err.raw_os_error(), Some(DENIED_CODE));
        probe_open(child.pid, PROCESS_QUERY_LIMITED_INFORMATION).expect("QUERY_LIMITED allowed");
        // The control grants what the restricted child refuses, else the probe proves nothing.
        let control = TestChild::spawn("unrestricted");
        probe_open(control.pid, PROCESS_VM_READ).expect("control: VM_READ allowed");
    }

    /// Thread rights that would allow reading registers, hijacking or stopping a thread.
    const THREAD_DENIED: &[(&str, u32)] = &[
        ("THREAD_GET_CONTEXT", THREAD_GET_CONTEXT),
        ("THREAD_SET_CONTEXT", THREAD_SET_CONTEXT),
        ("THREAD_SUSPEND_RESUME", THREAD_SUSPEND_RESUME),
        ("THREAD_RESUME", THREAD_RESUME),
        ("THREAD_TERMINATE", THREAD_TERMINATE),
        ("THREAD_QUERY_INFORMATION", THREAD_QUERY_INFORMATION),
        ("THREAD_SET_INFORMATION", THREAD_SET_INFORMATION),
        (
            "THREAD_SET_LIMITED_INFORMATION",
            THREAD_SET_LIMITED_INFORMATION,
        ),
        ("THREAD_SET_THREAD_TOKEN", THREAD_SET_THREAD_TOKEN),
        ("THREAD_IMPERSONATE", THREAD_IMPERSONATE),
        ("THREAD_DIRECT_IMPERSONATION", THREAD_DIRECT_IMPERSONATION),
        ("THREAD_ALL_ACCESS", THREAD_ALL_ACCESS),
        ("WRITE_DAC", WRITE_DAC),
        ("WRITE_OWNER", WRITE_OWNER),
    ];
    const THREAD_ALLOWED: &[(&str, u32)] = &[
        (
            "THREAD_QUERY_LIMITED_INFORMATION",
            THREAD_QUERY_LIMITED_INFORMATION,
        ),
        ("SYNCHRONIZE", SYNCHRONIZE),
        ("READ_CONTROL", READ_CONTROL),
    ];

    fn child_tids(child: &TestChild) -> Vec<(String, u32)> {
        let mut out = Vec::new();
        for key in ["pre_tid", "cur_tid", "post_tid"] {
            out.push((key.to_owned(), child.info(key).parse().expect("tid")));
        }
        for (i, tid) in child.info("tokio_tids").split(',').enumerate() {
            out.push((format!("tokio#{i}"), tid.parse().expect("tid")));
        }
        out
    }

    fn assert_thread_rights(
        child: &TestChild,
        table: &[(&str, u32)],
        expect_allowed: bool,
        label: &str,
    ) {
        for (key, tid) in child_tids(child) {
            for (name, access) in table {
                match (probe_thread(tid, *access), expect_allowed) {
                    (Ok(_), true) => {}
                    (Err(code), false) => {
                        assert_eq!(
                            code, DENIED_CODE,
                            "[{label}] {key} tid {tid} {name}: expected 5, got {code}"
                        );
                    }
                    (Ok(_), false) => {
                        panic!("[{label}] {key} tid {tid}: {name} GRANTED but must be denied")
                    }
                    (Err(code), true) => panic!(
                        "[{label}] {key} tid {tid}: {name} denied ({code}) but must be allowed"
                    ),
                }
            }
        }
    }

    /// Finding: the process DACL alone leaves every thread open (registers readable and
    /// writable, suspend, APC injection through THREAD_SET_CONTEXT).
    #[test]
    fn process_dacl_alone_leaves_threads_open() {
        let child = TestChild::spawn("process_only");
        assert_rights(
            child.pid,
            &[("PROCESS_VM_READ", PROCESS_VM_READ)],
            false,
            "process-only",
        );
        assert!(
            child_tids(&child).len() >= 5,
            "expected pre, cur, post and tokio threads"
        );
        assert_thread_rights(&child, THREAD_DENIED, true, "process-only threads");
    }

    /// With restrict_process_access: pre-existing, current, later and tokio threads are protected.
    #[test]
    fn restricted_child_protects_every_thread() {
        let child = TestChild::spawn("restricted");
        assert_thread_rights(&child, THREAD_DENIED, false, "restricted threads");
        assert_thread_rights(&child, THREAD_ALLOWED, true, "restricted threads");
        // The token default DACL read back by the child.
        assert_eq!(child.info("token_default_dacl_aces"), "2");
        // The parent's own token is a separate object: unchanged by the child.
        let token = open_own_token(TOKEN_QUERY).expect("token");
        let buf = query_token_buffer(token.0, TokenDefaultDacl).expect("default dacl");
        // SAFETY: filled by GetTokenInformation(TokenDefaultDacl), pointer-aligned buffer.
        let acl = unsafe { (*buf.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
        let parent_aces = decode_acl(acl).expect("decode");
        assert!(
            !parent_aces.iter().any(|a| a.mask == THREAD_USER_MASK),
            "parent token default DACL was modified: {parent_aces:?}"
        );
    }

    /// Side effect of the token default DACL, measured: a process the daemon creates gets the
    /// restrictive default DACL as its own process DACL (no OWNER RIGHTS ACE, so not "protected"
    /// in the sense of this module, but nobody else can open it either, same user included).
    /// One probe in `s3` saw a named pipe with default security stay open to the parent; Klav's
    /// pipe passes an explicit descriptor anyway.
    #[test]
    fn processes_created_by_the_daemon_inherit_the_restricted_default_dacl() {
        let restricted = TestChild::spawn("restricted");
        let gc: u32 = restricted.info("grandchild_pid").parse().expect("pid");
        assert_eq!(
            probe_process_err(gc, PROCESS_QUERY_LIMITED_INFORMATION),
            Some(DENIED_CODE)
        );
        assert_eq!(probe_process_err(gc, PROCESS_VM_READ), Some(DENIED_CODE));
        let control = TestChild::spawn("unrestricted");
        let gc: u32 = control.info("grandchild_pid").parse().expect("pid");
        assert_eq!(
            probe_process_err(gc, PROCESS_VM_READ),
            None,
            "control: default process DACL"
        );
    }

    /// Side effect, measured: with the restrictive default DACL, anonymous pipes created with
    /// default security fail, so `Command::stdin(Stdio::piped())` is refused with
    /// ERROR_ACCESS_DENIED in the daemon (inherit / null stdio keep working).
    #[test]
    fn default_security_anonymous_pipes_break_after_restriction() {
        let restricted = TestChild::spawn("restricted");
        assert_eq!(restricted.info("piped_spawn"), "Err(Some(5))");
        let control = TestChild::spawn("unrestricted");
        assert_eq!(control.info("piped_spawn"), "Ok(true)");
    }

    fn probe_process_err(pid: u32, access: u32) -> Option<i32> {
        open_process(pid, access).err()
    }

    #[test]
    fn unrestricted_control_leaves_threads_open() {
        let child = TestChild::spawn("unrestricted");
        assert_thread_rights(&child, THREAD_DENIED, true, "control threads");
    }

    #[test]
    fn unrestricted_control_allows_everything() {
        let child = TestChild::spawn("unrestricted");
        assert_rights(child.pid, ALLOWED, true, "control");
        // The control must grant what the restricted child refuses, else the test proves nothing.
        assert_rights(child.pid, DENIED, true, "control");
        assert_eq!(child.info("open_self_vm_read"), "Ok(())");
    }

    #[test]
    fn without_owner_rights_ace_the_owner_can_rewrite_the_dacl() {
        let child = TestChild::spawn("no_owner_rights");
        // The explicit user ACE is the same, but there is no OWNER RIGHTS ACE.
        assert_rights(
            child.pid,
            &[("PROCESS_VM_READ", PROCESS_VM_READ)],
            false,
            "no-OW",
        );
        // Implicit owner rights: READ_CONTROL and WRITE_DAC are granted.
        let write_dac = open_process(child.pid, WRITE_DAC)
            .expect("WRITE_DAC must be granted implicitly to the owner");
        assert!(open_process(child.pid, READ_CONTROL).is_ok());
        // ... and they are enough to undo the protection completely.
        let user = current_user_sid_string().expect("user");
        set_dacl_from_sddl(write_dac.0, &format!("D:(A;;0x1fffff;;;{user})"), false)
            .expect("rewrite DACL");
        assert!(
            open_process(child.pid, PROCESS_VM_READ).is_ok(),
            "after the rewrite VM_READ must open"
        );
        assert!(open_process(child.pid, PROCESS_ALL_ACCESS).is_ok());
    }

    #[test]
    fn with_owner_rights_ace_write_dac_is_refused() {
        let child = TestChild::spawn("restricted");
        assert_eq!(open_process(child.pid, WRITE_DAC).err(), Some(DENIED_CODE));
        assert_eq!(
            open_process(child.pid, WRITE_OWNER).err(),
            Some(DENIED_CODE)
        );
        assert!(open_process(child.pid, READ_CONTROL).is_ok());
    }

    #[test]
    fn restricted_child_can_be_waited_and_terminated_by_the_user() {
        // 1. Natural exit: wait with a SYNCHRONIZE handle, read the exit code with a limited handle.
        let mut child = TestChild::spawn("restricted");
        let h =
            open_process(child.pid, SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION).expect("open");
        // SAFETY: valid handle with SYNCHRONIZE; timeout 0 = poll.
        assert_eq!(unsafe { WaitForSingleObject(h.0, 0) }, WAIT_TIMEOUT);
        let mut code = 0u32;
        // SAFETY: valid handle with QUERY_LIMITED; valid out pointer.
        assert_ne!(unsafe { GetExitCodeProcess(h.0, &mut code) }, 0);
        assert_eq!(
            code,
            u32::try_from(STILL_ACTIVE).expect("STILL_ACTIVE"),
            "alive process reports STILL_ACTIVE"
        );
        child.release();
        // SAFETY: valid handle with SYNCHRONIZE.
        let waited = unsafe { WaitForSingleObject(h.0, 20_000) };
        assert_eq!(waited, WAIT_OBJECT_0, "child did not exit");
        // SAFETY: as above.
        assert_ne!(unsafe { GetExitCodeProcess(h.0, &mut code) }, 0);
        assert_eq!(code, 0, "child exited cleanly");
        let status = child
            .child
            .wait()
            .expect("Child::wait on a restricted child");
        assert!(status.success());

        // 2. "End task": a fresh PROCESS_TERMINATE handle (what Task Manager / the user has) works.
        let mut child = TestChild::spawn("restricted");
        let killer = open_process(child.pid, PROCESS_TERMINATE).expect("PROCESS_TERMINATE");
        // SAFETY: valid handle with PROCESS_TERMINATE; we started this child.
        assert_ne!(unsafe { TerminateProcess(killer.0, 77) }, 0);
        let status = child.child.wait().expect("wait after terminate");
        assert_eq!(status.code(), Some(77));
        child.release();

        // 3. The launcher's own Child::kill (full-access handle opened BEFORE the restriction).
        let mut child = TestChild::spawn("restricted");
        child
            .child
            .kill()
            .expect("Child::kill uses the pre-restriction handle");
        assert!(!child.child.wait().expect("wait").success());
    }

    /// `taskkill /F` needs `PROCESS_QUERY_INFORMATION` on top of `PROCESS_TERMINATE` (measured
    /// in `s3`); with the `0x101401` mask (R3) it ends the restricted process, whose memory stays
    /// closed.
    #[test]
    fn taskkill_can_end_the_restricted_process() {
        let mut child = TestChild::spawn("restricted");
        assert_eq!(
            open_process(child.pid, PROCESS_VM_READ).err(),
            Some(DENIED_CODE),
            "memory stays protected"
        );
        let out = Command::new(system32("taskkill.exe"))
            .args(["/PID", &child.pid.to_string(), "/F"])
            .output()
            .expect("run taskkill");
        assert!(
            out.status.success(),
            "taskkill could not end the restricted child: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!child.child.wait().expect("wait").success());
    }

    #[test]
    fn ow_alias_is_accepted_by_the_sddl_parser() {
        let by_alias = parse_sddl("D:P(A;;RC;;;OW)").expect("OW alias accepted");
        let summary = summarize_sd(by_alias.0).expect("summary");
        assert!(summary.protected);
        assert_eq!(summary.aces.len(), 1);
        assert_eq!(summary.aces[0].sid, OWNER_RIGHTS_SID);
        assert_eq!(summary.aces[0].mask, READ_CONTROL);
        let by_sid = parse_sddl("D:P(A;;RC;;;S-1-3-4)").expect("explicit SID accepted");
        assert_eq!(
            summarize_sd(by_sid.0).expect("summary").aces[0].sid,
            OWNER_RIGHTS_SID
        );
        // A NULL/absent DACL is refused (fail closed).
        let no_dacl = parse_sddl("O:SY").expect("parse");
        assert!(sd_dacl(no_dacl.0).is_err());
    }

    #[test]
    fn verification_detects_a_wrong_dacl() {
        let user = current_user_sid_string().expect("user");
        let wrong = parse_sddl(&format!(
            "D:P(A;;{USER_MASK:#x};;;{user})(A;;RC;;;OW)(A;;GA;;;WD)"
        ))
        .expect("parse");
        assert!(
            verify_summary(
                &summarize_sd(wrong.0).expect("summary"),
                &expected_aces(&user)
            )
            .is_err()
        );
        let unprotected =
            parse_sddl(&format!("D:(A;;{USER_MASK:#x};;;{user})(A;;RC;;;OW)")).expect("parse");
        assert!(
            verify_summary(
                &summarize_sd(unprotected.0).expect("summary"),
                &expected_aces(&user)
            )
            .is_err()
        );
        let good = parse_sddl(&restricted_sddl(&user)).expect("parse");
        verify_summary(
            &summarize_sd(good.0).expect("summary"),
            &expected_aces(&user),
        )
        .expect("good DACL verifies");
    }

    #[test]
    fn exe_name_must_be_a_bare_file_name() {
        for bad in ["", "C:\\x\\klavd.exe", "dir/klavd.exe", "a\0b.exe"] {
            assert!(
                exclude_from_error_reports(bad).is_err(),
                "{bad:?} must be refused"
            );
            assert!(remove_error_report_exclusion(bad).is_err());
        }
    }

    const WER_KEY: &str =
        r"HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications";

    fn reg_query() -> String {
        let out = Command::new(system32("reg.exe"))
            .args(["query", WER_KEY])
            .output()
            .expect("run reg");
        // A missing key makes reg exit 1 with an error on stderr: treat as "empty".
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn wer_exclusion_is_written_and_removed() {
        const FAKE: &str = "klav-protect-test.exe";
        assert!(
            !reg_query().contains(FAKE),
            "{FAKE} already excluded before the test: refusing to touch it"
        );
        let key_existed = reg_key_exists();

        exclude_from_error_reports(FAKE).expect("exclude_from_error_reports");
        let during = reg_query();
        assert!(during.contains(FAKE), "exclusion not listed:\n{during}");
        // Process-level protections were applied to THIS process too (read back, not assumed).
        // SAFETY: plain integer call.
        assert_eq!(unsafe { GetErrorMode() } & ERROR_MODE_BITS, ERROR_MODE_BITS);
        let mut flags = 0u32;
        // SAFETY: pseudo handle + valid out pointer.
        let hr = unsafe { WerGetFlags(current_process(), &mut flags) };
        assert!(hr >= 0);
        assert_eq!(flags & WER_FLAGS, WER_FLAGS);

        remove_error_report_exclusion(FAKE).expect("remove_error_report_exclusion");
        let after = reg_query();
        assert!(
            !after.contains(FAKE),
            "exclusion still listed after removal:\n{after}"
        );
        // Removing what is not there is an error (measured in `s3`: HRESULT 0x8007006d), so
        // an uninstaller must tolerate it.
        assert!(remove_error_report_exclusion(FAKE).is_err());
        assert!(!reg_query().contains(FAKE));
        // Restore exactly: if the key did not exist before and is empty now, remove it again.
        if !key_existed && reg_key_exists() && reg_query().trim().lines().count() <= 1 {
            let st = Command::new(system32("reg.exe"))
                .args(["delete", WER_KEY, "/f"])
                .status()
                .expect("reg delete");
            assert!(st.success());
        }
    }

    fn reg_key_exists() -> bool {
        Command::new(system32("reg.exe"))
            .args(["query", WER_KEY])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}
