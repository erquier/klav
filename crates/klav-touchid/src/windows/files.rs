//! Owner-only files and directories for the Klav Windows port.
//!
//! Protections P2/P3/P4: secret files are created already restricted to the
//! current user (the DACL travels in the `CreateFileW` / `CreateDirectoryW`
//! call, so there is no instant where another local user could open them), and
//! loading a secret file verifies that nothing else has access.

use core::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, INHERITED_ACE,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeInformationW,
    GetVolumePathNameW, OPEN_ALWAYS,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
};

use super::security::{LocalGuard, OwnerOnly, Sid, to_wide, token_owner};

/// How `create_private` treats an existing file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Create {
    /// Create, or truncate if present (`CREATE_ALWAYS`).
    Truncate,
    /// Create if missing, keep content if present (`OPEN_ALWAYS`).
    KeepContent,
    /// `CREATE_NEW`: `AlreadyExists` if present.
    New,
}

/// What a rejected path needs, so the message can name a concrete command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hint {
    /// The access list is wrong: rewrite it with `icacls`.
    Acl,
    /// The owner is somebody else: take ownership first, then rewrite the list.
    Owner,
}

impl Hint {
    /// The "fix:" sentence for `path`. The commands do not depend on Klav and
    /// run from `cmd.exe`; a folder also gets the inheritance flags so the
    /// files inside keep a single entry.
    fn text(self, path: &Path) -> String {
        let shown = path.display();
        let grant = if path.is_dir() {
            "%USERNAME%:(OI)(CI)F"
        } else {
            "%USERNAME%:F"
        };
        let icacls = format!(r#"icacls "{shown}" /inheritance:r /grant:r "{grant}""#);
        match self {
            Hint::Acl => format!("fix: run {icacls}"),
            Hint::Owner => format!(r#"fix: run takeown /F "{shown}" and then {icacls}"#),
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Create (or open) a file, owner-only AT CREATION, via `CreateFileW` +
/// `SECURITY_ATTRIBUTES`. Non-inheritable handle, opened `GENERIC_READ |
/// GENERIC_WRITE`, shared like std does (read | write | delete).
///
/// The descriptor only applies when the file is *created*. If the file already
/// existed (`Truncate`/`KeepContent`), its current ACL is verified through the
/// handle and the call fails closed when it is not owner-only; with `Truncate`
/// the content has already been truncated at that point.
pub fn create_private(path: &Path, mode: Create) -> io::Result<File> {
    let user = Sid::current_user()?;
    let descriptor = OwnerOnly::for_user(&user, false)?;
    let wide = to_wide(path)?;
    let disposition = match mode {
        Create::Truncate => CREATE_ALWAYS,
        Create::KeepContent => OPEN_ALWAYS,
        Create::New => CREATE_NEW,
    };
    let (handle, existed) = create_file(&wide, disposition, descriptor.attributes())?;
    // SAFETY: `handle` is a valid, open file handle that nothing else owns.
    let file = File::from(unsafe { OwnedHandle::from_raw_handle(handle) });
    if existed {
        // The SECURITY_ATTRIBUTES were ignored: verify what is actually there.
        let tok = token_owner()?;
        let sec = SecurityInfo::from_handle(file.as_raw_handle())?;
        sec.verify(&user, &tok, path)?;
    }
    Ok(file)
}

/// Create the directory if missing with an owner-only protected DACL; if it
/// exists, set the protected DACL (owner-only) and verify the owner is the
/// current user; any other owner is an error. Missing parents are created with
/// default ACLs (they hold no secrets).
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let user = Sid::current_user()?;
    let descriptor = OwnerOnly::for_user(&user, true)?;
    let wide = to_wide(path)?;
    match create_directory(&wide, descriptor.attributes()) {
        Ok(()) => check_owner_only(path),
        Err(err) if err.raw_os_error() == i32::try_from(ERROR_ALREADY_EXISTS).ok() => {
            if !std::fs::metadata(path)?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{}: exists and is not a directory", path.display()),
                ));
            }
            make_owner_only(path)
        }
        Err(err) => Err(err),
    }
}

/// Err (message names what is wrong and how to fix it) unless the file/dir's
/// DACL has exactly one allow ACE, for the current user, and nothing else (no
/// SYSTEM, Administrators, Users, Everyone), and the owner is the current user
/// or the process token's default owner.
pub fn check_owner_only(path: &Path) -> io::Result<()> {
    let user = Sid::current_user()?;
    let tok = token_owner()?;
    let sec = SecurityInfo::from_path(path)?;
    sec.verify(&user, &tok, path)
}

/// Rewrite the DACL of an existing file/dir to owner-only protected (for a
/// `klav` fix command). Verifies the owner first, and the result afterwards.
pub fn make_owner_only(path: &Path) -> io::Result<()> {
    let user = Sid::current_user()?;
    let tok = token_owner()?;
    let is_dir = std::fs::metadata(path)?.is_dir();
    let before = SecurityInfo::from_path(path)?;
    let owner = before.owner()?;
    if !owner_acceptable(&owner, &user, &tok) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: owned by {}, not by you ({}); refusing to change its permissions. {}",
                path.display(),
                show(&owner),
                show(&user),
                Hint::Owner.text(path)
            ),
        ));
    }
    drop(before);
    let descriptor = OwnerOnly::for_user(&user, is_dir)?;
    set_protected_dacl(path, descriptor.dacl()?)?;
    check_owner_only(path)
}

/// Err if the volume of `path` does not keep ACLs (FAT/exFAT: no
/// `FILE_PERSISTENT_ACLS`). Used to refuse to start with `KLAV_HOME` on such a
/// volume. The path itself need not exist.
pub fn require_acl_volume(path: &Path) -> io::Result<()> {
    let wide = to_wide(path)?;
    let capacity = wide.len().max(usize::try_from(MAX_PATH).unwrap_or(260)) + 1;
    let mut root = vec![0u16; capacity];
    let capacity_u32 = u32::try_from(capacity)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path too long"))?;
    volume_path_name(&wide, &mut root, capacity_u32)?;
    let (flags, fs_name) = volume_information(&root)?;
    if acl_flags_ok(flags) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "{}: the volume is formatted {fs_name} and does not keep file permissions (ACLs); \
                 point KLAV_HOME to an NTFS or ReFS volume",
                path.display()
            ),
        ))
    }
}

// ---------------------------------------------------------------------------
// Pure decision logic (unit-tested with synthetic data)
// ---------------------------------------------------------------------------

/// The owner rule: the file's owner must be the current user, or the process
/// token's default owner (`TokenOwner`: the Administrators group for an
/// elevated administrator token, the user otherwise).
fn owner_acceptable(owner: &Sid, user: &Sid, token_owner: &Sid) -> bool {
    owner == user || owner == token_owner
}

/// `FILE_PERSISTENT_ACLS` is the flag NTFS/ReFS set and FAT/exFAT do not.
fn acl_flags_ok(flags: u32) -> bool {
    flags & FILE_PERSISTENT_ACLS != 0
}

/// One entry of a DACL, decoded.
#[derive(Debug)]
struct AceInfo {
    ace_type: u8,
    flags: u8,
    mask: u32,
    /// Only decoded for plain allow/deny ACEs.
    sid: Option<Sid>,
}

fn show(sid: &Sid) -> String {
    sid.to_string_sid()
        .unwrap_or_else(|_| String::from("<unprintable SID>"))
}

fn describe(aces: &[AceInfo]) -> String {
    let parts: Vec<String> = aces
        .iter()
        .map(|ace| {
            let kind = match u32::from(ace.ace_type) {
                ACCESS_ALLOWED_ACE_TYPE => "allow",
                ACCESS_DENIED_ACE_TYPE => "deny",
                _ => "other-ace-type",
            };
            let who = ace.sid.as_ref().map_or_else(|| String::from("?"), show);
            let inherited = if u32::from(ace.flags) & INHERITED_ACE != 0 {
                ", inherited"
            } else {
                ""
            };
            format!("{kind} {who} (mask {:#x}{inherited})", ace.mask)
        })
        .collect();
    parts.join("; ")
}

/// Why `judge` refused, and what the user can do about it.
#[derive(Debug)]
struct Rejection {
    why: String,
    hint: Hint,
}

impl Rejection {
    fn new(why: String, hint: Hint) -> Rejection {
        Rejection { why, hint }
    }

    fn acl(why: String) -> Rejection {
        Rejection::new(why, Hint::Acl)
    }
}

/// The decision of `check_owner_only` on already-read data. `aces` is `None`
/// for a NULL DACL. Returns the human reason on rejection.
fn judge(
    owner: &Sid,
    aces: Option<&[AceInfo]>,
    user: &Sid,
    token_owner: &Sid,
) -> Result<(), Rejection> {
    if !owner_acceptable(owner, user, token_owner) {
        return Err(Rejection::new(
            format!(
                "owned by {}, expected your account ({}) or the default owner of your session ({})",
                show(owner),
                show(user),
                show(token_owner)
            ),
            Hint::Owner,
        ));
    }
    let Some(aces) = aces else {
        return Err(Rejection::acl(String::from(
            "it has no access control list at all (NULL DACL), so everyone can use it",
        )));
    };
    let [ace] = aces else {
        return Err(Rejection::acl(format!(
            "its access list has {} entries, expected exactly one allow entry for your account: {}",
            aces.len(),
            describe(aces)
        )));
    };
    if u32::from(ace.ace_type) != ACCESS_ALLOWED_ACE_TYPE {
        return Err(Rejection::acl(format!(
            "its only access entry is not a plain allow entry: {}",
            describe(aces)
        )));
    }
    match &ace.sid {
        Some(sid) if sid == user => Ok(()),
        _ => Err(Rejection::acl(format!(
            "its only access entry is not for your account ({}): {}",
            show(user),
            describe(aces)
        ))),
    }
}

// ---------------------------------------------------------------------------
// Reading security information
// ---------------------------------------------------------------------------

/// Owner and DACL of an object, valid while the guard that owns the
/// self-relative descriptor lives.
struct SecurityInfo {
    _descriptor: LocalGuard,
    owner: *mut c_void,
    dacl: *const ACL,
}

impl SecurityInfo {
    fn from_path(path: &Path) -> io::Result<SecurityInfo> {
        let wide = to_wide(path)?;
        let mut owner: *mut c_void = core::ptr::null_mut();
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut descriptor: *mut c_void = core::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; every out pointer is valid; the
        // returned descriptor is owned by the guard created right after.
        let code = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                core::ptr::null_mut(),
                &mut dacl,
                core::ptr::null_mut(),
                &mut descriptor,
            )
        };
        let guard = LocalGuard(descriptor);
        win32_result(code)?;
        Ok(SecurityInfo {
            _descriptor: guard,
            owner,
            dacl: dacl.cast_const(),
        })
    }

    fn from_handle(handle: HANDLE) -> io::Result<SecurityInfo> {
        let mut owner: *mut c_void = core::ptr::null_mut();
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut descriptor: *mut c_void = core::ptr::null_mut();
        // SAFETY: `handle` is an open file handle with READ_CONTROL (the caller
        // opened it GENERIC_READ); every out pointer is valid; the returned
        // descriptor is owned by the guard created right after.
        let code = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                core::ptr::null_mut(),
                &mut dacl,
                core::ptr::null_mut(),
                &mut descriptor,
            )
        };
        let guard = LocalGuard(descriptor);
        win32_result(code)?;
        Ok(SecurityInfo {
            _descriptor: guard,
            owner,
            dacl: dacl.cast_const(),
        })
    }

    fn owner(&self) -> io::Result<Sid> {
        // SAFETY: `self.owner` points into the descriptor kept alive by `self`
        // (or is null, which `copy_from_raw` rejects).
        unsafe { Sid::copy_from_raw(self.owner) }
    }

    /// Runs `judge` on this object's owner and DACL.
    fn verify(&self, user: &Sid, token_owner: &Sid, path: &Path) -> io::Result<()> {
        let owner = self.owner()?;
        let aces = if self.dacl.is_null() {
            None
        } else {
            Some(read_aces(self.dacl)?)
        };
        judge(&owner, aces.as_deref(), user, token_owner).map_err(|rej| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: {}. {}", path.display(), rej.why, rej.hint.text(path)),
            )
        })
    }
}

fn win32_result(code: u32) -> io::Result<()> {
    if code == 0 {
        return Ok(());
    }
    match i32::try_from(code) {
        Ok(raw) => Err(io::Error::from_raw_os_error(raw)),
        Err(_) => Err(io::Error::other(format!("Win32 error {code:#x}"))),
    }
}

fn read_aces(dacl: *const ACL) -> io::Result<Vec<AceInfo>> {
    let count = ace_count(dacl)?;
    let mut aces = Vec::new();
    for index in 0..count {
        let mut ace: *mut c_void = core::ptr::null_mut();
        // SAFETY: `dacl` is a valid ACL kept alive by the caller and `index` is
        // below its AceCount; `ace` is a valid out pointer.
        let ok = unsafe { GetAce(dacl, index, &mut ace) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: GetAce returned a pointer to an ACE inside the live ACL.
        aces.push(unsafe { decode_ace(ace) }?);
    }
    Ok(aces)
}

fn ace_count(dacl: *const ACL) -> io::Result<u32> {
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let size = u32::try_from(size_of::<ACL_SIZE_INFORMATION>())
        .map_err(|_| io::Error::other("ACL_SIZE_INFORMATION size does not fit u32"))?;
    // SAFETY: `dacl` is a valid ACL kept alive by the caller; `info` is a valid
    // buffer of exactly `size` bytes for the AclSizeInformation class.
    let ok = unsafe { GetAclInformation(dacl, (&raw mut info).cast(), size, AclSizeInformation) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.AceCount)
}

/// Decodes one ACE.
///
/// # Safety
/// `ace` must point to a complete ACE inside a live ACL (as returned by `GetAce`).
unsafe fn decode_ace(ace: *mut c_void) -> io::Result<AceInfo> {
    // SAFETY: caller contract: the ACE header is readable.
    let header = unsafe { ace.cast::<ACE_HEADER>().read_unaligned() };
    let plain = u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE
        || u32::from(header.AceType) == ACCESS_DENIED_ACE_TYPE;
    if !plain {
        return Ok(AceInfo {
            ace_type: header.AceType,
            flags: header.AceFlags,
            mask: 0,
            sid: None,
        });
    }
    // The 8 bytes of ACE_HEADER + Mask, then at least an 8-byte minimal SID.
    let sid_offset = core::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    if usize::from(header.AceSize) < sid_offset + 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated ACE"));
    }
    // SAFETY: AceSize covers the mask and at least a minimal SID after the
    // header, per the check above; layout of allow and deny ACEs is identical.
    let (mask, sid) = unsafe {
        let base = ace.cast::<u8>();
        let mask = base
            .add(core::mem::offset_of!(ACCESS_ALLOWED_ACE, Mask))
            .cast::<u32>()
            .read_unaligned();
        let sid = Sid::copy_from_raw(base.add(sid_offset).cast());
        (mask, sid)
    };
    Ok(AceInfo {
        ace_type: header.AceType,
        flags: header.AceFlags,
        mask,
        sid: Some(sid?),
    })
}

// ---------------------------------------------------------------------------
// Win32 wrappers (each `unsafe` block is confined to one small function)
// ---------------------------------------------------------------------------

/// Returns the handle and whether the file already existed.
fn create_file(
    wide: &[u16],
    disposition: u32,
    attributes: *const SECURITY_ATTRIBUTES,
) -> io::Result<(HANDLE, bool)> {
    // SAFETY: `wide` is NUL-terminated; `attributes` points to a live
    // SECURITY_ATTRIBUTES owned by the caller's `OwnerOnly`; no template file.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            attributes,
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    // Read the last error right away: CREATE_ALWAYS/OPEN_ALWAYS report
    // ERROR_ALREADY_EXISTS on *success* when the file was already there.
    let last = io::Error::last_os_error();
    if handle == INVALID_HANDLE_VALUE {
        return Err(last);
    }
    // CREATE_NEW never opens an existing file, and success there does not reset
    // the thread's last error, so only the two "always" dispositions count.
    let existed = (disposition == CREATE_ALWAYS || disposition == OPEN_ALWAYS)
        && last.raw_os_error() == i32::try_from(ERROR_ALREADY_EXISTS).ok();
    Ok((handle, existed))
}

fn create_directory(wide: &[u16], attributes: *const SECURITY_ATTRIBUTES) -> io::Result<()> {
    // SAFETY: `wide` is NUL-terminated; `attributes` points to a live
    // SECURITY_ATTRIBUTES owned by the caller's `OwnerOnly`.
    let ok = unsafe { CreateDirectoryW(wide.as_ptr(), attributes) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Sets `dacl` (may be null only in tests that craft a NULL DACL) as the
/// protected DACL of `path`, leaving owner and group alone.
fn set_protected_dacl(path: &Path, dacl: *const ACL) -> io::Result<()> {
    let wide = to_wide(path)?;
    // SAFETY: `wide` is NUL-terminated; `dacl` points into a descriptor kept
    // alive by the caller; owner, group and SACL are left untouched (null).
    let code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            dacl,
            core::ptr::null(),
        )
    };
    win32_result(code)
}

fn volume_path_name(wide: &[u16], root: &mut [u16], capacity: u32) -> io::Result<()> {
    // SAFETY: `wide` is NUL-terminated; `root` is writable for `capacity` units.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), capacity) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// File system flags and name of the volume whose root is the NUL-terminated `root`.
fn volume_information(root: &[u16]) -> io::Result<(u32, String)> {
    let mut flags = 0u32;
    let mut name = vec![0u16; usize::try_from(MAX_PATH).unwrap_or(260) + 1];
    let name_len = u32::try_from(name.len())
        .map_err(|_| io::Error::other("file system name buffer does not fit u32"))?;
    // SAFETY: `root` is NUL-terminated (GetVolumePathNameW output); `flags` is a
    // valid out pointer; `name` is writable for `name_len` units; the other
    // out parameters are optional and null.
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name_len,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let end = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    Ok((flags, String::from_utf16_lossy(&name[..end])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::TryLockError;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    // -- helpers ------------------------------------------------------------

    /// Unique scratch directory under %TEMP%, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = format!(
                "klav-touchid-{}-{}-{nanos}-{tag}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&path).expect("create temp dir");
            TempDir(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // Best effort; the verbatim prefix keeps long paths deletable.
            let verbatim = PathBuf::from(format!(r"\\?\{}", self.0.display()));
            let _ = std::fs::remove_dir_all(&verbatim);
        }
    }

    fn icacls(path: &Path) -> String {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .expect("run icacls");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn user_and_token_owner() -> (Sid, Sid) {
        (
            Sid::current_user().expect("user"),
            token_owner().expect("token owner"),
        )
    }

    fn sid(text: &str) -> Sid {
        Sid::from_string_sid(text).expect("sid")
    }

    /// Replace the DACL of `path` with the one described by `sddl`.
    fn apply_sddl(path: &Path, sddl: &str) {
        let sd = OwnerOnly::from_sddl(sddl).expect("sddl");
        set_protected_dacl(path, sd.dacl().expect("dacl")).expect("set dacl");
    }

    fn aces_of(path: &Path) -> Vec<AceInfo> {
        let sec = SecurityInfo::from_path(path).expect("security info");
        assert!(!sec.dacl.is_null());
        read_aces(sec.dacl).expect("aces")
    }

    fn owner_of(path: &Path) -> Sid {
        SecurityInfo::from_path(path)
            .expect("security info")
            .owner()
            .expect("owner")
    }

    fn rejected(path: &Path) -> String {
        let err = check_owner_only(path).expect_err("must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let text = err.to_string();
        assert!(text.contains("fix:"), "message must say how to fix: {text}");
        text
    }

    // -- 1. SDDL, owner rule, icacls -----------------------------------------

    #[test]
    fn new_file_and_dir_are_owner_only_and_report_owner() {
        let tmp = TempDir::new("sddl");
        let (user, tok) = user_and_token_owner();

        let file = tmp.path().join("secret.bin");
        let handle = create_private(&file, Create::New).expect("create_private");
        check_owner_only(&file).expect("fresh private file passes while still open");
        let aces = aces_of(&file);
        assert_eq!(aces.len(), 1);
        assert_eq!(
            aces[0].flags, 0,
            "explicit, not inherited, no inherit flags"
        );
        assert_eq!(aces[0].mask, 0x1F_01FF, "FILE_ALL_ACCESS");
        assert_eq!(aces[0].sid.as_ref(), Some(&user));
        assert!(owner_acceptable(&owner_of(&file), &user, &tok));
        drop(handle);

        let dir = tmp.path().join("vault");
        ensure_private_dir(&dir).expect("ensure_private_dir");
        check_owner_only(&dir).expect("private dir passes");
        let aces = aces_of(&dir);
        assert_eq!(aces.len(), 1);
        assert_eq!(
            aces[0].flags, 0x03,
            "OBJECT_INHERIT | CONTAINER_INHERIT, not inherited"
        );
        for out in [icacls(&file), icacls(&dir)] {
            assert!(!out.contains("(I)"), "no inherited entries: {out}");
            assert!(
                !out.contains("SYSTEM") && !out.contains("Administrators"),
                "{out}"
            );
        }
    }

    // -- 2. judge: DACL shapes ----------------------------------------------

    #[test]
    fn judge_covers_every_shape_with_synthetic_acls() {
        let user = sid("S-1-5-21-1-2-3-1001");
        let tok = sid("S-1-5-21-1-2-3-1001");
        let admins = sid("S-1-5-32-544");
        let system = sid("S-1-5-18");
        let allow = |s: &Sid, flags: u8, mask: u32| AceInfo {
            ace_type: 0,
            flags,
            mask,
            sid: Some(s.clone()),
        };
        let deny = |s: &Sid| AceInfo {
            ace_type: 1,
            flags: 0,
            mask: 1,
            sid: Some(s.clone()),
        };

        assert!(judge(&user, Some(&[allow(&user, 0, 0x1F01FF)]), &user, &tok).is_ok());
        // inherited single ACE, partial rights: still fine (the point is who)
        assert!(judge(&user, Some(&[allow(&user, 0x10, 1)]), &user, &tok).is_ok());
        // NULL DACL
        assert!(
            judge(&user, None, &user, &tok)
                .unwrap_err()
                .why
                .contains("NULL DACL")
        );
        // empty DACL
        assert!(judge(&user, Some(&[]), &user, &tok).is_err());
        // two allows
        let two = [allow(&user, 0, 1), allow(&system, 0, 1)];
        assert!(
            judge(&user, Some(&two), &user, &tok)
                .unwrap_err()
                .why
                .contains("2 entries")
        );
        // deny + allow
        let mixed = [deny(&admins), allow(&user, 0, 1)];
        assert!(judge(&user, Some(&mixed), &user, &tok).is_err());
        // single deny for the user
        assert!(judge(&user, Some(&[deny(&user)]), &user, &tok).is_err());
        // single allow for someone else
        assert!(judge(&user, Some(&[allow(&admins, 0, 1)]), &user, &tok).is_err());
        // object/callback ACE types are never accepted
        let odd = AceInfo {
            ace_type: 5,
            flags: 0,
            mask: 0,
            sid: None,
        };
        assert!(judge(&user, Some(&[odd]), &user, &tok).is_err());
    }

    #[test]
    fn owner_rule_accepts_user_or_token_owner_only() {
        let user = sid("S-1-5-21-1-2-3-1001");
        let admins = sid("S-1-5-32-544");
        let system = sid("S-1-5-18");
        // non-admin or non-elevated: TokenOwner == user
        assert!(owner_acceptable(&user, &user, &user));
        assert!(!owner_acceptable(&system, &user, &user));
        assert!(!owner_acceptable(&admins, &user, &user));
        // elevated administrator: TokenOwner == Administrators
        assert!(owner_acceptable(&admins, &user, &admins));
        assert!(owner_acceptable(&user, &user, &admins));
        assert!(!owner_acceptable(&system, &user, &admins));
        // judge wires the rule in: a foreign owner is rejected even with a perfect DACL
        let ace = AceInfo {
            ace_type: 0,
            flags: 0,
            mask: 1,
            sid: Some(user.clone()),
        };
        let rej = judge(&system, Some(&[ace]), &user, &user).unwrap_err();
        assert!(rej.why.contains("S-1-5-18"), "{rej:?}");
        assert_eq!(rej.hint, Hint::Owner, "owner failures get their own hint");
        // The hint names real commands, never a Klav command that refuses.
        let path = Path::new(r"C:\Users\Ana\klav\vault.bin");
        let text = rej.hint.text(path);
        assert!(text.starts_with("fix: run takeown /F"), "{text}");
        assert!(text.contains("icacls"), "{text}");
        assert!(text.contains(r"C:\Users\Ana\klav\vault.bin"), "{text}");
        assert!(!text.contains("Klav permissions"), "{text}");
    }

    // -- 2b. judge against real, crafted DACLs --------------------------------

    #[test]
    fn real_crafted_dacls_are_classified_correctly() {
        let tmp = TempDir::new("crafted");
        let (user, _) = user_and_token_owner();
        let u = show(&user);
        let probe = tmp.path().join("probe.bin");
        std::fs::write(&probe, b"x").expect("write");

        // NULL DACL (SDDL: NO_ACCESS_CONTROL)
        apply_sddl(&probe, "D:P(A;;FA;;;WD)");
        // first the "everyone" shape, then the real NULL DACL
        assert!(
            rejected(&probe).contains("2 entries")
                || rejected(&probe).contains("not for your account")
        );
        let null_sd = OwnerOnly::from_sddl("D:NO_ACCESS_CONTROL").expect("null dacl sddl");
        let null_dacl = null_sd.dacl().expect("dacl");
        set_protected_dacl(&probe, null_dacl).expect("set null dacl");
        assert!(rejected(&probe).contains("NULL DACL"));

        // empty DACL (nobody)
        apply_sddl(&probe, "D:P");
        assert!(rejected(&probe).contains("0 entries"));

        // deny + allow
        apply_sddl(&probe, &format!("D:P(D;;FA;;;BG)(A;;FA;;;{u})"));
        assert!(rejected(&probe).contains("2 entries"));

        // single deny for the user
        apply_sddl(&probe, &format!("D:P(D;;FW;;;{u})"));
        assert!(rejected(&probe).contains("not a plain allow"));

        // user + SYSTEM
        apply_sddl(&probe, &format!("D:P(A;;FA;;;{u})(A;;FA;;;SY)"));
        assert!(rejected(&probe).contains("2 entries"));

        // only SYSTEM
        apply_sddl(&probe, "D:P(A;;FA;;;SY)");
        assert!(rejected(&probe).contains("not for your account"));

        // single ACE for the user with fewer rights: accepted
        apply_sddl(&probe, &format!("D:P(A;;FR;;;{u})"));
        check_owner_only(&probe).expect("any mask is fine for the single user ACE");
        assert_eq!(aces_of(&probe)[0].mask, 0x12_0089, "FILE_GENERIC_READ");

        // and the fix command repairs every one of the bad shapes
        apply_sddl(&probe, &format!("D:P(A;;FA;;;{u})(A;;FA;;;SY)(A;;FA;;;WD)"));
        assert!(check_owner_only(&probe).is_err());
        make_owner_only(&probe).expect("make_owner_only");
        check_owner_only(&probe).expect("fixed");
    }

    // -- 3. plain std file is rejected, make_owner_only fixes it --------------

    #[test]
    fn plain_std_file_is_rejected_then_fixed() {
        let tmp = TempDir::new("plain");
        let file = tmp.path().join("plain.txt");
        std::fs::write(&file, b"secret").expect("write");
        let msg = rejected(&file);
        assert!(msg.contains("plain.txt"));
        // The error names a command that works without Klav, with the real path.
        assert!(msg.contains("icacls"), "{msg}");
        assert!(msg.contains(&file.display().to_string()), "{msg}");
        assert!(msg.contains("/inheritance:r /grant:r"), "{msg}");

        make_owner_only(&file).expect("make_owner_only");
        check_owner_only(&file).expect("now owner-only");
        assert_eq!(
            std::fs::read(&file).expect("owner can still read"),
            b"secret"
        );
        std::fs::write(&file, b"changed").expect("owner can still write");
        // make_owner_only is idempotent
        make_owner_only(&file).expect("again");
    }

    // -- 4. create_private semantics, handle rights, locks --------------------

    #[test]
    fn create_modes_behave() {
        let tmp = TempDir::new("modes");
        let file = tmp.path().join("m.bin");

        let mut f = create_private(&file, Create::KeepContent).expect("create via KeepContent");
        f.write_all(b"abc").expect("write");
        drop(f);
        check_owner_only(&file).expect("created owner-only");

        let mut f = create_private(&file, Create::KeepContent).expect("reopen");
        let mut text = String::new();
        f.read_to_string(&mut text).expect("read");
        assert_eq!(text, "abc", "KeepContent must not truncate");
        drop(f);

        let err = create_private(&file, Create::New).expect_err("New on existing");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");

        let f = create_private(&file, Create::Truncate).expect("truncate");
        assert_eq!(
            f.metadata().expect("meta").len(),
            0,
            "Truncate empties the file"
        );
        drop(f);
        check_owner_only(&file).expect("still owner-only");

        let fresh = tmp.path().join("fresh.bin");
        drop(create_private(&fresh, Create::New).expect("New on missing"));
        check_owner_only(&fresh).expect("New is owner-only");
        let fresh2 = tmp.path().join("fresh2.bin");
        drop(create_private(&fresh2, Create::Truncate).expect("Truncate on missing"));
        check_owner_only(&fresh2).expect("Truncate-created is owner-only");
    }

    #[test]
    fn existing_file_with_wrong_acl_fails_closed() {
        let tmp = TempDir::new("preexisting");
        let file = tmp.path().join("old.bin");
        std::fs::write(&file, b"old").expect("write"); // inherits SYSTEM/Administrators
        for mode in [Create::KeepContent, Create::Truncate] {
            let err = create_private(&file, mode).expect_err("must refuse a loose existing file");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        }
        make_owner_only(&file).expect("fix");
        drop(create_private(&file, Create::KeepContent).expect("ok once fixed"));
    }

    #[test]
    fn handle_supports_read_write_seek_and_locking() {
        let tmp = TempDir::new("handle");
        let file = tmp.path().join("h.bin");
        let mut a = create_private(&file, Create::KeepContent).expect("a");
        a.write_all(b"hello world").expect("write");
        a.seek(SeekFrom::Start(6)).expect("seek");
        let mut tail = String::new();
        a.read_to_string(&mut tail).expect("read");
        assert_eq!(tail, "world");
        a.set_len(5).expect("set_len needs write access");
        assert_eq!(a.metadata().expect("meta").len(), 5);

        let b = create_private(&file, Create::KeepContent).expect("b opens too (shared)");
        a.try_lock().expect("a locks");
        match b.try_lock() {
            Err(TryLockError::WouldBlock) => {}
            other => panic!("second try_lock must be WouldBlock, got {other:?}"),
        }
        a.unlock().expect("unlock");
        b.try_lock().expect("b locks once a released");
        b.unlock().expect("unlock");
        a.lock().expect("blocking lock on a free file");
        a.unlock().expect("unlock");
    }

    #[test]
    fn handle_is_not_inheritable() {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};
        let tmp = TempDir::new("inherit");
        let f = create_private(&tmp.path().join("i.bin"), Create::New).expect("create");
        let mut flags = 0u32;
        // SAFETY: the handle is open and owned by `f`; `flags` is a valid out pointer.
        let ok = unsafe { GetHandleInformation(f.as_raw_handle(), &mut flags) };
        assert_ne!(ok, 0);
        assert_eq!(
            flags & HANDLE_FLAG_INHERIT,
            0,
            "handle must not be inheritable"
        );
    }

    // -- 5. inherited ACE accepted ---------------------------------------------

    #[test]
    fn std_file_inside_private_dir_has_single_inherited_ace_and_passes() {
        let tmp = TempDir::new("inherited");
        let dir = tmp.path().join("home");
        ensure_private_dir(&dir).expect("private dir");
        let file = dir.join("by-std.txt");
        std::fs::File::create(&file).expect("plain create");
        let aces = aces_of(&file);
        assert_eq!(aces.len(), 1);
        assert_ne!(
            u32::from(aces[0].flags) & INHERITED_ACE,
            0,
            "ACE is marked inherited"
        );
        check_owner_only(&file).expect("single inherited user ACE is accepted");
    }

    // -- 7. ensure_private_dir ------------------------------------------------

    #[test]
    fn ensure_private_dir_creates_nested_and_is_idempotent() {
        let tmp = TempDir::new("dir-new");
        let dir = tmp.path().join("a").join("b").join("klav home");
        ensure_private_dir(&dir).expect("create");
        check_owner_only(&dir).expect("private");
        ensure_private_dir(&dir).expect("second call is fine");
        check_owner_only(&dir).expect("still private");
        // a file made later with create_private inside works and passes
        let f = dir.join("vault.bin");
        drop(create_private(&f, Create::New).expect("create inside"));
        check_owner_only(&f).expect("private file");
    }

    #[test]
    fn ensure_private_dir_tightens_an_existing_default_dir() {
        let tmp = TempDir::new("dir-existing");
        let dir = tmp.path().join("existing");
        std::fs::create_dir(&dir).expect("default-ACL dir");
        let inner = dir.join("old-file.txt");
        std::fs::write(&inner, b"keep me").expect("inner file");
        rejected(&dir);

        ensure_private_dir(&dir).expect("tighten");
        check_owner_only(&dir).expect("dir is now owner-only");
        assert_eq!(std::fs::read(&inner).expect("still readable"), b"keep me");
        std::fs::write(&inner, b"and writable").expect("still writable");
        // The DACL change propagates to inherited children.
        check_owner_only(&inner).expect("pre-existing child was re-inherited owner-only");
    }

    #[test]
    fn ensure_private_dir_rejects_a_file_in_the_way() {
        let tmp = TempDir::new("dir-file");
        let file = tmp.path().join("iam.file");
        std::fs::write(&file, b"x").expect("write");
        let err = ensure_private_dir(&file).expect_err("not a directory");
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
    }

    // -- 8. volumes ---------------------------------------------------------------

    #[test]
    fn require_acl_volume_accepts_the_temp_volume() {
        let tmp = TempDir::new("volume");
        require_acl_volume(tmp.path()).expect("temp dir is on an ACL-capable volume");
        require_acl_volume(&tmp.path().join("does").join("not").join("exist"))
            .expect("non-existent path resolves to the same volume");
        let (flags, name) = {
            let wide = to_wide(tmp.path()).expect("wide");
            let mut root = vec![0u16; wide.len() + 300];
            let cap = u32::try_from(root.len()).expect("len");
            volume_path_name(&wide, &mut root, cap).expect("root");
            volume_information(&root).expect("info")
        };
        assert!(acl_flags_ok(flags), "volume {name} flags {flags:#x}");
    }

    #[test]
    fn acl_flag_logic() {
        assert!(acl_flags_ok(FILE_PERSISTENT_ACLS));
        assert!(acl_flags_ok(0x0000_00FF));
        assert!(!acl_flags_ok(0));
        // typical FAT32 flags: case-preserved names, unicode names, no persistent ACLs
        assert!(!acl_flags_ok(0x0000_0006));
        // typical exFAT flags
        assert!(!acl_flags_ok(0x0000_0006 | 0x0004_0000));
        // typical NTFS flags
        assert!(acl_flags_ok(0x03E7_00FF));
    }

    // -- unicode and long paths -----------------------------------------------

    #[test]
    fn unicode_and_space_paths_work() {
        let tmp = TempDir::new("uni");
        let dir = tmp.path().join("Año nuevo ñandú");
        ensure_private_dir(&dir).expect("ensure_private_dir with ñ and spaces");
        check_owner_only(&dir).expect("check dir");
        let file = dir.join("contraseña mía.bin");
        let mut f = create_private(&file, Create::New).expect("create_private with ñ and spaces");
        f.write_all(b"ok").expect("write");
        drop(f);
        check_owner_only(&file).expect("check file");
        let moved = dir.join("reemplazo ñ.bin");
        std::fs::write(&moved, b"v2").expect("write");
        std::fs::rename(&moved, &file).expect("rename with ñ");
        assert_eq!(std::fs::read(&file).expect("read"), b"v2");
        require_acl_volume(&file).expect("volume check with ñ");
    }

    #[test]
    fn verbatim_long_paths_work() {
        let tmp = TempDir::new("long");
        let mut long = PathBuf::from(format!(r"\\?\{}", tmp.path().display()));
        for i in 0..4 {
            long.push(format!("{}-{i}", "d".repeat(80)));
        }
        assert!(long.as_os_str().len() > 300, "path must exceed MAX_PATH");
        ensure_private_dir(&long).expect("ensure_private_dir on a \\\\?\\ long path");
        check_owner_only(&long).expect("check long dir");
        let file = long.join("f.bin");
        drop(create_private(&file, Create::New).expect("create_private on long path"));
        check_owner_only(&file).expect("check long file");
        let other = long.join("g.bin");
        std::fs::write(&other, b"z").expect("write");
        std::fs::rename(&other, &file).expect("rename on long path");
        make_owner_only(&file).expect("make_owner_only on long path");
        require_acl_volume(&long).expect("require_acl_volume on a verbatim path");
    }

    #[test]
    fn long_path_without_prefix_is_rejected_by_our_win32_calls() {
        // Without the verbatim prefix (and without a longPathAware manifest) our raw
        // CreateDirectoryW/CreateFileW calls fail on a path over MAX_PATH, while
        // std calls on the same path succeed (std adds the prefix itself). That
        // is also why ensure_private_dir's create_dir_all(parent) can succeed
        // and leave the (default-ACL) parents behind before the leaf fails.
        let tmp = TempDir::new("long-noprefix");
        let mut long = tmp.path().to_path_buf();
        for i in 0..4 {
            long.push(format!("{}-{i}", "e".repeat(80)));
        }
        assert!(long.as_os_str().len() > 300);
        let err =
            ensure_private_dir(&long).expect_err("raw Win32 call must fail without the prefix");
        assert_eq!(
            err.raw_os_error(),
            Some(3),
            "ERROR_PATH_NOT_FOUND expected: {err}"
        );
        let parent = long.parent().expect("parent");
        let parent_exists = parent.exists();
        let leaf_exists = long.exists();
        assert!(
            parent_exists,
            "parents were created by std (partial side effect)"
        );
        assert!(!leaf_exists, "the protected leaf was never created");
        // create_private fails the same way and creates nothing.
        let file = parent.join("x.bin");
        let err = create_private(&file, Create::New).expect_err("create_private without prefix");
        assert_eq!(err.raw_os_error(), Some(3), "{err}");
        assert!(!file.exists());
    }

    #[test]
    fn inherit_only_single_ace_on_a_directory_is_accepted() {
        let tmp = TempDir::new("inherit-only");
        let (user, _) = user_and_token_owner();
        let dir = tmp.path().join("io");
        std::fs::create_dir(&dir).expect("dir");
        apply_sddl(&dir, &format!("D:P(A;OICIIO;FA;;;{})", show(&user)));
        let aces = aces_of(&dir);
        assert_eq!(aces.len(), 1);
        assert_eq!(
            aces[0].flags, 0x0B,
            "OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY"
        );
        check_owner_only(&dir).expect("one inherit-only ACE for the user is accepted");
        // The directory itself is unusable with such a DACL; repair it so cleanup works.
        make_owner_only(&dir).expect("the owner can always rewrite the DACL");
    }
}
