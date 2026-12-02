//! The local state directory and safe file writes.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::ClientResult;

/// Environment variable that overrides the state directory.
pub const HOME_ENV: &str = "KLAV_HOME";

/// The directory holding one account's local state.
///
/// Default: `$KLAV_HOME`, else `%LOCALAPPDATA%\klav` on Windows,
/// `~/Library/Application Support/klav` on macOS and
/// `$XDG_CONFIG_HOME/klav` (or `~/.config/klav`) elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    dir: PathBuf,
}

/// The systems whose default state directory differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    MacOs,
    Windows,
    Other,
}

impl Platform {
    const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Other
        }
    }
}

/// The default state directory, without `KLAV_HOME`, from the environment
/// `var` reads. `Err` names the variable that is missing.
fn default_dir(
    platform: Platform,
    var: impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, &'static str> {
    let set = |name: &str| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if platform == Platform::Windows {
        // Never `HOME` or XDG: Git Bash sets them and PowerShell and the
        // browsers don't, which would give one person two vaults.
        return set("LOCALAPPDATA")
            .map(|dir| dir.join("klav"))
            .ok_or("LOCALAPPDATA");
    }
    let home = set("HOME").ok_or("HOME")?;
    Ok(match platform {
        Platform::MacOs => home.join("Library/Application Support/klav"),
        _ => set("XDG_CONFIG_HOME")
            .unwrap_or_else(|| home.join(".config"))
            .join("klav"),
    })
}

/// The person's home directory: `%USERPROFILE%` on Windows, `$HOME`
/// elsewhere.
pub fn user_dir() -> Option<PathBuf> {
    let name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

impl Home {
    /// The directory from the environment (see the type docs).
    pub fn from_env() -> ClientResult<Self> {
        if let Some(dir) = std::env::var_os(HOME_ENV).filter(|d| !d.is_empty()) {
            return Ok(Self::at(PathBuf::from(dir)));
        }
        Ok(Self::at(Self::from_env_default()?))
    }

    /// The directory [`Home::from_env`] uses without `KLAV_HOME`.
    pub fn from_env_default() -> ClientResult<PathBuf> {
        Ok(
            default_dir(Platform::current(), |name| std::env::var_os(name)).map_err(|missing| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("{missing} is not set; set KLAV_HOME"),
                )
            })?,
        )
    }

    /// A specific directory.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Creates the directory if needed, for the owner only (mode 0700 on
    /// Unix, a single-entry protected access list on Windows). On Windows it
    /// refuses a volume without access lists and a path that is too long.
    pub fn ensure(&self) -> ClientResult<()> {
        ensure_dir(&self.dir)
    }

    /// `account.json`.
    pub fn account_path(&self) -> PathBuf {
        self.dir.join("account.json")
    }

    /// `secret-key`.
    pub fn secret_key_path(&self) -> PathBuf {
        self.dir.join("secret-key")
    }

    /// `session.bin` (sealed tokens).
    pub fn session_path(&self) -> PathBuf {
        self.dir.join("session.bin")
    }

    /// `cache.bin` (sealed sync cache).
    pub fn cache_path(&self) -> PathBuf {
        self.dir.join("cache.bin")
    }

    /// Lock file that serialises token refreshes between processes.
    pub fn lock_path(&self) -> PathBuf {
        self.dir.join("session.lock")
    }

    /// Unix socket of `klavd`.
    #[cfg(unix)]
    pub fn socket_path(&self) -> PathBuf {
        self.dir.join("klavd.sock")
    }

    /// Windows: the named pipe of `klavd`, `\\.\pipe\klav-<sid>-<hash>`
    /// (ADR 0054). Unix: the socket's path (`socket_path`).
    #[cfg(windows)]
    pub fn pipe_name(&self) -> ClientResult<String> {
        let sid = klav_touchid::windows::peer::current_user_sid_string()?;
        Ok(klav_touchid::windows::pipe::pipe_name(
            &sid,
            &canonical_dir(&self.dir),
        ))
    }

    /// The pipe's name as a path, so the transport takes the same argument on
    /// every system.
    #[cfg(windows)]
    pub fn socket_path(&self) -> PathBuf {
        // An unreadable SID names a pipe nobody serves: `connect` then fails
        // and `klavd`, which calls `pipe_name`, refuses to start.
        PathBuf::from(
            self.pipe_name()
                .unwrap_or_else(|_| String::from(r"\\.\pipe\klav-no-user-sid")),
        )
    }

    /// Any other file in the directory (e.g. the Touch ID enrolment).
    pub fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// `true` if an account is set up here.
    pub fn has_account(&self) -> bool {
        self.account_path().exists()
    }

    /// Takes the inter-process lock (blocking).
    pub(crate) fn lock(&self) -> ClientResult<File> {
        self.ensure()?;
        let file = create_private_keep(&self.lock_path())?;
        file.lock()?;
        Ok(file)
    }
}

/// One spelling of the folder for the pipe's name: absolute, backslash
/// separators, and the real case on disk when the folder exists. Falls back
/// to the plain absolute path when it does not exist yet.
#[cfg(windows)]
fn canonical_dir(dir: &Path) -> PathBuf {
    let absolute = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let path = PathBuf::from(absolute.to_string_lossy().replace('/', "\\"));
    fs::canonicalize(&path).unwrap_or(path)
}

#[cfg(unix)]
fn ensure_dir(dir: &Path) -> ClientResult<()> {
    fs::create_dir_all(dir)?;
    set_mode(dir, 0o700)
}

/// Windows: the folder is created owner-only in the same call (ADR 0054) and
/// refused on a volume that keeps no access lists (FAT, exFAT).
#[cfg(windows)]
fn ensure_dir(dir: &Path) -> ClientResult<()> {
    use std::os::windows::ffi::OsStrExt;

    // R12: the raw Win32 calls take no extended-length (`\\?\`) paths past
    // MAX_PATH, and `create_dir_all` would first make the parents with the
    // default access list. The count is in UTF-16 units, as Windows counts.
    const LIMIT: usize = 240;
    if dir.as_os_str().encode_wide().count() > LIMIT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{}: the Klav folder's path is longer than {LIMIT} characters; set KLAV_HOME to a shorter one",
                dir.display()
            ),
        )
        .into());
    }
    klav_touchid::windows::files::require_acl_volume(dir)?;
    klav_touchid::windows::files::ensure_private_dir(dir)?;
    Ok(())
}

/// Writes `bytes` to `path` atomically (temporary file in the same
/// directory, `fsync`, rename, `fsync` of the directory) with mode 0600, so
/// a crash never leaves a half-written file, a power cut does not bring
/// back the previous one (a spent refresh token, older marks: T7), and no
/// other user can read it (mode 0600 on Unix, an owner-only access list on
/// Windows). On Apple platforms `sync_all` is `F_FULLFSYNC`.
pub fn write_private(path: &Path, bytes: &[u8]) -> ClientResult<()> {
    write_atomic(path, |file| file.write_all(bytes))
}

/// Removes the temporary file unless it was renamed into place.
struct TmpGuard<'a>(Option<&'a Path>);

impl Drop for TmpGuard<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_atomic(
    path: &Path,
    write: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> ClientResult<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let mut guard = TmpGuard(Some(&tmp));
    {
        let mut file = create_private(&tmp)?;
        write(&mut file)?;
        file.sync_all()?;
    }
    rename_replacing(&tmp, path)?;
    guard.0 = None;
    sync_dir(dir);
    Ok(())
}

/// `fs::rename`, and on Windows up to ten more tries 100 ms apart when an
/// antivirus, the search indexer or a reader holds the target (errors 5, 32
/// and 33). The previous file stays whole if every try fails.
fn rename_replacing(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let mut tries = 0;
        loop {
            match fs::rename(from, to) {
                Err(e) if tries < 10 && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                other => return other,
            }
        }
    }
    #[cfg(not(windows))]
    fs::rename(from, to)
}

/// Makes a rename in `dir` durable. Best effort: the file is already in
/// place, and some file systems refuse to sync a directory.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Creates (truncating) a file that only the owner can read and write. On
/// Windows the owner-only access list travels in the call that creates the
/// file; an existing file that others can use is an error, never `Ok`.
pub fn create_private(path: &Path) -> ClientResult<File> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let file = options.open(path)?;
        set_mode(path, 0o600)?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        Ok(klav_touchid::windows::files::create_private(
            path,
            klav_touchid::windows::files::Create::Truncate,
        )?)
    }
}

/// Creates the file if it is missing and keeps its content if it exists;
/// only the owner can use it (ADR 0054).
pub fn create_private_keep(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        klav_touchid::windows::files::create_private(
            path,
            klav_touchid::windows::files::Create::KeepContent,
        )
    }
}

/// Creates a new file, failing with `AlreadyExists` if there is one; only
/// the owner can use it, from its first instant.
pub fn create_private_new(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        klav_touchid::windows::files::create_private(
            path,
            klav_touchid::windows::files::Create::New,
        )
    }
}

/// Sets the permissions a mode asks for.
///
/// Unix: `chmod`. Windows: a private mode (`mode & 0o077 == 0`, such as 0600
/// or 0700) means "only your user" and rewrites the access list to a single
/// owner entry; an error if that cannot be done. A mode with group or other
/// bits (0640, 0644, 0755) asks for a shared file, and Windows keeps its
/// inherited access list, so the call does nothing. Elsewhere it is a no-op.
pub fn set_mode(path: &Path, mode: u32) -> ClientResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(windows)]
    {
        // A mode with group or other bits asks for a shared file: Windows
        // keeps its inherited access list.
        if mode & 0o077 == 0 {
            klav_touchid::windows::files::make_owner_only(path)?;
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (path, mode);
    Ok(())
}

/// Refuses a file or folder anybody but the owner can use (P2, P3, P4).
#[cfg(windows)]
pub fn check_private(path: &Path) -> std::io::Result<()> {
    klav_touchid::windows::files::check_owner_only(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn windows_uses_localappdata_whatever_the_shell_sets() {
        let git_bash = [
            ("HOME", "/c/Users/José Pérez"),
            ("XDG_CONFIG_HOME", "/tmp/xdg"),
            ("LOCALAPPDATA", r"C:\Users\José Pérez\AppData\Local"),
        ];
        let powershell = [("LOCALAPPDATA", r"C:\Users\José Pérez\AppData\Local")];
        let expected = PathBuf::from(r"C:\Users\José Pérez\AppData\Local").join("klav");
        assert_eq!(
            default_dir(Platform::Windows, env(&git_bash)),
            Ok(expected.clone())
        );
        assert_eq!(
            default_dir(Platform::Windows, env(&powershell)),
            Ok(expected)
        );
    }

    #[test]
    fn windows_without_localappdata_names_it() {
        let pairs = [("HOME", "/c/Users/ana"), ("LOCALAPPDATA", "")];
        assert_eq!(
            default_dir(Platform::Windows, env(&pairs)),
            Err("LOCALAPPDATA")
        );
    }

    #[test]
    fn unix_defaults_are_unchanged() {
        let home = [("HOME", "/home/ana")];
        assert_eq!(
            default_dir(Platform::Other, env(&home)),
            Ok(PathBuf::from("/home/ana").join(".config").join("klav"))
        );
        assert_eq!(
            default_dir(Platform::MacOs, env(&home)),
            Ok(PathBuf::from("/home/ana").join("Library/Application Support/klav"))
        );
        let xdg = [("HOME", "/home/ana"), ("XDG_CONFIG_HOME", "/cfg")];
        assert_eq!(
            default_dir(Platform::Other, env(&xdg)),
            Ok(PathBuf::from("/cfg").join("klav"))
        );
        assert_eq!(default_dir(Platform::Other, env(&[])), Err("HOME"));
    }

    #[test]
    fn private_files_are_0600_and_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("h"));
        home.ensure().unwrap();
        let path = home.file("x");
        write_private(&path, b"one").unwrap();
        write_private(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(home.dir()).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        // No temporary files left behind.
        assert_eq!(fs::read_dir(home.dir()).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_write_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret-key");
        write_private(&path, b"old").unwrap();
        let err = write_atomic(&path, |f| {
            f.write_all(b"half")?;
            Err(std::io::Error::other("disk full"))
        });
        assert!(err.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("secret-key")]);
    }

    #[cfg(windows)]
    #[test]
    fn the_pipe_name_follows_the_folder_and_not_how_it_is_spelled() {
        let dir = tempfile::tempdir().unwrap();
        let a = Home::at(dir.path().join("Año Ñandú").join("klav"));
        let b = Home::at(dir.path().join("otro klav"));
        a.ensure().unwrap();
        b.ensure().unwrap();
        let name_a = a.pipe_name().unwrap();
        // Two folders, two pipes; the same folder twice, the same pipe.
        assert_ne!(name_a, b.pipe_name().unwrap());
        assert_eq!(name_a, Home::at(a.dir().to_path_buf()).pipe_name().unwrap());
        assert!(name_a.starts_with(r"\\.\pipe\klav-S-1-5-"), "{name_a}");
        // `socket_path` is the same name, as a path.
        assert_eq!(a.socket_path(), PathBuf::from(&name_a));
    }

    #[cfg(windows)]
    #[test]
    fn the_pipe_name_ignores_slashes_a_trailing_one_and_the_case() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("Klav ñandú"));
        home.ensure().unwrap();
        let plain = home.dir().to_string_lossy().into_owned();
        let name = home.pipe_name().unwrap();
        for spelling in [
            plain.replace('\\', "/"),
            format!("{plain}\\"),
            plain.to_uppercase(),
            plain.to_lowercase(),
        ] {
            assert_eq!(
                Home::at(PathBuf::from(&spelling)).pipe_name().unwrap(),
                name,
                "{spelling}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn the_pipe_name_of_a_missing_folder_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("aún no existe"));
        assert_eq!(home.pipe_name().unwrap(), home.pipe_name().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn ensure_creates_an_owner_only_folder_with_n_tilde_in_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("Año nuevo ñandú").join("klav"));
        home.ensure().unwrap();
        super::check_private(home.dir()).unwrap();
        // A second call keeps the folder as it is.
        home.ensure().unwrap();
        super::check_private(home.dir()).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn ensure_refuses_a_path_longer_than_240_characters() {
        let dir = tempfile::tempdir().unwrap();
        let long = dir.path().join("a".repeat(250));
        let err = Home::at(long).ensure().unwrap_err();
        assert!(err.to_string().contains("KLAV_HOME"), "{err}");
    }

    #[cfg(windows)]
    #[test]
    fn write_private_leaves_an_owner_only_file_and_replaces_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("klav"));
        home.ensure().unwrap();
        let path = home.file("a.bin");
        write_private(&path, b"one").unwrap();
        write_private(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        super::check_private(&path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn write_private_replaces_a_file_a_reader_holds_open() {
        // R2: `fs::rename` has POSIX semantics, so a reader that shares
        // delete (as std opens do) does not block the replacement.
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("Año ñandú"));
        home.ensure().unwrap();
        let path = home.file("held.bin");
        write_private(&path, b"one").unwrap();
        let reader = File::open(&path).unwrap();
        write_private(&path, b"two").unwrap();
        drop(reader);
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        super::check_private(&path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn create_private_refuses_an_existing_file_others_can_use() {
        // Fail closed: the file already exists with the access list it
        // inherited from the temporary folder (more than one entry).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open.txt");
        std::fs::write(&path, b"x").unwrap();
        assert!(super::check_private(&path).is_err());
        assert!(create_private(&path).is_err());
        assert!(create_private_keep(&path).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn set_mode_with_group_bits_leaves_inherited_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.txt");
        std::fs::write(&path, b"x").unwrap();
        set_mode(&path, 0o644).unwrap();
        assert!(
            super::check_private(&path).is_err(),
            "0o644 must not make it private"
        );
        set_mode(&path, 0o600).unwrap();
        super::check_private(&path).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn set_mode_fails_closed_on_a_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        assert!(set_mode(&dir.path().join("missing"), 0o600).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn the_session_lock_file_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("Año ñandú").join("klav"));
        let lock = home.lock().unwrap();
        super::check_private(&home.lock_path()).unwrap();
        drop(lock);
    }

    #[test]
    fn create_private_keep_does_not_truncate_and_new_refuses_an_existing_file() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        create_private_keep(&path)
            .unwrap()
            .write_all(b"abc")
            .unwrap();
        // The handle is write-only on Unix, so reopen and read by path.
        drop(create_private_keep(&path).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "abc");
        let err = create_private_new(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    }
}
