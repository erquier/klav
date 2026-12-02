//! The question under a real console without a person: the helper
//! ([`super::ask`]) runs attached to a pseudo console (ConPTY, what Windows
//! Terminal and VS Code use) and the test plays the terminal. Keystrokes
//! are written to the pseudo console's input pipe; everything the console
//! shows is collected from its output pipe.

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::ask::{child_args, field, result_path};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// The read end of the output pipe, moved to the reader thread.
struct SendHandle(HANDLE);

// SAFETY: a pipe handle is a process-wide kernel object reference; the
// reader thread becomes its only user and closes it once.
unsafe impl Send for SendHandle {}

struct Pty {
    hpc: HPCON,
    input_w: HANDLE,
    process: HANDLE,
    log: Arc<Mutex<Vec<u8>>>,
    reader: Option<JoinHandle<()>>,
    result_file: PathBuf,
    closed: bool,
}

fn os_err(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

/// The command line that runs the helper with `options`, every argument
/// quoted (none of them holds a quote).
fn command_line(result_file: &std::path::Path, options: &[&str]) -> Vec<u16> {
    let exe = std::env::current_exe().expect("this test binary");
    let mut cmd = format!("\"{}\"", exe.display());
    for arg in child_args(result_file, options) {
        assert!(!arg.contains('"'), "{arg}");
        cmd.push_str(&format!(" \"{arg}\""));
    }
    cmd.encode_utf16().chain(std::iter::once(0)).collect()
}

impl Pty {
    /// Starts the helper with `options`, attached to a new 100x30 pseudo
    /// console.
    fn spawn(options: &[&str]) -> Pty {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let result_file = result_path(&format!("pty-{id}"));
        let _ = std::fs::remove_file(&result_file);

        let (mut in_r, mut in_w): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
        let (mut out_r, mut out_w): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: the out pointers are valid locals; null security attributes
        // make the handles non-inheritable.
        unsafe {
            assert_ne!(
                CreatePipe(&mut in_r, &mut in_w, ptr::null(), 0),
                0,
                "{}",
                os_err("CreatePipe in")
            );
            assert_ne!(
                CreatePipe(&mut out_r, &mut out_w, ptr::null(), 0),
                0,
                "{}",
                os_err("CreatePipe out")
            );
        }
        let mut hpc: HPCON = 0;
        // SAFETY: both pipe ends are live handles; `hpc` is a valid out
        // pointer.
        let hr = unsafe { CreatePseudoConsole(COORD { X: 100, Y: 30 }, in_r, out_w, 0, &mut hpc) };
        assert_eq!(hr, 0, "CreatePseudoConsole failed: HRESULT {hr:#x}");
        // SAFETY: the pseudo console holds its own duplicates of these two
        // ends; ours are closed once, here.
        unsafe {
            CloseHandle(in_r);
            CloseHandle(out_w);
        }

        // An attribute list with the pseudo console attribute.
        let mut size = 0usize;
        // SAFETY: the documented size query: a null list and a valid out
        // pointer; it fails with ERROR_INSUFFICIENT_BUFFER by design.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
        let mut storage = vec![0u64; size.div_ceil(8)];
        let list: *mut c_void = storage.as_mut_ptr().cast();
        // SAFETY: `list` points to at least `size` writable bytes, 8-aligned;
        // the attribute value is the HPCON itself (not a pointer to it), as
        // the API documents, and it outlives the list.
        unsafe {
            assert_ne!(
                InitializeProcThreadAttributeList(list, 1, 0, &mut size),
                0,
                "{}",
                os_err("InitializeProcThreadAttributeList")
            );
            assert_ne!(
                UpdateProcThreadAttribute(
                    list,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                    hpc as *const c_void,
                    std::mem::size_of::<HPCON>(),
                    ptr::null_mut(),
                    ptr::null(),
                ),
                0,
                "{}",
                os_err("UpdateProcThreadAttribute")
            );
        }

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = u32::try_from(std::mem::size_of::<STARTUPINFOEXW>()).expect("size");
        si.lpAttributeList = list;
        // Without this the child keeps the test's redirected stdio instead of
        // the pseudo console's.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
        si.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
        si.StartupInfo.hStdError = INVALID_HANDLE_VALUE;

        let mut wide = command_line(&result_file, options);
        let mut pi = PROCESS_INFORMATION {
            hProcess: ptr::null_mut(),
            hThread: ptr::null_mut(),
            dwProcessId: 0,
            dwThreadId: 0,
        };
        // SAFETY: `wide` is a mutable NUL-terminated command line; `si` is a
        // valid STARTUPINFOEXW whose attribute list outlives the call; `pi`
        // is a valid out struct.
        let ok = unsafe {
            CreateProcessW(
                ptr::null(),
                wide.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT,
                ptr::null(),
                ptr::null(),
                ptr::from_ref(&si.StartupInfo),
                &mut pi,
            )
        };
        assert_ne!(ok, 0, "{}", os_err("CreateProcessW"));
        // SAFETY: the list was initialised above and is not used again; the
        // thread handle is ours and closed once.
        unsafe {
            DeleteProcThreadAttributeList(list);
            CloseHandle(pi.hThread);
        }
        drop(storage);

        // The reader must drain the output for the whole life of the pseudo
        // console, or the console blocks.
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = Arc::clone(&log);
        let rh = SendHandle(out_r);
        let reader = std::thread::spawn(move || {
            let rh = rh;
            let mut buf = [0u8; 4096];
            loop {
                let mut n = 0u32;
                // SAFETY: `buf` is valid for 4096 bytes; `n` is a valid out
                // pointer; `rh.0` is the live read end owned by this thread.
                let ok = unsafe { ReadFile(rh.0, buf.as_mut_ptr(), 4096, &mut n, ptr::null_mut()) };
                if ok == 0 || n == 0 {
                    break;
                }
                if let Ok(mut g) = log2.lock() {
                    g.extend_from_slice(&buf[..usize::try_from(n).unwrap_or(0)]);
                }
            }
            // SAFETY: this thread owns the read end and closes it once.
            unsafe { CloseHandle(rh.0) };
        });

        Pty {
            hpc,
            input_w: in_w,
            process: pi.hProcess,
            log,
            reader: Some(reader),
            result_file,
            closed: false,
        }
    }

    /// Types `bytes` (UTF-8) into the pseudo console.
    fn send(&self, bytes: &[u8]) {
        let mut off = 0;
        while off < bytes.len() {
            let mut n = 0u32;
            let chunk = &bytes[off..];
            // SAFETY: `chunk` is valid for its length; `n` is a valid out
            // pointer; `input_w` is the live write end owned by `self`.
            let ok = unsafe {
                WriteFile(
                    self.input_w,
                    chunk.as_ptr(),
                    u32::try_from(chunk.len()).expect("len"),
                    &mut n,
                    ptr::null_mut(),
                )
            };
            assert_ne!(ok, 0, "{}", os_err("WriteFile to the pseudo console"));
            off += usize::try_from(n).expect("n");
        }
    }

    fn output(&self) -> Vec<u8> {
        self.log.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn shown(&self) -> String {
        String::from_utf8_lossy(&self.output()).into_owned()
    }

    fn wait_for(&self, needle: &str, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if contains(&self.output(), needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// The helper's exit code, or `None` on timeout.
    fn wait_exit(&self, timeout: Duration) -> Option<u32> {
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: `process` is a live process handle owned by `self`.
        let r = unsafe { WaitForSingleObject(self.process, ms) };
        if r != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: a live process handle and a valid out pointer.
        unsafe { GetExitCodeProcess(self.process, &mut code) };
        Some(code)
    }

    /// The helper's result file once complete.
    fn result(&self, timeout: Duration) -> String {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if let Ok(s) = std::fs::read_to_string(&self.result_file)
                && (s.contains("restored=") || s.contains("question="))
            {
                return s;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        std::fs::read_to_string(&self.result_file).unwrap_or_default()
    }

    fn close_console(&mut self) {
        if !self.closed {
            self.closed = true;
            // SAFETY: `hpc` is a live pseudo console, closed once; the reader
            // thread keeps draining its output meanwhile.
            unsafe { ClosePseudoConsole(self.hpc) };
        }
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        // SAFETY: our own child's process handle; harmless if it already
        // exited.
        unsafe { TerminateProcess(self.process, 1) };
        self.close_console();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
        // SAFETY: handles owned by `self`, closed once.
        unsafe {
            CloseHandle(self.input_w);
            CloseHandle(self.process);
        }
        let _ = std::fs::remove_file(&self.result_file);
    }
}

fn hex(s: &str) -> u32 {
    u32::from_str_radix(s.trim_start_matches("0x"), 16).expect("a hex mode")
}

const T: Duration = Duration::from_secs(15);

/// ConPTY renders a screen: it mixes in VT sequences (cursor moves replace
/// trailing spaces, a title OSC, mode switches). This strips CSI and OSC
/// sequences and ASCII whitespace so text can be matched.
fn normalize(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b == 0x1B {
            match raw.get(i + 1) {
                Some(b'[') => {
                    i += 2;
                    while i < raw.len() && !(0x40..=0x7E).contains(&raw[i]) {
                        i += 1;
                    }
                    i += 1;
                }
                Some(b']') => {
                    i += 2;
                    while i < raw.len() && raw[i] != 0x07 {
                        i += 1;
                    }
                    i += 1;
                }
                _ => i += 2,
            }
            continue;
        }
        if !b.is_ascii_whitespace() {
            out.push(b);
        }
        i += 1;
    }
    out
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    let n = normalize(needle.as_bytes());
    normalize(haystack)
        .windows(n.len())
        .any(|w| w == n.as_slice())
}

#[test]
fn typed_password_is_counted_never_echoed_and_mode_restored() {
    let pty = Pty::spawn(&[]);
    assert!(pty.wait_for("Password:", T), "no prompt: {:?}", pty.shown());
    pty.send("ñandú\r".as_bytes());
    assert!(
        pty.wait_for("got 5 characters, 7 bytes", T),
        "{:?}",
        pty.shown()
    );
    assert_eq!(pty.wait_exit(T), Some(0));

    let out = pty.output();
    assert!(!contains(&out, "ñandú"), "echoed: {:?}", pty.shown());
    assert!(
        !contains(&out, "nandu"),
        "echoed (ASCII): {:?}",
        pty.shown()
    );
    assert!(
        !contains(&out, "andú"),
        "echoed (suffix): {:?}",
        pty.shown()
    );

    let file = pty.result(T);
    assert_eq!(field(&file, "outcome"), Some("ok"), "{file}");
    assert_eq!(field(&file, "restored"), Some("true"), "{file}");
    let before = hex(field(&file, "mode_before").expect("mode_before"));
    let during = hex(field(&file, "mode_during").expect("mode_during"));
    let after = hex(field(&file, "mode_after").expect("mode_after"));
    assert_eq!(before, after, "{file}");
    // PROCESSED_INPUT 0x1, LINE_INPUT 0x2, ECHO_INPUT 0x4,
    // VIRTUAL_TERMINAL_INPUT 0x200.
    assert_eq!(during & 0x207, 0, "still on while asking: {during:#x}");
    assert_ne!(before & 0x7, 0, "sanity: on before asking: {before:#x}");
}

#[test]
fn ctrl_c_arrives_as_a_character_and_cancels_without_killing_the_helper() {
    let pty = Pty::spawn(&[]);
    assert!(pty.wait_for("Password:", T), "{:?}", pty.shown());
    pty.send(b"ab\x03");
    assert!(pty.wait_for("canceled", T), "{:?}", pty.shown());
    // 3 is the helper's own "canceled"; a CTRL_C_EVENT would be 0xC000013A.
    assert_eq!(pty.wait_exit(T), Some(3));
    let file = pty.result(T);
    assert_eq!(field(&file, "outcome"), Some("canceled"), "{file}");
    assert_eq!(field(&file, "restored"), Some("true"), "{file}");
}

#[test]
fn ctrl_d_on_empty_line_cancels() {
    let pty = Pty::spawn(&[]);
    assert!(pty.wait_for("Password:", T), "{:?}", pty.shown());
    pty.send(&[0x04]);
    assert!(pty.wait_for("canceled", T), "{:?}", pty.shown());
    assert_eq!(pty.wait_exit(T), Some(3));
}

#[test]
fn typeahead_before_the_prompt_is_discarded() {
    let pty = Pty::spawn(&["sleep-before-discard-ms=1500"]);
    // Typed while the helper sleeps, before it flushes and asks.
    pty.send(b"zzzzzz\r");
    std::thread::sleep(Duration::from_millis(300));
    assert!(pty.wait_for("Password:", T), "{:?}", pty.shown());
    pty.send(b"ab\r");
    assert!(
        pty.wait_for("got 2 characters, 2 bytes", T),
        "type-ahead got into the answer: {:?}",
        pty.shown()
    );
    assert_eq!(pty.wait_exit(T), Some(0));
}

#[test]
fn emoji_and_euro_count_as_single_characters() {
    let pty = Pty::spawn(&[]);
    assert!(pty.wait_for("Password:", T), "{:?}", pty.shown());
    pty.send("a€😀\r".as_bytes());
    // a (1 byte) + euro (3) + emoji (4) = 8 bytes, 3 characters.
    assert!(
        pty.wait_for("got 3 characters, 8 bytes", T),
        "{:?}",
        pty.shown()
    );
    assert_eq!(pty.wait_exit(T), Some(0));
}

#[test]
fn drain_flushes_what_was_pasted_after_the_answer() {
    let pty = Pty::spawn(&[]);
    assert!(pty.wait_for("Password:", T), "{:?}", pty.shown());
    // One paste: the answer, Enter, then a second line.
    pty.send(b"ab\rEXTRA LINE\r");
    assert!(
        pty.wait_for("got 2 characters, 2 bytes", T),
        "{:?}",
        pty.shown()
    );
    assert_eq!(pty.wait_exit(T), Some(0));
    let file = pty.result(T);
    assert_eq!(field(&file, "pending_after_drain"), Some("0"), "{file}");
    let before: u32 = field(&file, "pending_before_drain")
        .expect("pending_before_drain")
        .parse()
        .expect("a number");
    assert!(
        before > 0,
        "nothing was pending, the test proves nothing: {file}"
    );
}

#[test]
fn ctrl_z_in_raw_mode_is_a_plain_character_not_eof() {
    // With line input off, ReadConsoleW delivers 0x1A as the character
    // U+001A, which `read_line` drops like any other control character.
    let pty = Pty::spawn(&[]);
    assert!(pty.wait_for("Password:", T), "{:?}", pty.shown());
    pty.send(b"a\x1ab\r");
    assert!(
        pty.wait_for("got 2 characters, 2 bytes", T),
        "{:?}",
        pty.shown()
    );
    assert_eq!(pty.wait_exit(T), Some(0));
    let file = pty.result(T);
    assert_eq!(field(&file, "ignored_controls"), Some("1"), "{file}");
}

#[test]
fn closing_the_console_never_leaves_the_helper_hanging() {
    // ClosePseudoConsole while the helper waits in ReadConsoleW: conhost
    // sends CTRL_CLOSE_EVENT and the system ends the process (S5 saw exit
    // code 0xC000013A); ReadConsoleW does not return an error first.
    let mut pty = Pty::spawn(&[]);
    assert!(pty.wait_for("Password:", T), "{:?}", pty.shown());
    pty.send(b"ab");
    std::thread::sleep(Duration::from_millis(300));
    pty.close_console();
    let code = pty.wait_exit(Duration::from_secs(10));
    assert!(
        code.is_some(),
        "the helper still runs 10 s after the console closed"
    );
}

#[test]
fn probe_under_conpty_reports_a_console_with_a_window() {
    // R11 rests on this: a pseudo console has a (pseudo) window.
    let pty = Pty::spawn(&["probe"]);
    assert_eq!(pty.wait_exit(T), Some(0), "{:?}", pty.shown());
    let file = pty.result(T);
    assert_eq!(field(&file, "conin_open"), Some("ok"), "{file}");
    assert_eq!(field(&file, "console_window"), Some("true"), "{file}");
    assert_eq!(field(&file, "question"), Some("question_opened"), "{file}");
}
