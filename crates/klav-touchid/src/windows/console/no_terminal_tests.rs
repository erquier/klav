//! P11 and R11: with no console, or a console with no window, the question
//! is [`super::ConsoleError::NoTerminal`] at once, never a wait. The helper
//! ([`super::ask`]) runs in a child process started in each situation.

use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::ask::{child_args, field, result_path};

const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct Run {
    exit: Option<i32>,
    elapsed: Duration,
    file: String,
}

/// Runs the helper with `options`, creation `flags` and `stdin`, waiting at
/// most `limit` (then it is killed, by its own handle).
fn run(tag: &str, options: &[&str], flags: u32, stdin: Stdio, limit: Duration) -> Run {
    let path = result_path(tag);
    let _ = std::fs::remove_file(&path);
    let started = Instant::now();
    let mut child = Command::new(std::env::current_exe().expect("this test binary"))
        .args(child_args(&path, options))
        .creation_flags(flags)
        .stdin(stdin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the helper");
    let exit = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status.code();
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let elapsed = started.elapsed();
    let file = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    Run {
        exit,
        elapsed,
        file,
    }
}

#[test]
fn detached_process_gets_no_terminal_within_two_seconds() {
    let r = run(
        "detached",
        &[],
        DETACHED_PROCESS,
        Stdio::null(),
        Duration::from_secs(5),
    );
    assert_eq!(r.exit, Some(2), "exit 2 is no terminal; file: {}", r.file);
    assert!(r.elapsed < Duration::from_secs(2), "took {:?}", r.elapsed);
    assert_eq!(field(&r.file, "outcome"), Some("no-terminal"), "{}", r.file);
}

#[test]
fn detached_process_os_error_code_is_recorded() {
    let r = run(
        "detached-probe",
        &["probe"],
        DETACHED_PROCESS,
        Stdio::null(),
        Duration::from_secs(5),
    );
    assert_eq!(
        field(&r.file, "question"),
        Some("no-terminal"),
        "{}",
        r.file
    );
    assert_eq!(
        field(&r.file, "console_window"),
        Some("false"),
        "{}",
        r.file
    );
    let conin = field(&r.file, "conin_open").unwrap_or_default();
    // ERROR_INVALID_HANDLE (6), or ERROR_FILE_NOT_FOUND (2) on other builds.
    assert!(
        conin == "err:6" || conin == "err:2",
        "unexpected CONIN$ open result: {conin}; file: {}",
        r.file
    );
}

/// `CREATE_NO_WINDOW` gives the child a hidden console: `CONIN$` opens and
/// `GetConsoleMode` works, but nobody can type there. R11: no question.
#[test]
fn hidden_console_with_stdin_nul_is_no_terminal() {
    let r = run(
        "nul",
        &["probe"],
        CREATE_NO_WINDOW,
        Stdio::null(),
        Duration::from_secs(5),
    );
    assert_eq!(field(&r.file, "conin_open"), Some("ok"), "{}", r.file);
    assert_eq!(
        field(&r.file, "console_window"),
        Some("false"),
        "{}",
        r.file
    );
    assert_eq!(
        field(&r.file, "question"),
        Some("no-terminal"),
        "{}",
        r.file
    );
}

#[test]
fn hidden_console_with_stdin_piped_is_no_terminal() {
    let r = run(
        "piped",
        &["probe"],
        CREATE_NO_WINDOW,
        Stdio::piped(),
        Duration::from_secs(5),
    );
    assert_eq!(field(&r.file, "conin_open"), Some("ok"), "{}", r.file);
    assert_eq!(
        field(&r.file, "console_window"),
        Some("false"),
        "{}",
        r.file
    );
    assert_eq!(
        field(&r.file, "question"),
        Some("no-terminal"),
        "{}",
        r.file
    );
}

/// R11, the whole question: in a console without a window (what the
/// console of an agent's tool looks like) the helper ends with "no
/// terminal" at once instead of waiting for keys nobody can type.
#[test]
fn a_console_without_a_window_is_no_terminal() {
    let r = run(
        "no-window",
        &[],
        CREATE_NO_WINDOW,
        Stdio::null(),
        Duration::from_secs(5),
    );
    assert_eq!(r.exit, Some(2), "exit 2 is no terminal; file: {}", r.file);
    assert!(r.elapsed < Duration::from_secs(2), "took {:?}", r.elapsed);
    assert_eq!(field(&r.file, "outcome"), Some("no-terminal"), "{}", r.file);
    assert_eq!(
        field(&r.file, "console_window"),
        Some("false"),
        "{}",
        r.file
    );
}
