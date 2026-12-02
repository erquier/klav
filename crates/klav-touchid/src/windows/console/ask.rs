//! The helper the console tests run in a child process: a copy of this test
//! binary, started with `--exact --ignored` and [`TEST_NAME`], so only
//! [`ask`] runs in it. It asks for a "password" on its console and reports
//! counts, never the text, in a result file (a process with no console has
//! nowhere else to print) and through its exit code.
//!
//! Its options are extra test-name filters, which match no test under
//! `--exact`: `klav-ask:result=PATH` (required; without it the helper does
//! nothing, so `cargo test -- --ignored` never waits on a console),
//! `klav-ask:probe` (only report what opening the console does, never read)
//! and `klav-ask:sleep-before-discard-ms=N` (lets a test type ahead).
//!
//! Exit codes: 0 answered, 2 no terminal, 3 canceled, 4 console error,
//! 5 end of input or read error.

use std::fmt::Display;
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows_sys::Win32::System::Console::GetNumberOfConsoleInputEvents;

use super::{CONIN, CONOUT, ConsoleError, Question, console_window_present, get_mode};

/// The full name of [`ask`] in this test binary.
pub(super) const TEST_NAME: &str = "windows::console::ask::ask";

const PREFIX: &str = "klav-ask:";

/// The arguments that run the helper in a child copy of this test binary.
pub(super) fn child_args(result_file: &Path, options: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--exact".to_owned(),
        "--ignored".to_owned(),
        "--test-threads=1".to_owned(),
        TEST_NAME.to_owned(),
        format!("{PREFIX}result={}", result_file.display()),
    ];
    args.extend(options.iter().map(|o| format!("{PREFIX}{o}")));
    args
}

/// A result file in the temporary directory, unique to this process and tag.
pub(super) fn result_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("klav-ask-{tag}-{}.txt", std::process::id()))
}

/// The value of `key` in a result file.
pub(super) fn field<'a>(file: &'a str, key: &str) -> Option<&'a str> {
    file.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}

struct Options {
    result_file: PathBuf,
    probe: bool,
    sleep_before_discard: Duration,
}

impl Options {
    fn from_args() -> Option<Options> {
        let mut result_file = None;
        let mut probe = false;
        let mut sleep_ms = 0;
        for arg in std::env::args().skip(1) {
            let Some(opt) = arg.strip_prefix(PREFIX) else {
                continue;
            };
            if let Some(path) = opt.strip_prefix("result=") {
                result_file = Some(PathBuf::from(path));
            } else if opt == "probe" {
                probe = true;
            } else if let Some(ms) = opt.strip_prefix("sleep-before-discard-ms=") {
                sleep_ms = ms.parse().unwrap_or(0);
            }
        }
        Some(Options {
            result_file: result_file?,
            probe,
            sleep_before_discard: Duration::from_millis(sleep_ms),
        })
    }
}

/// `key=value` lines, written to the result file by `flush`.
struct Report {
    path: PathBuf,
    text: String,
}

impl Report {
    fn put(&mut self, key: &str, value: impl Display) {
        let _ = writeln!(self.text, "{key}={value}");
    }

    fn flush(&self) {
        let _ = std::fs::write(&self.path, &self.text);
    }
}

fn os_code(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(-1)
}

/// The input mode of the console through a fresh `CONIN$`, as `0x..` or
/// `err:N`.
fn console_mode() -> String {
    match super::open_console_device(&CONIN).and_then(|h| get_mode(h.0)) {
        Ok(mode) => format!("{mode:#x}"),
        Err(e) => format!("err:{}", os_code(&e)),
    }
}

/// How many input events are still queued, through a fresh `CONIN$`.
fn pending_events() -> String {
    let h = match super::open_console_device(&CONIN) {
        Ok(h) => h,
        Err(e) => return format!("err:{}", os_code(&e)),
    };
    let mut n = 0u32;
    // SAFETY: `n` is a valid out pointer; `h.0` is a live console handle
    // owned by `h` for the whole call.
    let ok = unsafe { GetNumberOfConsoleInputEvents(h.0, &mut n) };
    if ok == 0 {
        return format!("err:{}", os_code(&std::io::Error::last_os_error()));
    }
    n.to_string()
}

fn probe(report: &mut Report) -> i32 {
    report.put("console_window", console_window_present());
    for (key, name) in [("conin_open", &CONIN[..]), ("conout_open", &CONOUT[..])] {
        match super::open_console_device(name) {
            Ok(_) => report.put(key, "ok"),
            Err(e) => report.put(key, format!("err:{}", os_code(&e))),
        }
    }
    report.put("conin_getconsolemode", console_mode());
    let verdict = match Question::open() {
        Ok(_) => "question_opened".to_owned(),
        Err(ConsoleError::NoTerminal) => "no-terminal".to_owned(),
        Err(ConsoleError::Failed(m)) => format!("failed:{m}"),
    };
    report.put("question", verdict);
    report.flush();
    0
}

enum Outcome {
    Entered,
    Canceled,
    Eof,
    ReadError(String),
}

/// A stand-in for `klav-cli`'s `read_line`: stops at Enter, Ctrl-C, or
/// Ctrl-D on an empty line; counts characters and bytes, and the control
/// characters it drops.
fn read_answer(question: &mut Question) -> (Outcome, usize, usize, usize) {
    let (mut chars, mut bytes, mut ignored) = (0, 0, 0);
    let mut one = zeroize::Zeroizing::new([0u8; 1]);
    let outcome = loop {
        match question.read(&mut one[..]) {
            Ok(0) => break Outcome::Eof,
            Ok(_) => match std::mem::take(&mut one[0]) {
                b'\r' | b'\n' => break Outcome::Entered,
                0x03 => break Outcome::Canceled,
                0x04 if bytes == 0 => break Outcome::Canceled,
                b if b < 0x20 || b == 0x7F => ignored += 1,
                b => {
                    bytes += 1;
                    if b & 0xC0 != 0x80 {
                        chars += 1;
                    }
                }
            },
            Err(e) => break Outcome::ReadError(format!("{e} (os error {})", os_code(&e))),
        }
    };
    (outcome, chars, bytes, ignored)
}

fn run(options: &Options) -> i32 {
    let mut report = Report {
        path: options.result_file.clone(),
        text: String::new(),
    };
    if options.probe {
        return probe(&mut report);
    }
    let mode_before = console_mode();
    let mut question = match Question::open() {
        Ok(q) => q,
        Err(ConsoleError::NoTerminal) => {
            report.put("outcome", "no-terminal");
            report.put("console_window", console_window_present());
            report.flush();
            return 2;
        }
        Err(ConsoleError::Failed(m)) => {
            report.put("outcome", format!("failed: {m}"));
            report.flush();
            return 4;
        }
    };
    std::thread::sleep(options.sleep_before_discard);
    if let Err(e) = question
        .discard_typeahead()
        .and_then(|()| question.write_prompt("Password: "))
    {
        report.put("outcome", format!("failed: {e}"));
        report.flush();
        return 4;
    }
    let mode_during = console_mode();
    let (outcome, chars, bytes, ignored) = read_answer(&mut question);
    // The outcome first: if the console closes, the process may end here.
    let (word, code) = match &outcome {
        Outcome::Entered => ("ok".to_owned(), 0),
        Outcome::Canceled => ("canceled".to_owned(), 3),
        Outcome::Eof => ("eof".to_owned(), 5),
        Outcome::ReadError(m) => (format!("read-error: {m}"), 5),
    };
    report.put("outcome", &word);
    report.put("chars", chars);
    report.put("bytes", bytes);
    report.put("ignored_controls", ignored);
    report.flush();

    let said = match outcome {
        Outcome::Entered => format!("\r\ngot {chars} characters, {bytes} bytes\r\n"),
        Outcome::Canceled => "\r\ncanceled\r\n".to_owned(),
        Outcome::Eof | Outcome::ReadError(_) => "\r\neof or read error\r\n".to_owned(),
    };
    let _ = question.write_prompt(&said);
    report.put("pending_before_drain", pending_events());
    question.drain();
    report.put("pending_after_drain", pending_events());
    drop(question);
    let mode_after = console_mode();
    report.put("mode_before", &mode_before);
    report.put("mode_during", &mode_during);
    report.put("mode_after", &mode_after);
    report.put(
        "restored",
        mode_before == mode_after && !mode_before.starts_with("err"),
    );
    report.flush();
    code
}

/// The helper itself; does nothing unless started by a console test.
#[test]
#[ignore = "a helper: the console tests run it in a child process"]
fn ask() {
    let Some(options) = Options::from_args() else {
        return;
    };
    std::process::exit(run(&options));
}
