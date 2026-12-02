//! Asks for the master password on the Windows console (protection P11,
//! ADR 0054).
//!
//! [`Question`] opens `CONIN$` and `CONOUT$` (never the process's stdin or
//! stdout, so a redirection can neither show the prompt nor feed the
//! answer), turns echo, line editing and Ctrl-C processing off, and yields
//! what is typed as UTF-8 through [`std::io::Read`], one console character
//! at a time, for the same `read_line` the Unix terminal uses. The previous
//! console mode is restored on drop.
//!
//! Ruling R11: the question is asked only when the process has a console
//! *with a window* (`GetConsoleWindow` is not null). The console of a tool
//! that runs `klav` for an agent (Claude Code's, a `CREATE_NO_WINDOW`
//! child) opens `CONIN$` just fine but nobody can type in it, so asking
//! there would wait for ever. ConPTY (Windows Terminal, VS Code), the
//! classic console host and mintty all report a window.
//!
//! Every scratch buffer that holds typed text is a [`Zeroizing`] value.
//! What cannot be wiped from here: the console's input queue and the copies
//! of the keystrokes inside conhost or the terminal.

use std::fmt;
use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_INVALID_HANDLE, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
    FlushConsoleInputBuffer, GetConsoleMode, GetConsoleWindow, ReadConsoleW, SetConsoleMode,
    WriteConsoleW,
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod ask;
#[cfg(test)]
mod conpty_tests;
#[cfg(test)]
mod no_terminal_tests;

/// Input-mode bits that must be off while the password is typed.
const MODE_OFF_BITS: u32 =
    ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT;

/// U+FFFD REPLACEMENT CHARACTER, UTF-8 encoded.
const REPLACEMENT_UTF8: [u8; 3] = [0xEF, 0xBF, 0xBD];

/// Room for what one [`Utf16Decoder::push`] can add (at most 6 bytes: a
/// lone high surrogate turned into U+FFFD and a three-byte character);
/// `read` serves all of it before the next push. The buffer is made with
/// this capacity and never grows, so no reallocation leaves a copy of a
/// character behind.
const PENDING_CAP: usize = 8;

/// Why there is no question, or what failed while asking it.
#[derive(Debug)]
pub enum ConsoleError {
    /// No console this process can ask on (maps to `Unasked::NoTerminal`).
    NoTerminal,
    /// The console exists but could not be set up or used.
    Failed(String),
}

impl fmt::Display for ConsoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsoleError::NoTerminal => f.write_str("no terminal"),
            ConsoleError::Failed(msg) => write!(f, "console error: {msg}"),
        }
    }
}

impl std::error::Error for ConsoleError {}

// ---------------------------------------------------------------------------
// Pure part: UTF-16 to UTF-8
// ---------------------------------------------------------------------------

/// UTF-16 code units to UTF-8 bytes, pairing surrogates across calls; a
/// lone surrogate becomes U+FFFD.
pub struct Utf16Decoder {
    /// A high surrogate waiting for its low half (0 = none; 0 is never a
    /// surrogate).
    high: u16,
}

impl Default for Utf16Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Utf16Decoder {
    pub fn new() -> Self {
        Utf16Decoder { high: 0 }
    }

    /// Feeds one code unit; appends zero or more UTF-8 bytes to `out`.
    pub fn push(&mut self, unit: u16, out: &mut Vec<u8>) {
        if self.high != 0 {
            let high = std::mem::take(&mut self.high);
            if (0xDC00..=0xDFFF).contains(&unit) {
                let scalar =
                    0x1_0000 + ((u32::from(high) - 0xD800) << 10) + (u32::from(unit) - 0xDC00);
                encode_scalar(scalar, out);
                return;
            }
            // The high surrogate never got its pair.
            out.extend_from_slice(&REPLACEMENT_UTF8);
        }
        match unit {
            0xD800..=0xDBFF => self.high = unit,
            0xDC00..=0xDFFF => out.extend_from_slice(&REPLACEMENT_UTF8),
            _ => encode_scalar(u32::from(unit), out),
        }
    }

    /// End of input: a pending high surrogate becomes U+FFFD.
    fn finish(&mut self, out: &mut Vec<u8>) {
        if std::mem::take(&mut self.high) != 0 {
            out.extend_from_slice(&REPLACEMENT_UTF8);
        }
    }
}

impl Drop for Utf16Decoder {
    fn drop(&mut self) {
        self.high.zeroize();
    }
}

fn encode_scalar(scalar: u32, out: &mut Vec<u8>) {
    let ch = char::from_u32(scalar).unwrap_or(char::REPLACEMENT_CHARACTER);
    // Holds a copy of the character: zeroed when dropped.
    let mut tmp = Zeroizing::new([0u8; 4]);
    out.extend_from_slice(ch.encode_utf8(&mut tmp[..]).as_bytes());
}

// ---------------------------------------------------------------------------
// Win32 wrappers
// ---------------------------------------------------------------------------

/// An owned Win32 handle, closed on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful CreateFileW and is closed
        // exactly once, here.
        unsafe { CloseHandle(self.0) };
    }
}

/// `CONIN$` and `CONOUT$`, NUL-terminated UTF-16.
const CONIN: [u16; 7] = utf16_nul(b"CONIN$");
const CONOUT: [u16; 8] = utf16_nul(b"CONOUT$");

/// An ASCII literal as NUL-terminated UTF-16, at compile time.
const fn utf16_nul<const N: usize>(ascii: &[u8]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < ascii.len() {
        out[i] = ascii[i] as u16;
        i += 1;
    }
    out
}

/// Whether this process's console has a window (R11). Null for no console,
/// and for the hidden console of a `CREATE_NO_WINDOW` child or of a tool
/// that runs programs for an agent.
fn console_window_present() -> bool {
    // SAFETY: GetConsoleWindow takes no arguments and only reads the
    // process's console state.
    !unsafe { GetConsoleWindow() }.is_null()
}

/// `CreateFileW` on a console device name (`CONIN$` or `CONOUT$`).
fn open_console_device(name: &[u16]) -> io::Result<OwnedHandle> {
    debug_assert_eq!(name.last(), Some(&0), "NUL-terminated");
    // SAFETY: `name` is NUL-terminated UTF-16 (the CONIN and CONOUT
    // constants); the security attributes and template are null, which the
    // API allows.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(handle))
}

fn get_mode(handle: HANDLE) -> io::Result<u32> {
    let mut mode = 0u32;
    // SAFETY: `mode` is a valid out pointer for the call; `handle` is live.
    let ok = unsafe { GetConsoleMode(handle, &mut mode) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mode)
}

fn set_mode(handle: HANDLE, mode: u32) -> io::Result<()> {
    // SAFETY: `handle` is a live console input handle owned by the caller.
    let ok = unsafe { SetConsoleMode(handle, mode) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn flush_input(handle: HANDLE) -> io::Result<()> {
    // SAFETY: `handle` is a live console input handle owned by the caller.
    let ok = unsafe { FlushConsoleInputBuffer(handle) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_console(handle: HANDLE, units: &[u16]) -> io::Result<()> {
    let mut rest = units;
    while !rest.is_empty() {
        let want = u32::try_from(rest.len()).map_err(|_| io::Error::other("prompt too long"))?;
        let mut written = 0u32;
        // SAFETY: `rest` is valid for `want` u16 reads; `written` is a valid
        // out pointer; the reserved argument must be null.
        let ok = unsafe { WriteConsoleW(handle, rest.as_ptr(), want, &mut written, ptr::null()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            return Err(io::Error::other("WriteConsoleW wrote nothing"));
        }
        let n = usize::try_from(written).map_err(|_| io::Error::other("bad write count"))?;
        rest = rest.get(n..).unwrap_or(&[]);
    }
    Ok(())
}

/// What one `ReadConsoleW` of a single code unit gave.
enum UnitRead {
    Unit(u16),
    /// Zero characters: the end of the input.
    Eof,
}

fn read_console_unit(handle: HANDLE) -> io::Result<UnitRead> {
    let mut unit = Zeroizing::new(0u16);
    let mut read = 0u32;
    // SAFETY: the buffer is one valid, writable u16 (`*unit`) and we ask for
    // 1 unit; `read` is a valid out pointer; no input-control structure.
    let ok = unsafe {
        ReadConsoleW(
            handle,
            ptr::from_mut::<u16>(&mut unit).cast(),
            1,
            &mut read,
            ptr::null(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if read == 0 {
        return Ok(UnitRead::Eof);
    }
    Ok(UnitRead::Unit(*unit))
}

// ---------------------------------------------------------------------------
// Question
// ---------------------------------------------------------------------------

/// An open console for one question: `CONIN$` (read) and `CONOUT$` (write),
/// with the input mode switched to echo off, line input off, processed input
/// off (so Ctrl-C arrives as the character 0x03 and Enter as `\r`) and
/// virtual-terminal input off. The previous mode is restored on drop, also
/// on error and panic paths.
pub struct Question {
    input: OwnedHandle,
    output: OwnedHandle,
    saved_mode: u32,
    decoder: Utf16Decoder,
    /// UTF-8 of the character being served; capacity [`PENDING_CAP`],
    /// never grown.
    pending: Zeroizing<Vec<u8>>,
    pending_pos: usize,
    /// Set once the console reported the end of input; later reads return
    /// `Ok(0)` without blocking.
    eof: bool,
}

impl Question {
    /// Opens the console for a question. [`ConsoleError::NoTerminal`] when
    /// the console has no window (R11), when `CONIN$` or `CONOUT$` does not
    /// open, or when `GetConsoleMode` fails on the input (not a console).
    /// Fails closed: if the no-echo mode cannot be set and read back, it is
    /// [`ConsoleError::Failed`], with the previous mode restored first.
    pub fn open() -> Result<Question, ConsoleError> {
        if !console_window_present() {
            return Err(ConsoleError::NoTerminal);
        }
        let input = open_console_device(&CONIN).map_err(|_| ConsoleError::NoTerminal)?;
        let output = open_console_device(&CONOUT).map_err(|_| ConsoleError::NoTerminal)?;
        let saved_mode = get_mode(input.0).map_err(|_| ConsoleError::NoTerminal)?;

        // The guard exists before the mode changes, so every later error path
        // (and a panic) restores the console through `Drop`.
        let question = Question {
            input,
            output,
            saved_mode,
            decoder: Utf16Decoder::new(),
            pending: Zeroizing::new(Vec::with_capacity(PENDING_CAP)),
            pending_pos: 0,
            eof: false,
        };
        set_mode(question.input.0, saved_mode & !MODE_OFF_BITS)
            .map_err(|e| ConsoleError::Failed(format!("SetConsoleMode(no echo): {e}")))?;
        let now = get_mode(question.input.0)
            .map_err(|e| ConsoleError::Failed(format!("GetConsoleMode(verify): {e}")))?;
        if now & MODE_OFF_BITS != 0 {
            return Err(ConsoleError::Failed(format!(
                "the console kept echo, line or processed input on (mode {now:#x}); \
                 refusing to ask"
            )));
        }
        Ok(question)
    }

    /// Throws away keystrokes typed before the question: type-ahead is
    /// never taken as the answer.
    pub fn discard_typeahead(&mut self) -> Result<(), ConsoleError> {
        flush_input(self.input.0)
            .map_err(|e| ConsoleError::Failed(format!("FlushConsoleInputBuffer: {e}")))
    }

    /// Writes `text` on `CONOUT$`.
    pub fn write_prompt(&mut self, text: &str) -> Result<(), ConsoleError> {
        let units: Vec<u16> = text.encode_utf16().collect();
        write_console(self.output.0, &units)
            .map_err(|e| ConsoleError::Failed(format!("WriteConsoleW: {e}")))
    }

    /// After the answer, while echo is still off: throws away whatever is
    /// still queued (the rest of a pasted multi-line text), like the Unix
    /// `drain`. Text the terminal has not handed to the console yet cannot
    /// be reached from here. Best effort: errors are ignored.
    pub fn drain(&mut self) {
        let _ = flush_input(self.input.0);
    }

    /// Serves bytes of `pending` into `buf`; zeroes `pending` once all of
    /// it was served.
    fn serve(&mut self, buf: &mut [u8]) -> usize {
        let avail = self.pending.get(self.pending_pos..).unwrap_or(&[]);
        let n = avail.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), avail.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.pending_pos += n;
        if self.pending_pos >= self.pending.len() {
            // Zeroes the whole allocation and keeps it (no reallocation).
            self.pending.zeroize();
            self.pending_pos = 0;
        }
        n
    }
}

impl Drop for Question {
    fn drop(&mut self) {
        // Nothing useful can be done if restoring fails inside Drop.
        let _ = set_mode(self.input.0, self.saved_mode);
        // `pending` and `decoder` zero themselves; the handles close after.
    }
}

/// The UTF-8 bytes of what is typed, one console character at a time.
/// `Ok(0)` is the end of input (`ReadConsoleW` returned no characters, or
/// the console is gone: `ERROR_BROKEN_PIPE`, `ERROR_INVALID_HANDLE`); the
/// caller treats it as "canceled". With line input off, Ctrl-Z is the
/// character 0x1A, not the end of input.
impl io::Read for Question {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pending_pos < self.pending.len() {
                return Ok(self.serve(buf));
            }
            if self.eof {
                return Ok(0);
            }
            match read_console_unit(self.input.0) {
                Ok(UnitRead::Unit(unit)) => self.decoder.push(unit, &mut self.pending),
                Ok(UnitRead::Eof) => {
                    self.eof = true;
                    self.decoder.finish(&mut self.pending);
                }
                Err(e) => {
                    let code = e.raw_os_error().and_then(|c| u32::try_from(c).ok());
                    if code == Some(ERROR_BROKEN_PIPE) || code == Some(ERROR_INVALID_HANDLE) {
                        self.eof = true;
                        self.decoder.finish(&mut self.pending);
                    } else {
                        return Err(e);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(units: &[u16]) -> Vec<u8> {
        let mut d = Utf16Decoder::new();
        let mut out = Vec::new();
        for &u in units {
            d.push(u, &mut out);
        }
        d.finish(&mut out);
        out
    }

    #[test]
    fn ascii_cr_and_nul() {
        assert_eq!(
            decode(&[u16::from(b'a'), 0x0D, 0x00]),
            vec![b'a', 0x0D, 0x00]
        );
    }

    #[test]
    fn n_tilde_is_two_bytes() {
        assert_eq!(decode(&[0x00F1]), vec![0xC3, 0xB1]);
    }

    #[test]
    fn euro_is_three_bytes() {
        assert_eq!(decode(&[0x20AC]), vec![0xE2, 0x82, 0xAC]);
    }

    #[test]
    fn emoji_surrogate_pair_is_four_bytes() {
        // U+1F600 = D83D DE00
        assert_eq!(decode(&[0xD83D, 0xDE00]), vec![0xF0, 0x9F, 0x98, 0x80]);
    }

    #[test]
    fn pair_split_across_push_calls() {
        let mut d = Utf16Decoder::new();
        let mut out = Vec::new();
        d.push(0xD83D, &mut out);
        assert!(out.is_empty(), "a high surrogate is held back");
        d.push(0xDE00, &mut out);
        assert_eq!(out, vec![0xF0, 0x9F, 0x98, 0x80]);
    }

    #[test]
    fn lone_high_surrogate_then_ascii() {
        assert_eq!(
            decode(&[0xD83D, u16::from(b'x')]),
            vec![0xEF, 0xBF, 0xBD, b'x']
        );
    }

    #[test]
    fn lone_high_then_high_then_low() {
        // D83D (lone), then D83D DE00 (a valid pair).
        assert_eq!(
            decode(&[0xD83D, 0xD83D, 0xDE00]),
            vec![0xEF, 0xBF, 0xBD, 0xF0, 0x9F, 0x98, 0x80]
        );
    }

    #[test]
    fn lone_low_surrogate() {
        assert_eq!(decode(&[0xDE00]), vec![0xEF, 0xBF, 0xBD]);
        assert_eq!(
            decode(&[u16::from(b'a'), 0xDE00, u16::from(b'b')]),
            vec![b'a', 0xEF, 0xBF, 0xBD, b'b']
        );
    }

    #[test]
    fn trailing_high_surrogate_flushed_by_finish() {
        assert_eq!(
            decode(&[u16::from(b'a'), 0xD83D]),
            vec![b'a', 0xEF, 0xBF, 0xBD]
        );
    }

    #[test]
    fn nandu_is_seven_bytes() {
        let units: Vec<u16> = "ñandú".encode_utf16().collect();
        assert_eq!(decode(&units), "ñandú".as_bytes());
        assert_eq!("ñandú".len(), 7);
    }

    #[test]
    fn decoder_matches_std_for_all_scalars_and_pairs() {
        // Every BMP scalar and a sample of supplementary ones, against std.
        for cp in (0u32..=0xFFFF).chain((0x1_0000u32..=0x10_FFFF).step_by(97)) {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let mut units = [0u16; 2];
            let encoded = ch.encode_utf16(&mut units);
            let mut want = [0u8; 4];
            let want = ch.encode_utf8(&mut want).as_bytes().to_vec();
            assert_eq!(decode(encoded), want, "scalar {cp:#x}");
        }
    }

    /// The pending buffer never reallocates. `read` serves all of it before
    /// the next push, so the worst case is one push: a lone high surrogate
    /// turned into U+FFFD plus a three-byte character (6 bytes), within
    /// [`PENDING_CAP`]. Zeroing keeps the allocation.
    #[test]
    fn the_pending_buffer_never_grows() {
        let mut pending = Zeroizing::new(Vec::with_capacity(PENDING_CAP));
        let (base, cap) = (pending.as_ptr(), pending.capacity());
        let mut d = Utf16Decoder::new();
        d.push(0xD83D, &mut pending);
        assert!(pending.is_empty(), "a high surrogate is held back");
        d.push(0x20AC, &mut pending);
        assert_eq!(pending.as_slice(), &[0xEF, 0xBF, 0xBD, 0xE2, 0x82, 0xAC]);
        assert_eq!((pending.as_ptr(), pending.capacity()), (base, cap));
        pending.zeroize();
        assert!(pending.is_empty());
        assert_eq!((pending.as_ptr(), pending.capacity()), (base, cap));
        d.push(0xD83D, &mut pending);
        d.push(0xDE00, &mut pending);
        assert_eq!(pending.len(), 4, "an emoji");
        assert_eq!((pending.as_ptr(), pending.capacity()), (base, cap));
    }

    #[test]
    fn decoder_state_survives_only_until_finish() {
        let mut d = Utf16Decoder::new();
        let mut out = Vec::new();
        d.push(0xD83D, &mut out);
        d.finish(&mut out);
        assert_eq!(out, vec![0xEF, 0xBF, 0xBD]);
        d.push(0xDE00, &mut out); // Now a lone low surrogate.
        assert_eq!(out.len(), 6);
    }
}
