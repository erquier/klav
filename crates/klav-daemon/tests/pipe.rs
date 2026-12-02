//! `klavd` over its named pipe on Windows, without a server: it answers, one
//! per home, a fake server gets nothing, an anonymous client gets no answer,
//! and it stops when its home goes (ADR 0054). The folders have an `ñ` and
//! spaces in their names, as Windows user folders do.

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use klav_client::Home;
use klav_daemon::client::{DaemonClient, set_expected_server};
use klav_daemon::protocol::{DaemonStatus, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;

/// `SECURITY_SQOS_PRESENT` with the impersonation level `SECURITY_ANONYMOUS`
/// (0): the client lets the server learn nothing about who it is.
const ANONYMOUS_QOS: u32 = 0x0010_0000;
/// `ERROR_PIPE_BUSY`.
const PIPE_BUSY: i32 = 231;

fn klavd_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_klavd"))
}

/// Says where the server must be (R13): the binary cargo built for this test.
fn expect_klavd() {
    set_expected_server(klavd_path());
}

/// A temporary folder whose name has a `ñ` and spaces.
fn temp_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("klav ñandú ")
        .tempdir()
        .expect("temp dir")
}

/// A running `klavd`, ended by its exact `Child` when the test is over, also
/// if the test fails.
struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    fn start(home_dir: &Path) -> Daemon {
        static COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let log = home_dir.with_extension(format!("{n}.log"));
        let stderr = std::fs::File::create(&log).expect("klavd log");
        let child = Command::new(klavd_path())
            .env("KLAV_HOME", home_dir)
            .args(["--idle-lock", "5m"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .expect("spawn klavd");
        Daemon { child, log }
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Waits for the exit, up to `within`; kills it and panics if it stays.
    fn wait_exit(&mut self, within: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return status;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let log = self.log();
        let _ = self.child.kill();
        let _ = self.child.wait();
        panic!("klavd did not stop within {within:?}; its log:\n{log}");
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Connects once `klavd` listens, up to 10 s; panics with its log if it
/// exits first.
async fn connect(daemon: &mut Daemon, home: &Home) -> DaemonClient {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(client) = DaemonClient::connect(home).await {
            return client;
        }
        if let Some(status) = daemon.child.try_wait().expect("try_wait") {
            panic!("klavd exited ({status}); its log:\n{}", daemon.log());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("klavd did not start; its log:\n{}", daemon.log());
}

async fn status(client: &mut DaemonClient) -> DaemonStatus {
    let (status, _): (DaemonStatus, _) = client.call(Request::Status).await.expect("status");
    status
}

/// Opens the pipe with `qos` flags, retrying while every instance is busy.
async fn open_raw(
    name: &str,
    qos: u32,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match ClientOptions::new().security_qos_flags(qos).open(name) {
            Err(e) if e.raw_os_error() == Some(PIPE_BUSY) && Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => return other,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn klavd_starts_and_answers_a_status_request_over_the_pipe() {
    expect_klavd();
    let dir = temp_dir();
    let home_dir = dir.path().join("hogar ñ");
    let home = Home::at(home_dir.clone());
    home.ensure().expect("home");
    let mut daemon = Daemon::start(&home_dir);

    let mut client = connect(&mut daemon, &home).await;
    let answer = status(&mut client).await;
    assert!(!answer.logged_in);
    assert!(!answer.unlocked);
    assert_eq!(answer.protocol, 1);
    assert_eq!(answer.idle_lock_secs, 300);
    assert_eq!(answer.pid, daemon.id());

    // A request over a second connection, then an orderly stop.
    let mut second = DaemonClient::connect(&home).await.expect("second client");
    assert_eq!(status(&mut second).await.pid, daemon.id());
    let _: (serde_json::Value, _) = client.call(Request::Shutdown).await.expect("shutdown");
    assert!(daemon.wait_exit(Duration::from_secs(10)).success());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_klavd_for_the_same_home_refuses_to_start() {
    expect_klavd();
    let dir = temp_dir();
    let home_dir = dir.path().join("hogar ñ");
    let home = Home::at(home_dir.clone());
    home.ensure().expect("home");
    let mut first = Daemon::start(&home_dir);
    let mut client = connect(&mut first, &home).await;

    let mut second = Daemon::start(&home_dir);
    let status_code = second.wait_exit(Duration::from_secs(5));
    assert!(!status_code.success(), "the second klavd started");
    let log = second.log();
    assert!(log.contains("already running"), "{log}");

    // The first one is untouched.
    assert_eq!(status(&mut client).await.pid, first.id());
}

#[tokio::test(flavor = "multi_thread")]
async fn two_homes_get_two_pipes() {
    expect_klavd();
    let dir = temp_dir();
    let (dir_a, dir_b) = (dir.path().join("casa a"), dir.path().join("casa ñ b"));
    let (home_a, home_b) = (Home::at(dir_a.clone()), Home::at(dir_b.clone()));
    home_a.ensure().expect("home a");
    home_b.ensure().expect("home b");
    assert_ne!(home_a.socket_path(), home_b.socket_path());
    let mut a = Daemon::start(&dir_a);
    let mut b = Daemon::start(&dir_b);

    let mut client_a = connect(&mut a, &home_a).await;
    let mut client_b = connect(&mut b, &home_b).await;
    assert_eq!(status(&mut client_a).await.pid, a.id());
    assert_eq!(status(&mut client_b).await.pid, b.id());
    assert_ne!(a.id(), b.id());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_connects_to_a_fake_server_sends_nothing() {
    expect_klavd();
    let dir = temp_dir();
    let home_dir = dir.path().join("hogar ñ");
    let home = Home::at(home_dir);
    home.ensure().expect("home");
    // This test, not `klavd`, listens on the home's pipe: the same user, the
    // right name, the wrong program.
    let name = home.pipe_name().expect("pipe name");
    let mut fake = klav_touchid::windows::pipe::PipeServer::bind(&name).expect("fake server");
    let spy = tokio::spawn(async move {
        let mut conn = fake.accept().await.expect("accept");
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_millis(1500), conn.read(&mut byte)).await
    });

    // The client refuses the server before it writes a request (R7).
    assert!(DaemonClient::connect(&home).await.is_none());

    match spy.await.expect("spy task") {
        Err(_elapsed) => {}
        Ok(Ok(0) | Err(_)) => {}
        Ok(Ok(n)) => panic!("the fake server received {n} byte(s)"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_anonymous_client_gets_no_answer() {
    expect_klavd();
    let dir = temp_dir();
    let home_dir = dir.path().join("hogar ñ");
    let home = Home::at(home_dir.clone());
    home.ensure().expect("home");
    let mut daemon = Daemon::start(&home_dir);
    // Wait until it listens.
    drop(connect(&mut daemon, &home).await);

    // Anonymous: `klavd` cannot learn who it is, so it closes the connection
    // (it fails closed) instead of answering.
    let name = home.pipe_name().expect("pipe name");
    let mut raw = open_raw(&name, ANONYMOUS_QOS).await.expect("open");
    let sent = raw
        .write_all(b"{\"v\":1,\"id\":1,\"request\":{\"op\":\"status\"}}\n")
        .await;
    let mut buf = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(5), raw.read(&mut buf))
        .await
        .expect("klavd closes the connection, it does not leave it open");
    let answered = matches!(read, Ok(n) if n > 0);
    assert!(
        !answered,
        "an anonymous client was answered: {}",
        String::from_utf8_lossy(&buf)
    );
    drop(sent);

    // And it keeps serving everyone else.
    let mut client = DaemonClient::connect(&home).await.expect("client");
    assert_eq!(status(&mut client).await.pid, daemon.id());
}

#[tokio::test(flavor = "multi_thread")]
async fn klavd_stops_when_the_home_is_removed() {
    expect_klavd();
    let dir = temp_dir();
    let home_dir = dir.path().join("hogar ñ");
    let home = Home::at(home_dir.clone());
    home.ensure().expect("home");
    let mut daemon = Daemon::start(&home_dir);
    drop(connect(&mut daemon, &home).await);

    // `klavd.lock` is held open by `klavd` and the pipe is not in the folder:
    // Windows lets the files go only if `klavd` opened them to share
    // deletion, so the removal is retried until it works.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut removed = std::fs::remove_dir_all(&home_dir);
    while removed.is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        removed = std::fs::remove_dir_all(&home_dir);
    }
    removed.expect("remove the home");
    assert!(
        daemon.wait_exit(Duration::from_secs(6)).success(),
        "{}",
        daemon.log()
    );
}

/// `PROCESS_VM_READ`: what reading (or dumping) a process's memory needs.
const PROCESS_VM_READ: u32 = 0x0010;
/// `PROCESS_QUERY_LIMITED_INFORMATION`: what Task Manager needs to list it.
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
/// `ERROR_ACCESS_DENIED`.
const ACCESS_DENIED: i32 = 5;

#[tokio::test(flavor = "multi_thread")]
async fn klavd_restricts_its_own_process() {
    expect_klavd();
    let dir = temp_dir();
    let home_dir = dir.path().join("hogar ñ");
    let home = Home::at(home_dir.clone());
    home.ensure().expect("home");
    let mut daemon = Daemon::start(&home_dir);
    // It answers, so `main` went past the protection (P6).
    let mut client = connect(&mut daemon, &home).await;
    assert_eq!(status(&mut client).await.pid, daemon.id());

    // Probe as a plain user: an elevated runner holds SeDebugPrivilege, which
    // bypasses any DACL (administrators are outside the model, ADR 0054).
    klav_touchid::windows::protect::drop_debug_privilege().expect("drop SeDebugPrivilege");
    // This test runs as the same user as `klavd`, and still cannot read its
    // memory; it can still see it.
    let read = klav_touchid::windows::protect::probe_open(daemon.id(), PROCESS_VM_READ);
    assert_eq!(
        read.expect_err("the same user opened klavd to read its memory")
            .raw_os_error(),
        Some(ACCESS_DENIED)
    );
    klav_touchid::windows::protect::probe_open(daemon.id(), PROCESS_QUERY_LIMITED_INFORMATION)
        .expect("klavd stays visible to its user");
}

/// `--help` and `--version` run after the protection in `main` and still
/// print: nothing in them spawns a process or needs a default-security object.
#[test]
fn klavd_help_and_version_work_with_the_restriction() {
    for flag in ["--help", "--version"] {
        let out = Command::new(klavd_path())
            .arg(flag)
            .stdin(Stdio::null())
            .output()
            .expect("run klavd");
        assert!(
            out.status.success(),
            "klavd {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.stdout.is_empty(), "klavd {flag} printed nothing");
    }
}
