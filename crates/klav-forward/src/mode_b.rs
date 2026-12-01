//! Mode (b): `HTTPS_PROXY` at `127.0.0.1:8791` for the tools that need it
//! (ADR 0052 §1, §1.1, §3; layer 6).
//!
//! - **The certificates.** After the claim, [`certificates`] has `klav-core`
//!   issue the sandbox's ephemeral CA and its one leaf for the hosts the
//!   proxy named ([`Hosts`]). The CA key is wiped inside `klav-core` before
//!   it returns, so before any tool runs; the leaf's key stays in this
//!   process as a [`TlsSigner`], which signs only a server's TLS 1.3
//!   `CertificateVerify`.
//! - **The files** ([`write_files`]), none secret, under the state
//!   directory: `mode-b/ca.pem` (`NODE_EXTRA_CA_CERTS`), `mode-b/bundle.pem`
//!   (the system roots, then `ca.pem`: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
//!   `CURL_CA_BUNDLE`), `mode-b/state.json`, and a shim in `bin/` for each
//!   profile named in [`SHIMS`]. Never the system trust store (T285).
//! - **The listener** ([`serve`]) reads one `CONNECT host:port` head, at most
//!   [`MAX_CONNECT_HEAD`] within [`CONNECT_HEAD_WAIT`], and answers anything
//!   else `405 klav_not_allowed`. Then:
//!   - **a host the proxy named:** a channel connection of its own, taken
//!     from the same turns as mode (a)'s calls, carries the same `CONNECT`.
//!     A refusal goes to the tool as the proxy wrote it. On the proxy's
//!     `200`, the forwarder terminates the tool's TLS (TLS 1.3, ALPN
//!     `http/1.1`, the leaf), refuses an SNI that is not the `CONNECT` host
//!     with an `unrecognized_name` alert (T286), and relays the decrypted
//!     bytes without parsing them: the proxy's `hyper` is the only parser.
//!   - **any other host:** passed through untouched over a direct TCP
//!     connection from the sandbox, never decrypted.
//! - **`klav-forward run` and the shims** set the variables ([`run_env`]);
//!   nothing exports `HTTPS_PROXY` shell-wide.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use klav_core::crypto::sandbox_ca::{self, MAX_VALIDITY_SECS};
use klav_core::policy::TunnelHost;
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::forward::{self, Proxy, Refusal, RelayLimits};
use crate::http;

/// Mode (b)'s local port by default (ADR 0052 §1).
pub const DEFAULT_PORT: u16 = 8791;
/// The longest `CONNECT` head read from a tool.
pub const MAX_CONNECT_HEAD: usize = 8 * 1024;
/// How long a tool has to send its `CONNECT` head.
pub const CONNECT_HEAD_WAIT: Duration = Duration::from_secs(20);
/// How long a tool has for its whole TLS handshake after the `200`: it
/// holds one of the channel turns mode (a) shares meanwhile.
pub const HANDSHAKE_WAIT: Duration = Duration::from_secs(20);
/// Passed-through connections at once (hosts that are not Klav's).
pub const MAX_PASSING: usize = 64;
/// How long a passed-through connection may pass no byte either way.
pub const PASS_IDLE: Duration = Duration::from_secs(15 * 60);
/// The longest refusal of the proxy relayed to a tool.
const MAX_REFUSAL: usize = 64 * 1024;

/// Mode (b)'s directory, in the state directory.
pub const DIR: &str = "mode-b";
/// The CA's certificate, in [`DIR`].
pub const CA_FILE: &str = "ca.pem";
/// The system roots followed by the CA, in [`DIR`].
pub const BUNDLE_FILE: &str = "bundle.pem";
/// Mode (b)'s own state (`v: 1`), in [`DIR`]: `state.json` stays as it is.
pub const STATE_FILE: &str = "state.json";
/// What the listener saw (counts, the last refusal), in [`DIR`].
pub const SEEN_FILE: &str = "seen.json";
/// The shims' directory, in the state directory.
pub const BIN_DIR: &str = "bin";
/// The only [`ModeBState`] format this version reads and writes.
pub const STATE_VERSION: u32 = 1;

/// The profiles that get a shim, by name, and the command it wraps (draft
/// ADR 0043 §1, adopted by ADR 0052 §1): a convention on the name the
/// presets give a profile. Any other command runs with `klav-forward run`.
pub const SHIMS: &[(&str, &str)] = &[("northflank", "northflank")];

/// Where a system's CA bundle usually is (Debian and Ubuntu, Fedora and
/// RHEL, openSUSE, Alpine and macOS), after `SSL_CERT_FILE` at `up`.
const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The hosts mode (b) opens, as the proxy named them in the claim: each
/// upstream on its own port, and each tunnel host (a single-label
/// wildcard among them) on 443.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hosts {
    /// Exact hosts and their ports.
    exact: BTreeSet<(String, u16)>,
    /// Single-label wildcards, on 443.
    wildcards: Vec<TunnelHost>,
    /// What the certificate names: each host once, ports aside.
    names: Vec<TunnelHost>,
    /// The list as the proxy wrote it (what is accepted of it).
    listed: Vec<String>,
}

impl Hosts {
    /// Reads the proxy's list. An entry that is not a host name (an IP
    /// literal, say) is left out and returned apart: the proxy refuses a
    /// `CONNECT` to it anyway, so it simply passes through.
    pub fn parse(list: &[String]) -> (Self, Vec<String>) {
        let mut hosts = Self {
            exact: BTreeSet::new(),
            wildcards: Vec::new(),
            names: Vec::new(),
            listed: Vec::new(),
        };
        let mut left_out = Vec::new();
        for entry in list {
            let (name, port) = match entry.rsplit_once(':') {
                Some((name, port)) => match port.parse::<u16>() {
                    Ok(port) if port != 0 => (name, port),
                    _ => {
                        left_out.push(entry.clone());
                        continue;
                    }
                },
                None => (entry.as_str(), 443),
            };
            let Ok(host) = TunnelHost::parse(name) else {
                left_out.push(entry.clone());
                continue;
            };
            let wildcard = name.starts_with("*.");
            if wildcard && port != 443 {
                left_out.push(entry.clone());
                continue;
            }
            if wildcard {
                hosts.wildcards.push(host.clone());
            } else {
                hosts.exact.insert((host.base().to_owned(), port));
            }
            if !hosts.names.contains(&host) {
                hosts.names.push(host);
            }
            hosts.listed.push(entry.clone());
        }
        (hosts, left_out)
    }

    /// Whether there is nothing to open.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The accepted entries, as the proxy wrote them.
    pub fn listed(&self) -> &[String] {
        &self.listed
    }

    /// Whether a `CONNECT host:port` goes to the proxy (else it passes
    /// through). `host` is compared in lower case, as the proxy does.
    pub fn intercepts(&self, host: &str, port: u16) -> bool {
        let host = host.to_ascii_lowercase();
        self.exact.contains(&(host.clone(), port))
            || (port == 443 && self.wildcards.iter().any(|w| w.matches(&host)))
    }

    /// The entries of `list` this certificate does not cover: hosts the
    /// proxy names now that it did not at the claim.
    pub fn missing_from(&self, list: &[String]) -> Vec<String> {
        list.iter()
            .filter(|h| !self.listed.contains(h))
            .cloned()
            .collect()
    }
}

/// What mode (b) serves: the hosts, the leaf's TLS configuration, and what
/// it saw.
pub struct ModeB {
    hosts: Hosts,
    tls: Arc<ServerConfig>,
    seen: Arc<Seen>,
}

impl ModeB {
    /// The hosts it opens.
    pub fn hosts(&self) -> &Hosts {
        &self.hosts
    }

    /// What it saw.
    pub fn seen(&self) -> &Arc<Seen> {
        &self.seen
    }
}

/// The certificates of a sandbox's mode (b), issued by `klav-core` for
/// `hosts`, valid until the sandbox's `expires_at` (Unix ms) and never
/// longer than [`MAX_VALIDITY_SECS`]. Returns the CA's PEM, for the files,
/// and what [`serve`] needs; the CA's key is already wiped.
pub fn certificates(hosts: Hosts, expires_at_ms: i64) -> Result<(String, ModeB), String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970".to_owned())?
        .as_secs();
    let ends = u64::try_from(expires_at_ms / 1000)
        .unwrap_or(0)
        .min(now.saturating_add(MAX_VALIDITY_SECS));
    let issued = sandbox_ca::issue(&hosts.names, now, ends)
        .map_err(|e| format!("could not issue the sandbox's certificates: {e}"))?;
    let ca_pem = issued.ca_pem();
    let leaf = CertificateDer::from(issued.leaf_der().to_vec());
    let key = crate::channel::certified_chain(vec![leaf], issued.into_leaf_signer())
        .map_err(|e| format!("mode (b) TLS: {e}"))?;
    Ok((
        ca_pem,
        ModeB {
            hosts,
            tls: server_config(key).map_err(|e| format!("mode (b) TLS: {e}"))?,
            seen: Arc::new(Seen::default()),
        },
    ))
}

/// The tools' side: TLS 1.3 only, ALPN `http/1.1` only (an HTTP/2-only
/// client fails closed, risk 120), no client certificate, no resumption.
fn server_config(key: Arc<CertifiedKey>) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(crate::channel::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Leaf(key)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// The leaf, for every connection whose SNI [`accept_tls`] already checked.
struct Leaf(Arc<CertifiedKey>);

impl std::fmt::Debug for Leaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Leaf(Ed25519)")
    }
}

impl ResolvesServerCert for Leaf {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// What the listener saw, for `klav-forward status` (ADR 0052 §2, risk
/// 120): never a byte of a request, only hosts and Klav's codes.
#[derive(Debug, Default)]
pub struct Seen {
    inner: Mutex<SeenFile>,
}

/// [`SEEN_FILE`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenFile {
    /// Connections opened through the proxy.
    pub intercepted: u64,
    /// Connections passed through untouched.
    pub passed: u64,
    /// `CONNECT`s the proxy refused.
    pub refused: u64,
    /// The last of them: the host and the proxy's code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refusal: Option<SeenRefusal>,
    /// Tools' TLS handshakes that failed (an SNI that was not the host, a
    /// client that does not trust the sandbox's CA, HTTP/2 only…).
    pub tls_failed: u64,
    /// The host of the last of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tls_failure: Option<String>,
    /// The last hosts passed through (most recent first, at most 8): a
    /// tunnel host that moved shows here (ADR 0052 §2).
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub passed_hosts: VecDeque<String>,
}

/// A refused `CONNECT`, as [`SeenFile`] keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenRefusal {
    /// `host:port`.
    pub host: String,
    /// The proxy's HTTP status.
    pub status: u16,
    /// Its `klav-error`, if any.
    pub error: String,
}

/// How many passed-through hosts [`SeenFile`] keeps.
const PASSED_HOSTS: usize = 8;

impl Seen {
    fn update(&self, f: impl FnOnce(&mut SeenFile)) {
        f(&mut self.inner.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// A copy of what it saw.
    pub fn snapshot(&self) -> SeenFile {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn passed(&self, target: &str) {
        self.update(|s| {
            s.passed += 1;
            s.passed_hosts.retain(|h| h != target);
            s.passed_hosts.push_front(target.to_owned());
            s.passed_hosts.truncate(PASSED_HOSTS);
        });
    }
}

/// Writes [`SEEN_FILE`] every `every` while it changed, until dropped.
pub async fn keep_seen(state_dir: PathBuf, seen: Arc<Seen>, every: Duration) {
    let mut written = None;
    loop {
        tokio::time::sleep(every).await;
        let now = seen.snapshot();
        if written.as_ref() != Some(&now) {
            let path = state_dir.join(DIR).join(SEEN_FILE);
            if crate::setup::write_private(&path, &serde_json::to_vec_pretty(&now).expect("json"))
                .is_ok()
            {
                written = Some(now);
            }
        }
    }
}

/// Reads [`SEEN_FILE`], if any.
pub fn load_seen(state_dir: &Path) -> Option<SeenFile> {
    let bytes = std::fs::read(state_dir.join(DIR).join(SEEN_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// One `CONNECT` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The host as sent, brackets removed from an IPv6 literal.
    pub host: String,
    /// The port.
    pub port: u16,
    /// `host:port` as sent.
    pub authority: String,
}

/// Why a tool's first request is not served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    /// Not a `CONNECT`: `405 klav_not_allowed`.
    NotConnect,
    /// A `CONNECT` whose target is not `host:port`: `400 klav_bad_request`.
    Malformed,
}

/// Reads a `CONNECT` head's target. Headers are not looked at: the proxy
/// gets a `CONNECT` of the forwarder's own.
pub fn parse_connect(head: &[u8]) -> Result<Target, HeadError> {
    let end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let line = std::str::from_utf8(&head[..end])
        .map_err(|_| HeadError::Malformed)?
        .trim_end_matches('\r');
    let mut parts = line.split(' ');
    let (Some(method), Some(authority), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(if line.starts_with("CONNECT ") {
            HeadError::Malformed
        } else {
            HeadError::NotConnect
        });
    };
    if method != "CONNECT" {
        return Err(HeadError::NotConnect);
    }
    if !(version == "HTTP/1.1" || version == "HTTP/1.0") {
        return Err(HeadError::Malformed);
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or(HeadError::Malformed)?;
        (host, port)
    } else {
        authority.rsplit_once(':').ok_or(HeadError::Malformed)?
    };
    let port: u16 = port.parse().map_err(|_| HeadError::Malformed)?;
    let printable =
        |c: char| c.is_ascii_graphic() && !matches!(c, '/' | '@' | '?' | '#' | '[' | ']');
    if host.is_empty() || port == 0 || !host.chars().all(printable) {
        return Err(HeadError::Malformed);
    }
    Ok(Target {
        host: host.to_owned(),
        port,
        authority: authority.to_owned(),
    })
}

/// Serves mode (b) on `listener` (ADR 0052 §1.1), taking its turns for
/// channel connections from `calls`, which mode (a)'s relay shares.
pub async fn serve(
    listener: TcpListener,
    proxy: Arc<Proxy>,
    mode: Arc<ModeB>,
    calls: Arc<Semaphore>,
    limits: RelayLimits,
) {
    let waiting = Arc::new(Semaphore::new(limits.max_waiting));
    let passing = Arc::new(Semaphore::new(MAX_PASSING));
    loop {
        let Ok((local, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(waits) = Arc::clone(&waiting).try_acquire_owned() else {
            let _ = local.try_write(&forward::busy_answer());
            continue;
        };
        let (proxy, mode, calls, passing) = (
            Arc::clone(&proxy),
            Arc::clone(&mode),
            Arc::clone(&calls),
            Arc::clone(&passing),
        );
        tokio::spawn(async move {
            connection(local, waits, &proxy, &mode, calls, passing, limits).await;
        });
    }
}

/// One tool's connection, from its `CONNECT` head to its end.
async fn connection(
    mut local: TcpStream,
    waits: tokio::sync::OwnedSemaphorePermit,
    proxy: &Proxy,
    mode: &ModeB,
    calls: Arc<Semaphore>,
    passing: Arc<Semaphore>,
    limits: RelayLimits,
) {
    let _ = local.set_nodelay(true);
    let Some((head, early)) = read_connect_head(&mut local).await else {
        let _ = local.shutdown().await;
        return;
    };
    let target = match parse_connect(&head) {
        Ok(t) => t,
        Err(e) => {
            forward::answer_and_close(local, &head_refusal(e)).await;
            return;
        }
    };
    if mode.hosts.intercepts(&target.host, target.port) {
        let turn = tokio::time::timeout(limits.turn_wait, calls.acquire_owned()).await;
        drop(waits);
        let Ok(Ok(turn)) = turn else {
            forward::answer_and_close(local, &forward::busy_answer()).await;
            return;
        };
        intercept(local, early, &target, proxy, mode, turn, limits.idle).await;
    } else {
        drop(waits);
        let Ok(permit) = passing.try_acquire_owned() else {
            forward::answer_and_close(local, &forward::busy_answer()).await;
            return;
        };
        pass_through(local, early, &target, mode).await;
        drop(permit);
    }
}

/// Reads one request head (to its blank line, within [`MAX_CONNECT_HEAD`]
/// and [`CONNECT_HEAD_WAIT`]): the head, and any bytes the tool already
/// sent after it (its `ClientHello`, if it did not wait for the `200`),
/// which are never lost.
async fn read_connect_head(local: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let read = async {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 2048];
        loop {
            let n = local.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let early = buf.split_off(end + 4);
                return Some((buf, early));
            }
            if buf.len() > MAX_CONNECT_HEAD {
                return None;
            }
        }
    };
    tokio::time::timeout(CONNECT_HEAD_WAIT, read)
        .await
        .ok()
        .flatten()
}

/// The forwarder's answer to a head it does not serve.
fn head_refusal(e: HeadError) -> Vec<u8> {
    let (status, reason, error, message, next) = match e {
        HeadError::NotConnect => (
            405,
            "Method Not Allowed",
            "klav_not_allowed",
            "This port is klav-forward's HTTPS_PROXY (mode (b)): it takes only CONNECT host:port.",
            "Use it as HTTPS_PROXY through `klav-forward run -- CMD` or a shim in ~/.klav-forward/bin. Plain calls go to KLAV_FORWARD_<PROFILE>_URL (mode (a)).",
        ),
        HeadError::Malformed => (
            400,
            "Bad Request",
            "klav_bad_request",
            "klav-forward could not read this CONNECT: its target must be host:port.",
            "Check the tool's proxy settings; do not retry in a loop.",
        ),
    };
    let refusal = Refusal {
        status,
        error: error.into(),
        message: message.into(),
        next: Some(next.into()),
    };
    http::error_answer(
        status,
        reason,
        error,
        &serde_json::to_value(&refusal).expect("json"),
    )
}

/// A host the proxy named: its `CONNECT` on a channel connection, then the
/// tool's TLS terminated here and its bytes relayed.
async fn intercept(
    mut local: TcpStream,
    early: Vec<u8>,
    target: &Target,
    proxy: &Proxy,
    mode: &ModeB,
    turn: tokio::sync::OwnedSemaphorePermit,
    idle: Duration,
) {
    let host = target.host.to_ascii_lowercase();
    let authority = format!("{host}:{}", target.port);
    let Ok(mut remote) = proxy.connect().await else {
        drop(turn);
        forward::answer_and_close(local, &unreachable_answer()).await;
        return;
    };
    let sent = async {
        remote
            .write_all(
                format!("CONNECT {authority} HTTP/1.1\r\nhost: {authority}\r\n\r\n").as_bytes(),
            )
            .await?;
        remote.flush().await
    };
    if sent.await.is_err() {
        drop(turn);
        forward::answer_and_close(local, &unreachable_answer()).await;
        return;
    }
    let answer = tokio::time::timeout(forward::CLAIM_TIMEOUT, proxy_answer(&mut remote)).await;
    let Ok(Some(answer)) = answer else {
        drop(turn);
        forward::answer_and_close(local, &unreachable_answer()).await;
        return;
    };
    if answer.status != 200 {
        drop((remote, turn));
        mode.seen.update(|s| {
            s.refused += 1;
            s.last_refusal = Some(SeenRefusal {
                host: authority.clone(),
                status: answer.status,
                error: answer.error.clone(),
            });
        });
        forward::tracing_line(&format!(
            "mode (b): the proxy refused CONNECT {authority} ({} {})",
            answer.status, answer.error
        ));
        forward::answer_and_close(local, &answer.raw).await;
        return;
    }
    if local
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    let Some(tls) = accept_tls(local, early, &host, Arc::clone(&mode.tls)).await else {
        mode.seen.update(|s| {
            s.tls_failed += 1;
            s.last_tls_failure = Some(authority.clone());
        });
        return;
    };
    mode.seen.update(|s| s.intercepted += 1);
    forward::pump(tls, remote, idle, Some(turn)).await;
}

/// The proxy's answer to a `CONNECT`, read to its blank line and no
/// further (on `200` the connection is the tool's from there), and for a
/// refusal its body too, by `content-length`.
struct ProxyAnswer {
    status: u16,
    error: String,
    /// The whole answer, as the proxy wrote it.
    raw: Vec<u8>,
}

async fn proxy_answer<R: tokio::io::AsyncRead + Unpin>(remote: &mut R) -> Option<ProxyAnswer> {
    let mut raw = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        if raw.len() > http::MAX_HEAD || remote.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        raw.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
    let status: u16 = head.strip_prefix("http/1.1 ")?.get(..3)?.parse().ok()?;
    let header = |name: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_owned())
    };
    let error = header("klav-error:").unwrap_or_default();
    if status != 200 {
        let len: usize = header("content-length:")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if len > MAX_REFUSAL {
            return None;
        }
        let start = raw.len();
        raw.resize(start + len, 0);
        remote.read_exact(&mut raw[start..]).await.ok()?;
    }
    Some(ProxyAnswer { status, error, raw })
}

fn unreachable_answer() -> Vec<u8> {
    let r = Refusal::unreachable();
    http::error_answer(
        r.status,
        "Service Unavailable",
        &r.error,
        &serde_json::to_value(&r).expect("json"),
    )
}

/// The `unrecognized_name` alert (RFC 6066 §3), fatal, as a TLS record.
const UNRECOGNIZED_NAME: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];

/// Terminates a tool's TLS with the leaf, after checking that its SNI is
/// `host` (T286): none, or another name, gets `unrecognized_name` and no
/// certificate. `early` are bytes already read past the `CONNECT` head.
/// The whole handshake has [`HANDSHAKE_WAIT`].
async fn accept_tls(
    mut local: TcpStream,
    early: Vec<u8>,
    host: &str,
    config: Arc<ServerConfig>,
) -> Option<tokio_rustls::server::TlsStream<TcpStream>> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE_WAIT;
    let hello = async {
        let mut acceptor = rustls::server::Acceptor::default();
        let mut pending = early;
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            // Every byte read so far goes in before asking for the hello:
            // none is dropped.
            let mut rest = &pending[..];
            while !rest.is_empty() {
                if acceptor.read_tls(&mut rest).ok()? == 0 {
                    break;
                }
            }
            match acceptor.accept() {
                Ok(Some(accepted)) => return Some(Ok(accepted)),
                Ok(None) => {}
                Err((_, mut alert)) => {
                    let mut out = Vec::new();
                    let _ = alert.write_all(&mut out);
                    return Some(Err(out));
                }
            }
            let n = local.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            pending = chunk[..n].to_vec();
        }
    };
    let accepted = match tokio::time::timeout_at(deadline, hello).await {
        Ok(Some(Ok(accepted))) => accepted,
        Ok(Some(Err(alert))) => {
            let _ = local.write_all(&alert).await;
            let _ = local.shutdown().await;
            return None;
        }
        Ok(None) | Err(_) => return None,
    };
    let named = accepted
        .client_hello()
        .server_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(host));
    if !named {
        forward::tracing_line(&format!(
            "mode (b): a TLS handshake for {host} named another server (or none): refused"
        ));
        let _ = local.write_all(&UNRECOGNIZED_NAME).await;
        let _ = local.shutdown().await;
        return None;
    }
    let handshake = tokio_rustls::StartHandshake::from_parts(accepted, local).into_stream(config);
    tokio::time::timeout_at(deadline, handshake)
        .await
        .ok()?
        .ok()
}

/// A host that is not Klav's: passed through untouched, never decrypted.
async fn pass_through(mut local: TcpStream, early: Vec<u8>, target: &Target, mode: &ModeB) {
    let connect = TcpStream::connect((target.host.as_str(), target.port));
    let remote = match tokio::time::timeout(forward::CONNECT_TIMEOUT, connect).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(e)) => {
            forward::answer_and_close(local, &pass_refusal(target, &e.to_string())).await;
            return;
        }
        Err(_) => {
            forward::answer_and_close(local, &pass_refusal(target, "timed out")).await;
            return;
        }
    };
    let _ = remote.set_nodelay(true);
    if local
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    let mut remote = remote;
    if !early.is_empty() && remote.write_all(&early).await.is_err() {
        return;
    }
    mode.seen.passed(&target.authority);
    forward::pump(local, remote, PASS_IDLE, None).await;
}

fn pass_refusal(target: &Target, why: &str) -> Vec<u8> {
    let refusal = Refusal {
        status: 502,
        error: "klav_forward_unreachable".into(),
        message: format!(
            "klav-forward could not reach {} directly ({why}). It is not one of this sandbox's Klav hosts, so it passes through untouched, without the proxy.",
            target.authority
        ),
        next: Some(
            "Check the host and the sandbox's network. Klav adds no credential there.".into(),
        ),
    };
    http::error_answer(
        502,
        "Bad Gateway",
        &refusal.error,
        &serde_json::to_value(&refusal).expect("json"),
    )
}

/// Mode (b)'s own state, next to its files: what `run`, the shims, `env`
/// and `status` read. Never secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeBState {
    /// Format version ([`STATE_VERSION`]).
    pub v: u32,
    /// The forwarder that wrote it.
    pub pid: u32,
    /// Its sandbox.
    pub sandbox_id: String,
    /// The local port of mode (b).
    pub port: u16,
    /// The hosts it opens, as the proxy named them at the claim.
    pub hosts: Vec<String>,
    /// The shims written in [`BIN_DIR`], by command name.
    pub shims: Vec<String>,
    /// The system bundle put in front of the CA in [`BUNDLE_FILE`], if one
    /// was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_roots: Option<PathBuf>,
}

/// Reads mode (b)'s state; `None` when it is off.
pub fn load_state(state_dir: &Path) -> Result<Option<ModeBState>, String> {
    let path = state_dir.join(DIR).join(STATE_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The system's CA bundle: `SSL_CERT_FILE` as `up` found it (unless it is
/// this forwarder's own bundle), else the usual places.
fn system_bundle(own: &Path) -> Option<(PathBuf, Vec<u8>)> {
    let from_env = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from);
    from_env
        .into_iter()
        .chain(SYSTEM_BUNDLES.iter().map(PathBuf::from))
        .filter(|p| p != own)
        .find_map(|p| {
            let bytes = std::fs::read(&p).ok()?;
            String::from_utf8_lossy(&bytes)
                .contains("-----BEGIN CERTIFICATE-----")
                .then_some((p, bytes))
        })
}

/// A shell word in single quotes.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Writes mode (b)'s files (ADR 0052 §1.1): `mode-b/` (the CA, the
/// bundle, the state) and the shims of [`SHIMS`] for `profiles` in `bin/`.
/// Whatever an earlier forwarder left is removed first. `exe` is this
/// program, which the shims run.
pub fn write_files(
    state_dir: &Path,
    exe: &Path,
    ca_pem: &str,
    sandbox_id: &str,
    port: u16,
    hosts: &Hosts,
    profiles: &[String],
) -> std::io::Result<ModeBState> {
    remove_files(state_dir)?;
    let dir = state_dir.join(DIR);
    crate::setup::create_private_dir(&dir)?;
    // Public files: the tools read them, as any user the sandbox runs them as.
    let public = |path: &Path, bytes: &[u8], mode: u32| -> std::io::Result<()> {
        crate::setup::write_private(path, bytes)?;
        crate::setup::set_mode(path, mode)
    };
    public(&dir.join(CA_FILE), ca_pem.as_bytes(), 0o644)?;
    let bundle_path = dir.join(BUNDLE_FILE);
    let system = system_bundle(&bundle_path);
    let mut bundle = system.as_ref().map(|(_, b)| b.clone()).unwrap_or_default();
    if !bundle.is_empty() && !bundle.ends_with(b"\n") {
        bundle.push(b'\n');
    }
    bundle.extend_from_slice(ca_pem.as_bytes());
    public(&bundle_path, &bundle, 0o644)?;
    let mut shims = Vec::new();
    let wanted: Vec<&str> = SHIMS
        .iter()
        .filter(|(profile, _)| profiles.iter().any(|p| p == profile))
        .map(|(_, command)| *command)
        .collect();
    if !wanted.is_empty() {
        let bin = state_dir.join(BIN_DIR);
        crate::setup::create_private_dir(&bin)?;
        crate::setup::set_mode(&bin, 0o755)?;
        for command in wanted {
            let script = format!(
                "#!/bin/sh\n# Written by klav-forward up (ADR 0052 §1.1): runs the real `{command}` with mode (b)'s\n# HTTPS_PROXY and the sandbox's CA, for this command only. No secrets.\nexec {} run --state-dir {} --shim {} -- \"$@\"\n",
                quoted(&exe.to_string_lossy()),
                quoted(&state_dir.to_string_lossy()),
                quoted(command),
            );
            public(&bin.join(command), script.as_bytes(), 0o755)?;
            shims.push(command.to_owned());
        }
    }
    let state = ModeBState {
        v: STATE_VERSION,
        pid: std::process::id(),
        sandbox_id: sandbox_id.to_owned(),
        port,
        hosts: hosts.listed().to_vec(),
        shims,
        system_roots: system.map(|(p, _)| p),
    };
    crate::setup::write_private(
        &dir.join(STATE_FILE),
        &serde_json::to_vec_pretty(&state).expect("json"),
    )?;
    Ok(state)
}

/// Removes mode (b)'s files, and of `bin/` only the shims its state lists
/// (then `bin/` itself if that leaves it empty): nothing else kept there.
pub fn remove_files(state_dir: &Path) -> std::io::Result<()> {
    let bin = state_dir.join(BIN_DIR);
    if let Ok(Some(state)) = load_state(state_dir) {
        for shim in &state.shims {
            // A name from our own table: never a path.
            if SHIMS.iter().any(|(_, command)| command == shim) {
                match std::fs::remove_file(bin.join(shim)) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
        }
        let _ = std::fs::remove_dir(&bin);
    }
    match std::fs::remove_dir_all(state_dir.join(DIR)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes mode (b)'s files if the forwarder `pid` wrote them: a later
/// forwarder of the same state directory may have written its own.
pub fn remove_own_files(state_dir: &Path, pid: u32) {
    if matches!(load_state(state_dir), Ok(Some(s)) if s.pid == pid) {
        let _ = remove_files(state_dir);
    }
}

/// The variables `klav-forward run` and the shims set (ADR 0052 §1.1):
/// `HTTPS_PROXY` (both cases), `NO_PROXY` (both cases), Node's switch, and
/// the trust files. `HTTP_PROXY` is never set.
pub fn run_env(state_dir: &Path, state: &ModeBState) -> BTreeMap<&'static str, String> {
    let dir = state_dir.join(DIR);
    let proxy = format!("http://127.0.0.1:{}", state.port);
    let ca = dir.join(CA_FILE).to_string_lossy().into_owned();
    let bundle = dir.join(BUNDLE_FILE).to_string_lossy().into_owned();
    let no_proxy = "127.0.0.1,localhost".to_owned();
    BTreeMap::from([
        ("HTTPS_PROXY", proxy.clone()),
        ("https_proxy", proxy),
        ("NO_PROXY", no_proxy.clone()),
        ("no_proxy", no_proxy),
        ("NODE_USE_ENV_PROXY", "1".to_owned()),
        ("NODE_EXTRA_CA_CERTS", ca),
        ("SSL_CERT_FILE", bundle.clone()),
        ("REQUESTS_CA_BUNDLE", bundle.clone()),
        ("CURL_CA_BUNDLE", bundle),
    ])
}

/// The caveat of risk 120, as `status` says it.
pub const RISK_120: &str = "Only tools that honor HTTPS_PROXY and the trust variables use mode (b); others (certificate pinning, their own roots, HTTP/2 only, Node without NODE_USE_ENV_PROXY) send the placeholder and fail closed.";

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn hosts_are_exact_with_their_port_or_one_label_under_a_wildcard() {
        let (hosts, left_out) = Hosts::parse(&list(&[
            "api.northflank.com",
            "upstream.test:8443",
            "*.tunnel.test",
            "10.0.0.1",
            "*.bad.test:8443",
            "x:0",
        ]));
        assert_eq!(left_out, list(&["10.0.0.1", "*.bad.test:8443", "x:0"]));
        assert!(hosts.intercepts("api.northflank.com", 443));
        assert!(hosts.intercepts("API.Northflank.com", 443));
        assert!(!hosts.intercepts("api.northflank.com", 8443));
        assert!(hosts.intercepts("upstream.test", 8443));
        assert!(!hosts.intercepts("upstream.test", 443));
        assert!(hosts.intercepts("eu.tunnel.test", 443));
        assert!(!hosts.intercepts("a.eu.tunnel.test", 443));
        assert!(!hosts.intercepts("tunnel.test", 443));
        assert!(!hosts.intercepts("eu.tunnel.test", 8443));
        assert!(!hosts.intercepts("github.com", 443));
        assert_eq!(hosts.names.len(), 3);
        assert_eq!(
            hosts.missing_from(&list(&["api.northflank.com", "new.test"])),
            list(&["new.test"])
        );
        assert!(Hosts::parse(&[]).0.is_empty());
    }

    #[test]
    fn a_connect_head_names_host_and_port() {
        let t = parse_connect(b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("api.example.com", 443));
        let t = parse_connect(b"CONNECT [::1]:8443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 8443));
        assert_eq!(
            parse_connect(b"GET / HTTP/1.1\r\n\r\n"),
            Err(HeadError::NotConnect)
        );
        assert_eq!(
            parse_connect(b"GET http://x/ HTTP/1.1\r\n\r\n"),
            Err(HeadError::NotConnect)
        );
        for bad in [
            &b"CONNECT example.com HTTP/1.1\r\n\r\n"[..],
            b"CONNECT example.com:0 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:99999 HTTP/1.1\r\n\r\n",
            b"CONNECT a@b:443 HTTP/1.1\r\n\r\n",
            b"CONNECT :443 HTTP/1.1\r\n\r\n",
            b"CONNECT example.com:443 HTTP/2\r\n\r\n",
            b"CONNECT example.com:443\r\n\r\n",
        ] {
            assert_eq!(
                parse_connect(bad),
                Err(HeadError::Malformed),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn the_files_hold_no_secret_and_go_away() {
        let dir = crate::TestDir::new();
        let state_dir = dir.path().join("state");
        let (hosts, _) = Hosts::parse(&list(&["api.northflank.com", "*.tunnel.test"]));
        let (ca, mode) = certificates(hosts.clone(), now_ms() + 3_600_000).expect("certs");
        assert!(ca.starts_with("-----BEGIN CERTIFICATE-----"));
        let state = write_files(
            &state_dir,
            Path::new("/usr/local/bin/klav-forward"),
            &ca,
            "11111111-2222-3333-4444-555555555555",
            8791,
            mode.hosts(),
            &list(&["northflank", "other"]),
        )
        .expect("files");
        assert_eq!(state.shims, list(&["northflank"]));
        assert_eq!(load_state(&state_dir), Ok(Some(state.clone())));
        let bundle = std::fs::read_to_string(state_dir.join(DIR).join(BUNDLE_FILE)).unwrap();
        assert!(bundle.ends_with(&ca), "the CA comes last");
        let shim = std::fs::read_to_string(state_dir.join(BIN_DIR).join("northflank")).unwrap();
        assert!(shim.starts_with("#!/bin/sh\n"), "{shim}");
        assert!(
            shim.contains("exec '/usr/local/bin/klav-forward' run --state-dir"),
            "{shim}"
        );
        assert!(shim.contains("--shim 'northflank' -- \"$@\""), "{shim}");
        let env = run_env(&state_dir, &state);
        assert_eq!(env["HTTPS_PROXY"], "http://127.0.0.1:8791");
        assert_eq!(env["NO_PROXY"], "127.0.0.1,localhost");
        assert!(!env.contains_key("HTTP_PROXY"));
        assert!(env["NODE_EXTRA_CA_CERTS"].ends_with("mode-b/ca.pem"));
        assert!(env["SSL_CERT_FILE"].ends_with("mode-b/bundle.pem"));
        // Only the forwarder that wrote them removes them.
        remove_own_files(&state_dir, state.pid + 1);
        assert!(state_dir.join(DIR).exists());
        remove_own_files(&state_dir, state.pid);
        assert!(!state_dir.join(DIR).exists());
        assert!(!state_dir.join(BIN_DIR).exists());
        assert_eq!(load_state(&state_dir), Ok(None));
        // Of `bin/`, only its own shims go: anything else kept there stays.
        let state = write_files(
            &state_dir,
            Path::new("/usr/local/bin/klav-forward"),
            &ca,
            "11111111-2222-3333-4444-555555555555",
            8791,
            mode.hosts(),
            &list(&["northflank"]),
        )
        .expect("files");
        std::fs::write(state_dir.join(BIN_DIR).join("mine"), b"#!/bin/sh\n").unwrap();
        remove_files(&state_dir).expect("remove");
        assert!(!state_dir.join(DIR).exists());
        assert!(!state_dir.join(BIN_DIR).join("northflank").exists());
        assert!(state_dir.join(BIN_DIR).join("mine").exists());
        assert_eq!(state.shims, list(&["northflank"]));
    }

    #[test]
    fn a_quoted_word_survives_a_single_quote() {
        assert_eq!(quoted("a'b"), r"'a'\''b'");
    }

    fn now_ms() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default()
    }
}
