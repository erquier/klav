//! The byte stream between `klavd` and its clients, one per system.

#[cfg(unix)]
mod imp {
    use std::io;
    use std::path::Path;

    pub(crate) type Stream = tokio::net::UnixStream;
    pub(crate) type ReadHalf = tokio::net::unix::OwnedReadHalf;
    pub(crate) type WriteHalf = tokio::net::unix::OwnedWriteHalf;

    pub(crate) async fn connect(path: &Path) -> io::Result<Stream> {
        Stream::connect(path).await
    }

    pub(crate) fn split(stream: Stream) -> (ReadHalf, WriteHalf) {
        stream.into_split()
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::path::Path;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};

    /// One end of the pipe: the accepted one in `klavd`, the connected one
    /// in a client.
    pub(crate) enum Stream {
        // Built by the server's Windows platform code: the client-only build
        // (no `server` feature) never accepts a connection.
        #[cfg_attr(not(feature = "server"), allow(dead_code))]
        Server(NamedPipeServer),
        Client(NamedPipeClient),
    }

    pub(crate) type ReadHalf = tokio::io::ReadHalf<Stream>;
    pub(crate) type WriteHalf = tokio::io::WriteHalf<Stream>;

    macro_rules! each {
        ($self:ident, $pipe:ident => $call:expr) => {
            match $self.get_mut() {
                Stream::Server($pipe) => $call,
                Stream::Client($pipe) => $call,
            }
        };
    }

    impl AsyncRead for Stream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            each!(self, p => Pin::new(p).poll_read(cx, buf))
        }
    }

    impl AsyncWrite for Stream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            each!(self, p => Pin::new(p).poll_write(cx, buf))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            each!(self, p => Pin::new(p).poll_flush(cx))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            each!(self, p => Pin::new(p).poll_shutdown(cx))
        }
    }

    /// Connects, and checks the server **before anything is sent** (R7):
    /// same user, and `klavd.exe` next to this program.
    pub(crate) async fn connect(path: &Path) -> io::Result<Stream> {
        let name = path
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pipe name is not text"))?;
        let client = klav_touchid::windows::pipe::connect(name).await?;
        let own = klav_touchid::windows::peer::current_user_sid_string()?;
        let id = klav_touchid::windows::peer::server_identity(&client)?;
        klav_touchid::windows::peer::verify_server_image(
            &id,
            &own,
            &crate::client::expected_server()?,
        )?;
        Ok(Stream::Client(client))
    }

    pub(crate) fn split(stream: Stream) -> (ReadHalf, WriteHalf) {
        tokio::io::split(stream)
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::io;
    use std::path::Path;

    /// Stands in on systems with neither Unix sockets nor named pipes:
    /// `connect` never makes one.
    pub(crate) type Stream = tokio::io::DuplexStream;
    pub(crate) type ReadHalf = tokio::io::ReadHalf<Stream>;
    pub(crate) type WriteHalf = tokio::io::WriteHalf<Stream>;

    pub(crate) async fn connect(_path: &Path) -> io::Result<Stream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "klavd is not available on this system",
        ))
    }

    pub(crate) fn split(stream: Stream) -> (ReadHalf, WriteHalf) {
        tokio::io::split(stream)
    }
}

pub(crate) use imp::*;
