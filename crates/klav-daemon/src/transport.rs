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

#[cfg(not(unix))]
mod imp {
    use std::io;
    use std::path::Path;

    /// Stands in until the named pipe exists: `connect` never makes one.
    pub(crate) type Stream = tokio::io::DuplexStream;
    pub(crate) type ReadHalf = tokio::io::ReadHalf<Stream>;
    pub(crate) type WriteHalf = tokio::io::WriteHalf<Stream>;

    pub(crate) async fn connect(_path: &Path) -> io::Result<Stream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "klavd is not available on Windows yet",
        ))
    }

    pub(crate) fn split(stream: Stream) -> (ReadHalf, WriteHalf) {
        tokio::io::split(stream)
    }
}

pub(crate) use imp::*;
