//! What a request can fail with, told apart by what a caller may do about it: only a server that
//! does not speak the version asked for leaves HTTP/1.1 as a valid answer.

use std::fmt;

/// Why a request failed.
#[derive(Debug)]
pub enum Error {
    /// The connection or the server said no.
    Failed(String),
    /// The server does not speak the requested version: TLS negotiated another protocol, or the
    /// server sent `GOAWAY` with `HTTP_1_1_REQUIRED`. A client that may fall back may try
    /// HTTP/1.1; one with an explicitly chosen version must not.
    VersionUnsupported(String),
    /// An explicitly demanded version could not be spoken and the fallback is disabled.
    VersionRefused(String),
}

impl Error {
    pub fn message(&self) -> &str {
        match self {
            Error::Failed(message)
            | Error::VersionUnsupported(message)
            | Error::VersionRefused(message) => message,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Error {
        Error::Failed(error.to_string())
    }
}

impl From<String> for Error {
    fn from(message: String) -> Error {
        Error::Failed(message)
    }
}

impl From<ours_h2::Error> for Error {
    fn from(error: ours_h2::Error) -> Error {
        match error {
            ours_h2::Error::Stream(ours_h2::Reason::HTTP_1_1_REQUIRED)
            | ours_h2::Error::Connection(ours_h2::Reason::HTTP_1_1_REQUIRED) => {
                Error::VersionUnsupported("server requires HTTP/1.1".to_string())
            }
            ours_h2::Error::Io(kind) => Error::Failed(std::io::Error::from(kind).to_string()),
            other => Error::Failed(other.to_string()),
        }
    }
}
