use std::{fmt, io};

/// Why a capture could not be read further.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    /// The underlying source failed.
    Io(io::Error),
    /// The source does not start like any supported format.
    UnknownFormat,
    /// The source ended in the middle of a header or packet.
    Truncated,
    /// The source breaks the rules of its format, as described.
    Invalid(&'static str),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "read failed: {error}"),
            Self::UnknownFormat => f.write_str("not a pcap or pcapng capture"),
            Self::Truncated => f.write_str("capture is cut short"),
            Self::Invalid(what) => write!(f, "invalid capture: {what}"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
