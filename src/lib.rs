//! A DNS client library and the engine behind the `dig-rs` command.
//!
//! The library side is small and synchronous:
//!
//! * [`wire`] encodes and decodes messages, names, types and EDNS0.
//! * [`rdata`] holds record data for the common types, DNSSEC included.
//! * [`text`] prints records in the presentation format dig uses.
//! * [`client`] sends queries over UDP or TCP, with retries, several
//!   servers and TCP fallback on truncation.
//!
//! ```no_run
//! use dig_rs::client::Client;
//! use dig_rs::wire::{Name, RType};
//!
//! let client = Client::new(vec!["192.0.2.53:53".parse().unwrap()]);
//! let reply = client.lookup(&Name::parse("example.com").unwrap(), RType::A).unwrap();
//! for r in &reply.message.answers {
//!     println!("{}", dig_rs::text::record(r, &Default::default()));
//! }
//! ```
//!
//! The rest ([`args`], [`dig`], [`trace`], [`json`]) is dig's command line
//! and output, kept in the library so it can be tested and reused.

pub mod args;
pub mod client;
pub mod codec;
pub mod dig;
pub mod json;
pub mod rdata;
pub mod text;
pub mod trace;
pub mod wire;

use std::fmt;
use std::io;

/// Errors from parsing, encoding and sending queries.
#[derive(Debug)]
pub enum Error {
    /// A socket error.
    Io(io::Error),
    /// No reply within the timeout.
    Timeout,
    /// A message that could not be decoded.
    Malformed(String),
    /// Bad input text: a name, type, class or option.
    Syntax(String),
    /// There was no server to ask.
    NoServers,
    /// The server answered SERVFAIL and the client was told to go on.
    ServFail(Box<client::Response>),
}

impl fmt::Display for Error {
    /// Short texts in dig's words, such as "timed out".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => f.write_str(&match e.kind() {
                io::ErrorKind::ConnectionRefused => "connection refused".into(),
                io::ErrorKind::ConnectionReset => "connection reset".into(),
                io::ErrorKind::UnexpectedEof => "end of file".into(),
                io::ErrorKind::HostUnreachable => "host unreachable".into(),
                io::ErrorKind::NetworkUnreachable => "network unreachable".into(),
                io::ErrorKind::AddrNotAvailable => "address not available".into(),
                _ => e.to_string(),
            }),
            Error::Timeout => f.write_str("timed out"),
            Error::Malformed(s) => write!(f, "{s}"),
            Error::Syntax(s) => write!(f, "{s}"),
            Error::NoServers => f.write_str("no servers could be reached"),
            Error::ServFail(_) => f.write_str("SERVFAIL"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_texts() {
        let cases = [
            (io::ErrorKind::ConnectionRefused, "connection refused"),
            (io::ErrorKind::ConnectionReset, "connection reset"),
            (io::ErrorKind::UnexpectedEof, "end of file"),
            (io::ErrorKind::HostUnreachable, "host unreachable"),
            (io::ErrorKind::NetworkUnreachable, "network unreachable"),
            (io::ErrorKind::AddrNotAvailable, "address not available"),
        ];
        for (k, s) in cases {
            assert_eq!(Error::from(io::Error::from(k)).to_string(), s);
        }
        assert_eq!(Error::Io(io::Error::other("boom")).to_string(), "boom");
        assert_eq!(Error::Timeout.to_string(), "timed out");
        assert_eq!(Error::Malformed("x".into()).to_string(), "x");
        assert_eq!(Error::Syntax("y".into()).to_string(), "y");
        assert_eq!(Error::NoServers.to_string(), "no servers could be reached");
    }
}
