//! Sending queries over UDP and TCP.
//!
//! [`exchange`] sends one message to one server and waits for the matching
//! reply. [`Client`] adds what a stub resolver needs on top: several
//! servers, retries on timeout and the switch to TCP when a UDP reply comes
//! back truncated.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::Error;
use crate::wire::{Class, Edns, EdnsOption, Message, Name, RType};

/// How a message travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
        })
    }
}

/// A reply and how it was received.
#[derive(Clone, Debug)]
pub struct Response {
    pub message: Message,
    /// Size of the reply on the wire, without the TCP length prefix.
    pub size: usize,
    /// The raw reply.
    pub raw: Vec<u8>,
    pub server: SocketAddr,
    pub transport: Transport,
    /// Time from sending the query to receiving the reply.
    pub elapsed: Duration,
}

/// Something that happened while a [`Client`] worked through its servers.
#[derive(Debug)]
pub enum Event<'a> {
    /// One attempt failed; the client goes on with the next one.
    Failed {
        server: SocketAddr,
        transport: Transport,
        error: &'a Error,
    },
    /// A UDP reply had TC set; the client retries over TCP.
    Truncated { server: SocketAddr },
}

fn local_addr(server: &SocketAddr, bind: Option<SocketAddr>) -> SocketAddr {
    bind.unwrap_or(match server {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    })
}

fn io_err(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
        _ => Error::Io(e),
    }
}

/// True when `reply` answers `query`: same id and the same question.
pub fn matches(query: &Message, reply: &Message) -> bool {
    if reply.header.id != query.header.id || !reply.header.qr {
        return false;
    }
    // Some servers leave the question out of error replies.
    if reply.questions.is_empty() {
        return true;
    }
    reply.questions.len() == query.questions.len()
        && reply.questions.iter().zip(&query.questions).all(|(a, b)| {
            a.qtype == b.qtype && a.qclass == b.qclass && a.name.eq_ignore_case(&b.name)
        })
}

/// Sends `query` to `server` once and waits up to `timeout` for the reply.
/// Replies with another id or question are skipped. `bind` sets the local
/// address and port.
pub fn exchange(
    query: &Message,
    server: SocketAddr,
    transport: Transport,
    timeout: Duration,
    bind: Option<SocketAddr>,
) -> Result<Response, Error> {
    let wire = query.to_bytes();
    let start = Instant::now();
    let raw = match transport {
        Transport::Udp => udp(&wire, query, server, timeout, bind, start)?,
        Transport::Tcp => tcp(&wire, server, timeout)?,
    };
    let elapsed = start.elapsed();
    let message = Message::from_bytes(&raw)?;
    if transport == Transport::Tcp && !matches(query, &message) {
        return Err(Error::Malformed("reply does not match the query".into()));
    }
    Ok(Response {
        message,
        size: raw.len(),
        raw,
        server,
        transport,
        elapsed,
    })
}

fn udp(
    wire: &[u8],
    query: &Message,
    server: SocketAddr,
    timeout: Duration,
    bind: Option<SocketAddr>,
    start: Instant,
) -> Result<Vec<u8>, Error> {
    let sock = UdpSocket::bind(local_addr(&server, bind)).map_err(Error::Io)?;
    sock.connect(server).map_err(Error::Io)?;
    sock.send(wire).map_err(io_err)?;
    let mut buf = vec![0u8; 65535];
    loop {
        let left = timeout
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(Error::Timeout)?;
        sock.set_read_timeout(Some(left)).map_err(Error::Io)?;
        let n = sock.recv(&mut buf).map_err(io_err)?;
        let raw = &buf[..n];
        match Message::from_bytes(raw) {
            Ok(m) if matches(query, &m) => return Ok(raw.to_vec()),
            // A reply with the right id that does not parse is reported.
            Err(e) if raw.len() >= 2 && raw[..2] == query.header.id.to_be_bytes() => return Err(e),
            _ => continue,
        }
    }
}

// std has no bind-before-connect for TCP, so -b only applies to UDP.
fn tcp(wire: &[u8], server: SocketAddr, timeout: Duration) -> Result<Vec<u8>, Error> {
    let mut stream = TcpStream::connect_timeout(&server, timeout).map_err(io_err)?;
    stream.set_read_timeout(Some(timeout)).map_err(Error::Io)?;
    stream.set_write_timeout(Some(timeout)).map_err(Error::Io)?;
    let mut out = (wire.len() as u16).to_be_bytes().to_vec();
    out.extend(wire);
    stream.write_all(&out).map_err(io_err)?;
    read_tcp_message(&mut stream)
}

/// Reads one length-prefixed message from a TCP stream.
pub fn read_tcp_message(stream: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => {
            Error::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "end of file"))
        }
        _ => io_err(e),
    })?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut buf).map_err(io_err)?;
    Ok(buf)
}

/// Settings for a [`Client`].
#[derive(Clone, Debug)]
pub struct Options {
    /// Use TCP from the start.
    pub tcp: bool,
    /// Keep a truncated UDP reply instead of retrying over TCP.
    pub ignore_tc: bool,
    /// Time to wait for each reply.
    pub timeout: Duration,
    /// UDP attempts per server (at least 1).
    pub tries: u32,
    /// Source address for queries.
    pub bind: Option<SocketAddr>,
    /// Go on to the next server after a SERVFAIL reply.
    pub next_on_servfail: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            tcp: false,
            ignore_tc: false,
            timeout: Duration::from_secs(5),
            tries: 3,
            bind: None,
            next_on_servfail: false,
        }
    }
}

/// A stub client for a list of servers.
#[derive(Clone, Debug)]
pub struct Client {
    pub servers: Vec<SocketAddr>,
    pub options: Options,
}

impl Client {
    /// A client for the given servers with default options.
    pub fn new(servers: Vec<SocketAddr>) -> Client {
        Client {
            servers,
            options: Options::default(),
        }
    }

    /// Looks up `name` and `rtype` in class IN with recursion desired and
    /// EDNS0, and returns the first reply.
    pub fn lookup(&self, name: &Name, rtype: RType) -> Result<Response, Error> {
        let mut q = Message::query(name.clone(), rtype, Class::IN);
        q.header.id = random_id();
        q.edns = Some(Edns::default());
        self.query(&q)
    }

    /// Sends `query` and returns the first usable reply.
    pub fn query(&self, query: &Message) -> Result<Response, Error> {
        self.query_with(query, &mut |_| {})
    }

    /// Like [`Client::query`], reporting failed attempts and TCP retries to
    /// `on_event` as they happen.
    pub fn query_with(
        &self,
        query: &Message,
        on_event: &mut dyn FnMut(&Event<'_>),
    ) -> Result<Response, Error> {
        let mut last = Error::NoServers;
        let tries = self.options.tries.max(1);
        let n = self.servers.len();
        for (i, &server) in self.servers.iter().enumerate() {
            let attempts = tries;
            let transport = if self.options.tcp {
                Transport::Tcp
            } else {
                Transport::Udp
            };
            for _ in 0..attempts {
                match exchange(
                    query,
                    server,
                    transport,
                    self.options.timeout,
                    self.options.bind,
                ) {
                    Ok(r)
                        if r.message.header.tc
                            && transport == Transport::Udp
                            && !self.options.ignore_tc =>
                    {
                        on_event(&Event::Truncated { server });
                        match exchange(
                            query,
                            server,
                            Transport::Tcp,
                            self.options.timeout,
                            self.options.bind,
                        ) {
                            Ok(r) => return self.check_servfail(r, i + 1 < n),
                            Err(e) => {
                                on_event(&Event::Failed {
                                    server,
                                    transport: Transport::Tcp,
                                    error: &e,
                                });
                                last = e;
                                break;
                            }
                        }
                    }
                    Ok(r) => match self.check_servfail(r, i + 1 < n) {
                        Err(e) => {
                            last = e;
                            break;
                        }
                        ok => return ok,
                    },
                    Err(e) => {
                        on_event(&Event::Failed {
                            server,
                            transport,
                            error: &e,
                        });
                        let retry = matches!(e, Error::Timeout | Error::Io(_));
                        last = e;
                        if !retry {
                            break;
                        }
                    }
                }
            }
        }
        Err(last)
    }

    fn check_servfail(&self, r: Response, more: bool) -> Result<Response, Error> {
        if self.options.next_on_servfail
            && more
            && r.message.rcode() == crate::wire::rcode::SERVFAIL
        {
            return Err(Error::ServFail(Box::new(r)));
        }
        Ok(r)
    }
}

/// A query id from the clock and a counter. Not cryptographically strong,
/// but different for every call.
pub fn random_id() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ d.as_secs() as u32)
        .unwrap_or(0);
    let c = COUNTER.fetch_add(0x9e37, Ordering::Relaxed);
    let mut x = t ^ c.rotate_left(13) ^ std::process::id().rotate_left(7);
    x ^= x >> 16;
    x = x.wrapping_mul(0x45d9f3b);
    x ^= x >> 16;
    x as u16
}

/// Eight bytes for a client cookie (RFC 7873).
pub fn client_cookie() -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    for _ in 0..4 {
        out.extend(random_id().to_be_bytes());
    }
    out
}

/// An EDNS option from its code and value.
pub fn edns_option(code: u16, data: Vec<u8>) -> EdnsOption {
    EdnsOption { code, data }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Question;

    #[test]
    fn matching_replies() {
        let q = Message::query(Name::parse("example.com").unwrap(), RType::A, Class::IN);
        let mut r = q.clone();
        r.header.qr = true;
        assert!(matches(&q, &r));
        r.questions[0].name = Name::parse("EXAMPLE.com").unwrap();
        assert!(matches(&q, &r));
        r.questions[0].qtype = RType::MX;
        assert!(!matches(&q, &r));
        r.questions.clear();
        assert!(matches(&q, &r));
        r.header.id = 9;
        assert!(!matches(&q, &r));
        let mut two = q.clone();
        two.header.qr = true;
        two.questions.push(Question {
            name: Name::root(),
            qtype: RType::A,
            qclass: Class::IN,
        });
        assert!(!matches(&q, &two));
    }

    #[test]
    fn ids_and_cookies_vary() {
        let ids: std::collections::HashSet<u16> = (0..64).map(|_| random_id()).collect();
        assert!(ids.len() > 32);
        assert_eq!(client_cookie().len(), 8);
        assert_eq!(Transport::Tcp.to_string(), "TCP");
        assert_eq!(edns_option(3, vec![]).code, 3);
    }

    #[test]
    fn no_servers() {
        let c = Client::new(vec![]);
        let e = c.lookup(&Name::root(), RType::NS).unwrap_err();
        assert!(matches!(e, Error::NoServers));
    }

    #[test]
    fn read_short_tcp() {
        let mut short: &[u8] = &[0];
        assert!(read_tcp_message(&mut short).is_err());
        let mut ok: &[u8] = &[0, 2, 9, 9];
        assert_eq!(read_tcp_message(&mut ok).unwrap(), vec![9, 9]);
    }
}
