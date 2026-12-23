//! Application-layer parsing of packet payloads.
//!
//! Recognizes HTTP/1.x requests and responses ([`Http`]), decodes urlencoded form
//! bodies ([`form`], [`urldecode`]), reads DNS queries and responses ([`Dns`]) and
//! the server name in a TLS ClientHello ([`ClientHello`]). [`dissect`] reads one
//! packet; [`Dissector`] reassembles TCP streams, so messages split across
//! segments are found and stream bytes come out in order.

mod dns;
mod form;
mod head;
mod http;
mod order;
mod streams;
mod tls;

pub use dns::{Answer, Data, Dns, PORTS as DNS_PORTS, Question, Rcode, RecordType};
pub use form::{form, urldecode};
pub use http::{Header, Http, METHODS};
pub use tls::ClientHello;

use crate::packet::{Endpoints, Packet, Transport};
use std::borrow::Cow;
use streams::Streams;

/// An application-layer message recognized in a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum App<'a> {
    /// An HTTP/1.x request or response.
    Http(Http<'a>),
    /// A DNS query or response.
    Dns(Dns),
    /// A TLS ClientHello.
    Tls(ClientHello),
}

/// Recognizes the application protocol of one packet, if yeyo knows it.
///
/// HTTP and TLS are recognized by content; DNS only on its ports (53, 5353, 5355),
/// since its bytes have no signature. A message that continues in later segments is
/// cut off or `None` here; use [`Dissector`] to join it.
pub fn dissect<'a>(packet: &Packet<'a>) -> Option<App<'a>> {
    single(packet).or_else(|| match packet.transport {
        Some(Transport::Tcp(_)) => ClientHello::parse(packet.payload).map(App::Tls),
        _ => None,
    })
}

/// Dissects packets in capture order, reassembling TCP streams.
///
/// Memory stays bounded whatever the traffic: at most 1024 stream directions are
/// tracked, holding back at most 16 MiB between them. Past that, a gap in a stream
/// is given up on early and marked.
#[derive(Debug, Default)]
pub struct Dissector {
    streams: Streams,
}

/// What one packet added: a message it completed, and stream bytes it released.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dissected<'a> {
    /// The message, if this packet completed one; see [`Message::app`].
    pub message: Message,
    /// UDP payload, or TCP stream bytes in sequence order.
    ///
    /// Repeated bytes are left out and early ones held back until the bytes before
    /// them arrive. Mostly from the packet's sender, but an acknowledgment can show
    /// that the other side's missing bytes won't come, which releases what waited
    /// behind them.
    pub chunks: Vec<Chunk<'a>>,
}

/// Consecutive bytes of one sender's stream, or a gap in them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk<'a> {
    /// Protocol and addresses, with the sender as the source.
    pub sender: Endpoints,
    /// The bytes or gap.
    pub piece: Piece<'a>,
}

/// Stream bytes, or how many are missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece<'a> {
    /// The next bytes of the stream.
    Data(Cow<'a, [u8]>),
    /// This many bytes were sent but not captured.
    Gap(u32),
}

/// Where the bytes of a packet's application message are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Message {
    /// The packet didn't complete a message.
    #[default]
    None,
    /// The packet's own payload.
    Payload,
    /// Joined from several segments.
    Joined {
        /// The message from its start.
        bytes: Box<[u8]>,
        /// How many of the bytes came with earlier packets.
        earlier: usize,
    },
}

impl Message {
    /// Parses the message; `packet` is the one it was found on.
    pub fn app<'a>(&'a self, packet: &Packet<'a>) -> Option<App<'a>> {
        match self {
            Message::None => None,
            Message::Payload => dissect(packet),
            Message::Joined { bytes, .. } => {
                if let Some(http) = Http::parse(bytes) {
                    return Some(App::Http(http));
                }
                let dns = packet
                    .endpoints()
                    .filter(|ends| is_dns(ends.src.port(), ends.dst.port()))
                    .and_then(|_| Dns::parse_tcp(bytes));
                dns.map(App::Dns)
                    .or_else(|| ClientHello::parse(bytes).map(App::Tls))
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            Message::None | Message::Payload => 0,
            Message::Joined { bytes, .. } => bytes.len(),
        }
    }

    fn is_http(&self) -> bool {
        matches!(self, Message::Joined { bytes, .. } if Http::parse(bytes).is_some())
    }

    fn all_earlier(self) -> Message {
        match self {
            Message::Joined { bytes, .. } => Message::Joined {
                earlier: bytes.len(),
                bytes,
            },
            other => other,
        }
    }
}

impl Dissector {
    /// A dissector that has seen no packets.
    pub fn new() -> Self {
        Dissector::default()
    }

    /// Reads one packet; every packet must be passed, in capture order.
    ///
    /// A message is reported once: on the packet that completes the part yeyo reads
    /// (an HTTP message's headers, a ClientHello's server name, a whole DNS message).
    /// HTTP headers that never complete are reported on the packet that shows it.
    pub fn dissect<'a>(&mut self, packet: &Packet<'a>) -> Dissected<'a> {
        let endpoints = packet.endpoints();
        if let (Some(Transport::Tcp(tcp)), Some(endpoints)) = (&packet.transport, endpoints) {
            return self.streams.segment(endpoints, tcp, packet);
        }
        let message = match dissect(packet) {
            Some(_) => Message::Payload,
            None => Message::None,
        };
        let chunks = endpoints
            .filter(|_| !packet.payload.is_empty())
            .map(|sender| Chunk {
                sender,
                piece: Piece::Data(Cow::Borrowed(packet.payload)),
            })
            .into_iter()
            .collect();
        Dissected { message, chunks }
    }

    /// Ends every stream and returns the bytes that were still held back.
    pub fn finish(&mut self) -> Vec<Chunk<'static>> {
        self.streams.finish()
    }
}

/// HTTP and DNS, read from one packet.
fn single<'a>(packet: &Packet<'a>) -> Option<App<'a>> {
    if let Some(http) = Http::parse(packet.payload) {
        return Some(App::Http(http));
    }
    let payload = packet.payload;
    match &packet.transport {
        Some(Transport::Udp(udp)) if is_dns(udp.src_port, udp.dst_port) => {
            Dns::parse(payload).map(App::Dns)
        }
        Some(Transport::Tcp(tcp)) if is_dns(tcp.src_port, tcp.dst_port) => {
            Dns::parse_tcp(payload).map(App::Dns)
        }
        _ => None,
    }
}

fn is_dns(src: u16, dst: u16) -> bool {
    DNS_PORTS.contains(&src) || DNS_PORTS.contains(&dst)
}

/// Appends `byte` to a name, escaped as `\DDD` unless it's printable ASCII, so a
/// name can't carry spaces or terminal control codes.
fn escape_byte(text: &mut String, byte: u8) {
    if byte.is_ascii_graphic() && byte != b'\\' {
        text.push(char::from(byte));
    } else {
        text.push_str(&format!("\\{byte:03}"));
    }
}
