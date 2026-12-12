//! Application-layer parsing of packet payloads.
//!
//! Recognizes HTTP/1.x requests and responses ([`Http`]), decodes urlencoded form
//! bodies ([`form`], [`urldecode`]), reads DNS queries and responses ([`Dns`]) and
//! the server name in a TLS ClientHello ([`ClientHello`]). [`dissect`] reads one
//! packet; [`Dissector`] also joins ClientHellos split across TCP segments.

mod dns;
mod form;
mod hellos;
mod http;
mod tls;

pub use dns::{Answer, Data, Dns, PORTS as DNS_PORTS, Question, Rcode, RecordType};
pub use form::{form, urldecode};
pub use http::{Header, Http, METHODS};
pub use tls::ClientHello;

use crate::packet::{Packet, Transport};
use hellos::Hellos;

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
/// since its bytes have no signature. A ClientHello that continues in later
/// segments is `None` here; use [`Dissector`] to join it.
pub fn dissect<'a>(packet: &Packet<'a>) -> Option<App<'a>> {
    single(packet).or_else(|| match packet.transport {
        Some(Transport::Tcp(_)) => ClientHello::parse(packet.payload).map(App::Tls),
        _ => None,
    })
}

/// Dissects packets in capture order, joining ClientHellos split across segments.
///
/// It holds the start of up to 256 TCP streams that may still become a
/// ClientHello, each at most 18 KiB, so memory stays bounded whatever the traffic.
#[derive(Debug, Default)]
pub struct Dissector {
    hellos: Hellos,
}

impl Dissector {
    /// A dissector that has seen no packets.
    pub fn new() -> Self {
        Dissector::default()
    }

    /// Like [`dissect`], but a ClientHello is reported on the packet that completes it.
    ///
    /// Every packet must be passed, in order, for split hellos to be found.
    pub fn dissect<'a>(&mut self, packet: &Packet<'a>) -> Option<App<'a>> {
        single(packet).or_else(|| self.hellos.segment(packet).map(App::Tls))
    }
}

/// The protocols that never span packets here: HTTP (no reassembly) and DNS.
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
