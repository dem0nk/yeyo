//! Parsing raw frames into typed headers.
//!
//! [`Packet::parse`] reads the link layer ([`link::LinkType`]), then IPv4, IPv6 or
//! ARP, then TCP, UDP, ICMP or ICMPv6, and leaves the rest as the payload.
//! Lengths are checked before every read: a short header is
//! [`YeyoError::Truncated`], a nonsensical one [`YeyoError::Malformed`].

use crate::error::{Layer, YeyoError};
use arp::Arp;
use cooked::CookedHeader;
use ethernet::EthernetHeader;
use icmp::{Icmp, Version};
use ipv4::Ipv4Header;
use ipv6::Ipv6Header;
use link::LinkType;
use std::net::{IpAddr, SocketAddr};
use tcp::TcpHeader;
use udp::UdpHeader;

pub mod arp;
pub mod cooked;
pub mod ethernet;
pub mod icmp;
pub mod ipv4;
pub mod ipv6;
pub mod link;
pub mod tcp;
pub mod udp;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_ARP: u16 = 0x0806;
const LOOPBACK_HEADER_LEN: usize = 4;
const IP_VERSION_6: u8 = 6;
const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

/// The link layer a packet arrived on.
pub enum Link {
    /// An Ethernet header.
    Ethernet(EthernetHeader),
    /// BSD loopback; its header holds nothing else of use.
    Loopback,
    /// Raw IP, with no link header.
    Raw,
    /// A Linux cooked header.
    Cooked(CookedHeader),
}

/// An IPv4 or IPv6 header.
pub enum IpHeader {
    /// IPv4.
    V4(Ipv4Header),
    /// IPv6.
    V6(Ipv6Header),
}

/// The network layer of a packet.
pub enum Network {
    /// IPv4 or IPv6.
    Ip(IpHeader),
    /// An ARP message; no transport layer follows.
    Arp(Arp),
}

/// The transport layer of a packet.
pub enum Transport {
    /// TCP.
    Tcp(TcpHeader),
    /// UDP.
    Udp(UdpHeader),
    /// ICMP over IPv4.
    Icmp(Icmp),
    /// ICMPv6.
    Icmpv6(Icmp),
    /// Any other IP protocol, by number; its bytes are the payload.
    Other(u8),
}

/// One parsed frame, borrowing its payload from the captured bytes.
pub struct Packet<'a> {
    /// The link layer.
    pub link: Link,
    /// `None` for frames that are neither IP nor ARP, or whose network header was cut.
    pub network: Option<Network>,
    /// `None` for later fragments, ARP, non-IP frames, or a cut transport header.
    pub transport: Option<Transport>,
    /// Bytes after the last parsed header, trimmed to the declared IP length.
    pub payload: &'a [u8],
    /// Whether a header was cut off by the capture; only [`Packet::parse_partial`] sets it.
    pub cut: bool,
    /// Length of the whole frame on the wire.
    ///
    /// Parsing sets it to the number of bytes given; for a frame the capture cut
    /// short, set it to the original length.
    pub wire_len: usize,
    captured: usize,
    // Payload bytes the headers declare beyond those captured.
    absent: usize,
}

/// Protocol and socket addresses of a TCP or UDP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoints {
    /// IP protocol number: 6 for TCP, 17 for UDP.
    pub protocol: u8,
    /// Source address and port.
    pub src: SocketAddr,
    /// Destination address and port.
    pub dst: SocketAddr,
}

enum Next {
    Ipv4,
    Ipv6,
    Arp,
    Other,
}

impl Next {
    fn from_ethertype(ethertype: u16) -> Next {
        match ethertype {
            ETHERTYPE_IPV4 => Next::Ipv4,
            ETHERTYPE_IPV6 => Next::Ipv6,
            ETHERTYPE_ARP => Next::Arp,
            _ => Next::Other,
        }
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Strict,
    Partial,
}

impl Mode {
    // In partial mode a truncated header is expected: the capture cut the frame.
    fn tolerate(self, err: YeyoError) -> Result<(), YeyoError> {
        match (self, &err) {
            (Mode::Partial, YeyoError::Truncated { .. }) => Ok(()),
            _ => Err(err),
        }
    }
}

impl<'a> Packet<'a> {
    /// Parses a frame from its link layer to its payload.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] or [`YeyoError::Malformed`], naming the first broken
    /// layer.
    ///
    /// # Examples
    ///
    /// ```
    /// use yeyo::packet::{Packet, Transport};
    /// use yeyo::packet::link::LinkType;
    ///
    /// // A raw IPv4 + UDP packet from 10.0.0.1:5353 to 10.0.0.2:53 carrying "hi".
    /// let mut bytes = vec![0x45, 0, 0, 30, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
    /// bytes.extend_from_slice(&[0x14, 0xe9, 0, 53, 0, 10, 0, 0, b'h', b'i']);
    ///
    /// let packet = Packet::parse(LinkType::Raw, &bytes)?;
    /// assert!(matches!(packet.transport, Some(Transport::Udp(_))));
    /// assert_eq!(packet.payload, b"hi");
    ///
    /// assert!(Packet::parse(LinkType::Raw, &bytes[..10]).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn parse(link_type: LinkType, bytes: &'a [u8]) -> Result<Packet<'a>, YeyoError> {
        layers(link_type, bytes, Mode::Strict)
    }

    /// Like [`parse`](Self::parse), for a frame the capture cut short.
    ///
    /// Use it when fewer bytes were captured than were on the wire (a small
    /// snaplen). A header that runs off the end is kept as far as it goes instead of
    /// failing: TCP keeps its ports and flags, ICMP its type and code, and other
    /// layers are `None`. The packet then has [`cut`](Packet::cut) set and an empty
    /// payload.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Malformed`] as for `parse`, and [`YeyoError::Truncated`] when
    /// even the link header is cut.
    ///
    /// # Examples
    ///
    /// ```
    /// use yeyo::packet::Packet;
    /// use yeyo::packet::link::LinkType;
    ///
    /// // A raw IPv4 + UDP packet cut after 25 bytes, inside the UDP header.
    /// let bytes = [
    ///     0x45, 0, 0, 30, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ///     0x14, 0xe9, 0, 53, 0,
    /// ];
    ///
    /// assert!(Packet::parse(LinkType::Raw, &bytes).is_err());
    /// let packet = Packet::parse_partial(LinkType::Raw, &bytes)?;
    /// assert!(packet.cut);
    /// assert!(packet.ip().is_some());
    /// assert!(packet.transport.is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn parse_partial(link_type: LinkType, bytes: &'a [u8]) -> Result<Packet<'a>, YeyoError> {
        layers(link_type, bytes, Mode::Partial)
    }
}

fn layers(link_type: LinkType, bytes: &[u8], mode: Mode) -> Result<Packet<'_>, YeyoError> {
    let (link, network, link_len) = match link_type {
        LinkType::Ethernet => {
            let eth = EthernetHeader::parse(bytes)?;
            let network = Next::from_ethertype(eth.ethertype);
            let len = eth.header_len;
            (Link::Ethernet(eth), network, len)
        }
        LinkType::Loopback => {
            if bytes.len() < LOOPBACK_HEADER_LEN {
                return Err(YeyoError::Truncated {
                    layer: Layer::Loopback,
                    needed: LOOPBACK_HEADER_LEN,
                    got: bytes.len(),
                });
            }
            // The loopback family field is in host byte order and its values differ per OS,
            // so the IP version nibble is the reliable signal.
            let network = ip_by_version(&bytes[LOOPBACK_HEADER_LEN..]);
            (Link::Loopback, network, LOOPBACK_HEADER_LEN)
        }
        LinkType::Raw => (Link::Raw, ip_by_version(bytes), 0),
        LinkType::Cooked => cooked(CookedHeader::parse_v1(bytes)?),
        LinkType::Cooked2 => cooked(CookedHeader::parse_v2(bytes)?),
    };

    let after_link = &bytes[link_len..];

    let parsed = match network {
        Next::Ipv4 => Ipv4Header::parse(after_link).map(IpHeader::V4),
        Next::Ipv6 => Ipv6Header::parse(after_link).map(IpHeader::V6),
        Next::Arp => {
            let network = match Arp::parse(after_link) {
                Ok(arp) => Some(Network::Arp(arp)),
                Err(err) => {
                    mode.tolerate(err)?;
                    return Ok(cut_short(bytes.len(), link, None, None));
                }
            };
            return Ok(Packet {
                link,
                network,
                transport: None,
                payload: &[],
                cut: false,
                wire_len: bytes.len(),
                captured: bytes.len(),
                absent: 0,
            });
        }
        Next::Other => {
            return Ok(Packet {
                link,
                network: None,
                transport: None,
                payload: after_link,
                cut: false,
                wire_len: bytes.len(),
                captured: bytes.len(),
                absent: 0,
            });
        }
    };
    let ip = match parsed {
        Ok(ip) => ip,
        Err(err) => {
            mode.tolerate(err)?;
            return Ok(cut_short(bytes.len(), link, None, None));
        }
    };

    // Trim to the declared IP length so Ethernet padding never reaches the payload.
    let datagram = &after_link[..ip.datagram_len(after_link.len())];
    let ip_payload = &datagram[ip.header_len()..];

    // Only the first fragment carries the transport header.
    if ip.is_later_fragment() {
        return Ok(Packet {
            link,
            network: Some(Network::Ip(ip)),
            transport: None,
            payload: ip_payload,
            cut: false,
            wire_len: bytes.len(),
            captured: bytes.len(),
            absent: 0,
        });
    }

    let parsed = match ip.protocol() {
        PROTO_TCP => TcpHeader::parse(ip_payload).map(|tcp| {
            let payload = &ip_payload[tcp.header_len..];
            (Transport::Tcp(tcp), payload)
        }),
        PROTO_UDP => UdpHeader::parse(ip_payload).map(|udp| {
            // Bytes past the UDP length are not UDP data; a snaplen cut can also end it early.
            let end = usize::from(udp.length).min(ip_payload.len());
            (Transport::Udp(udp), &ip_payload[udp::HEADER_LEN..end])
        }),
        PROTO_ICMP => Icmp::parse(Version::V4, ip_payload).map(|icmp| {
            let payload = &ip_payload[icmp.header_len..];
            (Transport::Icmp(icmp), payload)
        }),
        PROTO_ICMPV6 => Icmp::parse(Version::V6, ip_payload).map(|icmp| {
            let payload = &ip_payload[icmp.header_len..];
            (Transport::Icmpv6(icmp), payload)
        }),
        other => Ok((Transport::Other(other), ip_payload)),
    };

    match parsed {
        Ok((transport, payload)) => Ok(Packet {
            absent: absent(&ip, &transport, payload.len()),
            link,
            network: Some(Network::Ip(ip)),
            transport: Some(transport),
            payload,
            cut: false,
            wire_len: bytes.len(),
            captured: bytes.len(),
        }),
        Err(err) => {
            mode.tolerate(err)?;
            let transport = fixed_transport(ip.protocol(), ip_payload);
            let absent = transport
                .as_ref()
                .map_or(0, |transport| absent(&ip, transport, 0));
            let packet = cut_short(bytes.len(), link, Some(Network::Ip(ip)), transport);
            Ok(Packet { absent, ..packet })
        }
    }
}

// How much of a TCP segment's declared data isn't in the captured bytes.
fn absent(ip: &IpHeader, transport: &Transport, held: usize) -> usize {
    match transport {
        Transport::Tcp(tcp) => ip
            .datagram_len(usize::MAX)
            .saturating_sub(ip.header_len() + tcp.header_len + held),
        _ => 0,
    }
}

fn cooked(header: CookedHeader) -> (Link, Next, usize) {
    let network = header.ethertype().map_or(Next::Other, Next::from_ethertype);
    let len = header.header_len;
    (Link::Cooked(header), network, len)
}

fn cut_short<'a>(
    captured: usize,
    link: Link,
    network: Option<Network>,
    transport: Option<Transport>,
) -> Packet<'a> {
    Packet {
        link,
        network,
        transport,
        payload: &[],
        cut: true,
        wire_len: captured,
        captured,
        absent: 0,
    }
}

// What can still be read from a transport header the capture cut short.
fn fixed_transport(protocol: u8, bytes: &[u8]) -> Option<Transport> {
    match protocol {
        PROTO_TCP => TcpHeader::parse_fixed(bytes).ok().map(Transport::Tcp),
        PROTO_ICMP => Icmp::parse_fixed(Version::V4, bytes).map(Transport::Icmp),
        PROTO_ICMPV6 => Icmp::parse_fixed(Version::V6, bytes).map(Transport::Icmpv6),
        _ => None,
    }
}

impl Packet<'_> {
    /// The IP header, if the network layer is IPv4 or IPv6.
    pub fn ip(&self) -> Option<&IpHeader> {
        match &self.network {
            Some(Network::Ip(ip)) => Some(ip),
            _ => None,
        }
    }

    /// TCP payload bytes that were on the wire but not captured, because of the snaplen.
    pub fn missing(&self) -> usize {
        // A header can declare any length; only what the capture really cut counts.
        self.absent.min(self.wire_len.saturating_sub(self.captured))
    }

    /// The ARP message, if this is ARP.
    pub fn arp(&self) -> Option<&Arp> {
        match &self.network {
            Some(Network::Arp(arp)) => Some(arp),
            _ => None,
        }
    }

    /// Protocol and both socket addresses, for TCP and UDP packets only.
    pub fn endpoints(&self) -> Option<Endpoints> {
        let ip = self.ip()?;
        let (src_port, dst_port) = match self.transport.as_ref()? {
            Transport::Tcp(tcp) => (tcp.src_port, tcp.dst_port),
            Transport::Udp(udp) => (udp.src_port, udp.dst_port),
            Transport::Icmp(_) | Transport::Icmpv6(_) | Transport::Other(_) => return None,
        };
        Some(Endpoints {
            protocol: ip.protocol(),
            src: SocketAddr::new(ip.src(), src_port),
            dst: SocketAddr::new(ip.dst(), dst_port),
        })
    }
}

impl IpHeader {
    /// Source address.
    pub fn src(&self) -> IpAddr {
        match self {
            IpHeader::V4(h) => IpAddr::V4(h.src),
            IpHeader::V6(h) => IpAddr::V6(h.src),
        }
    }

    /// Destination address.
    pub fn dst(&self) -> IpAddr {
        match self {
            IpHeader::V4(h) => IpAddr::V4(h.dst),
            IpHeader::V6(h) => IpAddr::V6(h.dst),
        }
    }

    /// Protocol after the IP header (after any extension headers for IPv6).
    pub fn protocol(&self) -> u8 {
        match self {
            IpHeader::V4(h) => h.protocol,
            IpHeader::V6(h) => h.protocol,
        }
    }

    /// Whether this is a fragment after the first, which carries no transport header.
    pub fn is_later_fragment(&self) -> bool {
        match self {
            IpHeader::V4(h) => h.fragment_offset > 0,
            IpHeader::V6(h) => h.fragment.is_some_and(|f| f.offset > 0),
        }
    }

    fn header_len(&self) -> usize {
        match self {
            IpHeader::V4(h) => h.header_len,
            IpHeader::V6(h) => h.header_len,
        }
    }

    fn datagram_len(&self, captured: usize) -> usize {
        let declared = match self {
            IpHeader::V4(h) => usize::from(h.total_length),
            // Zero means a jumbogram (RFC 2675) or an offloaded capture; trust `captured`.
            IpHeader::V6(h) if h.payload_length == 0 => captured,
            IpHeader::V6(h) => ipv6::HEADER_LEN + usize::from(h.payload_length),
        };
        declared.min(captured)
    }
}

// Anything that isn't version 6 goes to the IPv4 parser, which reports the bad version.
fn ip_by_version(bytes: &[u8]) -> Next {
    if !bytes.is_empty() && bytes[0] >> 4 == IP_VERSION_6 {
        Next::Ipv6
    } else {
        Next::Ipv4
    }
}
