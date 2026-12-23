//! The `-Y` display-filter language: lexing, parsing and matching.
//!
//! [`Filter::parse`] turns an expression like
//! `ip.addr == 10.0.0.0/8 && tcp.port == 443` into an [`Expr`] tree, and
//! [`Filter::matches`] tests it against a [`Packet`](crate::packet::Packet).

mod eval;
mod lexer;
mod parser;

pub use lexer::MAX_LEN;

use crate::error::YeyoError;
use std::net::IpAddr;

/// A parsed `-Y` display filter, ready to match packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    text: String,
    expr: Expr,
    uses_app: bool,
}

/// A display-filter expression tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// The packet has this field or protocol, e.g. `tcp`.
    Has(Field),
    /// A field compared with a value, e.g. `tcp.port == 80`.
    Cmp(Field, Op, Value),
    /// Negation: `!expr`.
    Not(Box<Expr>),
    /// Both sides match: `a && b`.
    And(Box<Expr>, Box<Expr>),
    /// Either side matches: `a || b`.
    Or(Box<Expr>, Box<Expr>),
}

/// A field a filter can test, named as in the filter text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// `frame.len`: length of the whole frame on the wire.
    FrameLen,
    /// `ip`: an IPv4 or IPv6 packet.
    Ip,
    /// `ip.src`: source address.
    IpSrc,
    /// `ip.dst`: destination address.
    IpDst,
    /// `ip.addr`: source or destination address.
    IpAddr,
    /// `ip.proto`: protocol after the IP header, e.g. 6 for TCP.
    IpProto,
    /// `tcp`: a TCP segment.
    Tcp,
    /// `tcp.port`: source or destination port.
    TcpPort,
    /// `tcp.srcport`: source port.
    TcpSrcPort,
    /// `tcp.dstport`: destination port.
    TcpDstPort,
    /// `tcp.flags.syn`: 1 if the SYN flag is set, else 0.
    TcpSyn,
    /// `tcp.flags.ack`: 1 if the ACK flag is set, else 0.
    TcpAck,
    /// `tcp.flags.fin`: 1 if the FIN flag is set, else 0.
    TcpFin,
    /// `tcp.flags.reset`: 1 if the RST flag is set, else 0.
    TcpReset,
    /// `tcp.flags.push`: 1 if the PSH flag is set, else 0.
    TcpPush,
    /// `udp`: a UDP datagram.
    Udp,
    /// `udp.port`: source or destination port.
    UdpPort,
    /// `udp.srcport`: source port.
    UdpSrcPort,
    /// `udp.dstport`: destination port.
    UdpDstPort,
    /// `arp`: an ARP message.
    Arp,
    /// `icmp`: an ICMP message over IPv4.
    Icmp,
    /// `icmp.type`: ICMP type.
    IcmpType,
    /// `icmpv6`: an ICMPv6 message.
    Icmpv6,
    /// `icmpv6.type`: ICMPv6 type.
    Icmpv6Type,
    /// `http`: a payload that starts with an HTTP/1.x message.
    Http,
    /// `http.request.method`: request method, case-sensitive.
    HttpMethod,
    /// `http.request.uri`: request target with its query string, case-sensitive.
    HttpUri,
    /// `http.response.code`: status code of a response.
    HttpCode,
    /// `http.host`: `Host` header, case-insensitive.
    HttpHost,
    /// `dns`: a DNS, mDNS or LLMNR message.
    Dns,
    /// `dns.qry.name`: a name asked about, case-insensitive.
    DnsQryName,
    /// `dns.flags.response`: 1 for a response, 0 for a query.
    DnsResponse,
    /// `dns.a`: an IPv4 address in an answer.
    DnsA,
    /// `dns.aaaa`: an IPv6 address in an answer.
    DnsAaaa,
    /// `tls`: a TLS ClientHello.
    Tls,
    /// `tls.sni`: the server name in a ClientHello, case-insensitive.
    TlsSni,
}

/// A comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `==`; on two-sided fields, either side equals the value.
    Eq,
    /// `!=`; on two-sided fields, neither side equals the value.
    Ne,
    /// `>`
    Gt,
    /// `<`
    Lt,
    /// `>=`
    Ge,
    /// `<=`
    Le,
    /// `contains`: the text has the value somewhere in it.
    Contains,
}

/// The right-hand side of a comparison, already checked against the field's type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An address or CIDR network.
    Net(Net),
    /// A port, length, flag or other number.
    Num(u32),
    /// An HTTP method or URI, host name, DNS name or server name.
    Text(String),
}

/// An IP network: an address and a prefix length, e.g. `10.0.0.0/8`.
///
/// A single address has a full-length prefix (`/32` or `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Filter {
    /// Parses a display-filter expression.
    ///
    /// # Errors
    ///
    /// [`YeyoError::DisplayFilter`] with the 1-based column and the reason, e.g. for
    /// an unknown field, a value of the wrong type, an expression longer than 1024
    /// characters or nesting deeper than 32 levels.
    ///
    /// # Examples
    ///
    /// ```
    /// use yeyo::filter::Filter;
    /// use yeyo::packet::Packet;
    /// use yeyo::packet::link::LinkType;
    ///
    /// let filter = Filter::parse("tcp.port == 80 && ip.src == 10.0.0.0/8")?;
    ///
    /// // A raw IPv4 + TCP SYN from 10.0.0.1:51000 to 10.0.0.2:80.
    /// let mut bytes = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
    /// bytes.extend_from_slice(&[0xc7, 0x38, 0, 80, 0, 0, 0, 0, 0, 0, 0, 0]);
    /// bytes.extend_from_slice(&[0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
    /// let packet = Packet::parse(LinkType::Raw, &bytes)?;
    /// assert!(filter.matches(&packet));
    ///
    /// assert!(Filter::parse("tcp.port == 99999").is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn parse(expr: &str) -> Result<Filter, YeyoError> {
        let parsed = lexer::tokenize(expr).and_then(|tokens| parser::parse(&tokens, expr));
        match parsed {
            Ok(tree) => Ok(Filter {
                text: expr.to_string(),
                uses_app: tree.uses_app(),
                expr: tree,
            }),
            Err((column, reason)) => Err(YeyoError::DisplayFilter {
                expr: expr.to_string(),
                column,
                reason,
            }),
        }
    }

    /// The expression exactly as given.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The parsed expression tree.
    pub fn expr(&self) -> &Expr {
        &self.expr
    }
}

impl Expr {
    fn uses_app(&self) -> bool {
        match self {
            Expr::Has(field) | Expr::Cmp(field, ..) => field.is_app(),
            Expr::Not(inner) => inner.uses_app(),
            Expr::And(left, right) | Expr::Or(left, right) => left.uses_app() || right.uses_app(),
        }
    }
}

impl Field {
    fn is_app(self) -> bool {
        matches!(
            self,
            Field::Http
                | Field::HttpMethod
                | Field::HttpUri
                | Field::HttpCode
                | Field::HttpHost
                | Field::Dns
                | Field::DnsQryName
                | Field::DnsResponse
                | Field::DnsA
                | Field::DnsAaaa
                | Field::Tls
                | Field::TlsSni
        )
    }

    /// Names compare without regard to case; everything else exactly.
    fn is_name(self) -> bool {
        matches!(self, Field::HttpHost | Field::DnsQryName | Field::TlsSni)
    }
}

impl Net {
    /// Builds a network, or `None` if `prefix` is longer than the address (32 or 128 bits).
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Net> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        (prefix <= max).then_some(Net { addr, prefix })
    }

    /// Whether `ip` is in this network; IPv4 and IPv6 never match each other.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    // Shifting by the full width overflows; a /0 prefix matches everything.
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}
