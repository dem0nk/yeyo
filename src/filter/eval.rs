use super::{Expr, Field, Filter, Op, Value};
use crate::dissect::{App, Data, dissect};
use crate::packet::tcp::TcpFlags;
use crate::packet::{Packet, Transport};
use std::net::IpAddr;

enum Got<'a> {
    Ip(IpAddr),
    Num(u32),
    Text(&'a str),
}

struct Context<'c> {
    packet: &'c Packet<'c>,
    app: Option<&'c App<'c>>,
}

impl Filter {
    /// Whether `packet` passes this filter.
    ///
    /// The payload is only dissected, one packet at a time, when the filter uses
    /// an application field (`http`, `dns`, `tls`). A field the packet doesn't
    /// have makes its comparison false.
    pub fn matches(&self, packet: &Packet<'_>) -> bool {
        // Dissecting is the costly part, so it only runs when the filter needs it.
        let app = if self.uses_app { dissect(packet) } else { None };
        self.matches_app(packet, app.as_ref())
    }

    /// Whether `packet` passes, given what was already dissected from it.
    ///
    /// For callers that run a [`Dissector`](crate::dissect::Dissector), so that a
    /// ClientHello joined from several segments is seen.
    pub fn matches_app(&self, packet: &Packet<'_>, app: Option<&App<'_>>) -> bool {
        eval(&self.expr, &Context { packet, app })
    }
}

fn eval(expr: &Expr, context: &Context) -> bool {
    match expr {
        Expr::Has(field) => has(*field, context),
        Expr::Cmp(field, op, value) => compare(*field, *op, value, &values(*field, context)),
        Expr::Not(inner) => !eval(inner, context),
        Expr::And(left, right) => eval(left, context) && eval(right, context),
        Expr::Or(left, right) => eval(left, context) || eval(right, context),
    }
}

fn has(field: Field, context: &Context) -> bool {
    let packet = context.packet;
    match field {
        Field::Ip => packet.ip().is_some(),
        Field::Tcp => matches!(packet.transport, Some(Transport::Tcp(_))),
        Field::Udp => matches!(packet.transport, Some(Transport::Udp(_))),
        Field::Arp => packet.arp().is_some(),
        Field::Icmp => matches!(packet.transport, Some(Transport::Icmp(_))),
        Field::Icmpv6 => matches!(packet.transport, Some(Transport::Icmpv6(_))),
        Field::Http => matches!(context.app, Some(App::Http(_))),
        Field::Dns => matches!(context.app, Some(App::Dns(_))),
        Field::Tls => matches!(context.app, Some(App::Tls(_))),
        _ => !values(field, context).is_empty(),
    }
}

fn values<'c>(field: Field, context: &Context<'c>) -> Vec<Got<'c>> {
    let packet = context.packet;
    let ip = packet.ip();
    let ports = |want_tcp: bool| match (&packet.transport, want_tcp) {
        (Some(Transport::Tcp(tcp)), true) => Some((tcp.src_port.into(), tcp.dst_port.into())),
        (Some(Transport::Udp(udp)), false) => Some((udp.src_port.into(), udp.dst_port.into())),
        _ => None,
    };
    let flag = |flag: TcpFlags| match &packet.transport {
        Some(Transport::Tcp(tcp)) => vec![Got::Num(tcp.flags.contains(flag).into())],
        _ => Vec::new(),
    };
    let app = context.app;
    let http = match app {
        Some(App::Http(http)) => Some(http),
        _ => None,
    };
    let dns = match app {
        Some(App::Dns(dns)) => Some(dns),
        _ => None,
    };
    match field {
        // A length past u32 can't come from a capture; saturate rather than wrap.
        Field::FrameLen => vec![Got::Num(u32::try_from(packet.wire_len).unwrap_or(u32::MAX))],
        Field::TcpSyn => flag(TcpFlags::SYN),
        Field::TcpAck => flag(TcpFlags::ACK),
        Field::TcpFin => flag(TcpFlags::FIN),
        Field::TcpReset => flag(TcpFlags::RST),
        Field::TcpPush => flag(TcpFlags::PSH),
        Field::IpSrc => ip.map(|ip| Got::Ip(ip.src())).into_iter().collect(),
        Field::IpDst => ip.map(|ip| Got::Ip(ip.dst())).into_iter().collect(),
        Field::IpAddr => ip
            .map(|ip| vec![Got::Ip(ip.src()), Got::Ip(ip.dst())])
            .unwrap_or_default(),
        Field::IpProto => ip
            .map(|ip| Got::Num(ip.protocol().into()))
            .into_iter()
            .collect(),
        Field::TcpPort | Field::UdpPort => ports(field == Field::TcpPort)
            .map(|(src, dst)| vec![Got::Num(src), Got::Num(dst)])
            .unwrap_or_default(),
        Field::TcpSrcPort | Field::UdpSrcPort => ports(field == Field::TcpSrcPort)
            .map(|(src, _)| Got::Num(src))
            .into_iter()
            .collect(),
        Field::TcpDstPort | Field::UdpDstPort => ports(field == Field::TcpDstPort)
            .map(|(_, dst)| Got::Num(dst))
            .into_iter()
            .collect(),
        Field::IcmpType => match &packet.transport {
            Some(Transport::Icmp(icmp)) => vec![Got::Num(icmp.kind.into())],
            _ => Vec::new(),
        },
        Field::Icmpv6Type => match &packet.transport {
            Some(Transport::Icmpv6(icmp)) => vec![Got::Num(icmp.kind.into())],
            _ => Vec::new(),
        },
        Field::HttpMethod => http
            .and_then(|http| http.method())
            .map(Got::Text)
            .into_iter()
            .collect(),
        Field::HttpUri => http
            .and_then(|http| http.path())
            .map(Got::Text)
            .into_iter()
            .collect(),
        Field::HttpCode => http
            .and_then(|http| http.status())
            .map(|status| Got::Num(status.into()))
            .into_iter()
            .collect(),
        Field::HttpHost => http
            .and_then(|http| http.host())
            .map(Got::Text)
            .into_iter()
            .collect(),
        Field::DnsQryName => dns
            .map(|dns| {
                dns.questions
                    .iter()
                    .map(|question| Got::Text(&question.name))
                    .collect()
            })
            .unwrap_or_default(),
        Field::DnsResponse => dns
            .map(|dns| Got::Num(dns.response.into()))
            .into_iter()
            .collect(),
        Field::DnsA | Field::DnsAaaa => dns
            .map(|dns| {
                dns.answers
                    .iter()
                    .filter_map(|answer| match (field, &answer.data) {
                        (Field::DnsA, Data::A(ip)) => Some(Got::Ip(IpAddr::V4(*ip))),
                        (Field::DnsAaaa, Data::Aaaa(ip)) => Some(Got::Ip(IpAddr::V6(*ip))),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        Field::TlsSni => match app {
            Some(App::Tls(hello)) => hello.sni.as_deref().map(Got::Text).into_iter().collect(),
            _ => Vec::new(),
        },
        Field::Ip
        | Field::Tcp
        | Field::Udp
        | Field::Arp
        | Field::Icmp
        | Field::Icmpv6
        | Field::Http
        | Field::Dns
        | Field::Tls => Vec::new(),
    }
}

fn compare(field: Field, op: Op, want: &Value, got: &[Got]) -> bool {
    // A field the packet doesn't have never matches, for '!=' too.
    if got.is_empty() {
        return false;
    }
    match op {
        // Two-sided fields like ip.addr: '!=' means neither side equals the value.
        Op::Ne => got.iter().all(|got| !test(field, Op::Eq, want, got)),
        _ => got.iter().any(|got| test(field, op, want, got)),
    }
}

fn test(field: Field, op: Op, want: &Value, got: &Got) -> bool {
    match (want, got) {
        (Value::Net(net), Got::Ip(ip)) => net.contains(*ip),
        (Value::Num(want), Got::Num(got)) => match op {
            Op::Eq | Op::Ne => got == want,
            Op::Contains => false,
            Op::Gt => got > want,
            Op::Lt => got < want,
            Op::Ge => got >= want,
            Op::Le => got <= want,
        },
        // Host names are case-insensitive; methods and URIs are not.
        (Value::Text(want), Got::Text(got)) => match (op, field.is_name()) {
            (Op::Contains, true) => got
                .to_ascii_lowercase()
                .contains(&want.to_ascii_lowercase()),
            (Op::Contains, false) => got.contains(want.as_str()),
            (_, true) => got.eq_ignore_ascii_case(want),
            (_, false) => got == want,
        },
        _ => false,
    }
}
