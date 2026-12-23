use super::clock::Clock;
use super::history::{Entry, MAX_PACKETS};
use super::summary::{flags, icmp_text, mac};
use super::text::{printable, wrap};
use super::theme::{self, panel};
use crate::dissect::{App, Http};
use crate::packet::arp::Operation;
use crate::packet::cooked::{CookedHeader, Direction};
use crate::packet::ethernet::VlanTag;
use crate::packet::link::LinkType;
use crate::packet::{IpHeader, Link, Network, Packet, Transport};
use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};
use std::cell::Cell;

const LABEL_WIDTH: usize = 10;
const WIDE_ROW: usize = 16;
const NARROW_ROW: usize = 8;
// Offset, two groups of eight hex bytes and their text.
const WIDE_ROW_COLUMNS: usize = 75;

/// The full-screen view of one packet: its headers, then its bytes.
#[derive(Debug, Default)]
pub(super) struct Detail {
    top: usize,
    // Set while drawing, which only borrows the view, and read by the scroll keys.
    page: Cell<usize>,
    max_top: Cell<usize>,
}

impl Detail {
    pub(super) fn up(&mut self, rows: usize) {
        self.top = self.top.min(self.max_top.get()).saturating_sub(rows);
    }

    pub(super) fn down(&mut self, rows: usize) {
        self.top = self.top.saturating_add(rows).min(self.max_top.get());
    }

    pub(super) fn page(&self) -> usize {
        self.page.get().max(1)
    }

    pub(super) fn draw(
        &self,
        frame: &mut Frame,
        area: Rect,
        entry: Option<&Entry>,
        link_type: LinkType,
        clock: &Clock,
    ) {
        frame.render_widget(Clear, area);
        let title = match entry {
            Some(entry) => format!("packet {}", entry.number),
            None => "packet".to_string(),
        };
        let block = panel(&title).border_style(theme::FOCUS);
        let inner = block.inner(area);
        let Some(entry) = entry else {
            let gone = format!(
                "This packet is no longer kept: only the newest {MAX_PACKETS} packets, up to 64 MiB, are."
            );
            let lines: Vec<Line> = wrap(&gone, usize::from(inner.width))
                .into_iter()
                .map(|row| Line::styled(row, theme::MUTED))
                .collect();
            frame.render_widget(Paragraph::new(lines).block(block), area);
            return;
        };

        let width = usize::from(inner.width);
        let height = usize::from(inner.height);
        let headers = header_rows(&fields(entry, link_type, clock), width);
        let bytes = &entry.frame.data;
        let per_row = if width >= WIDE_ROW_COLUMNS {
            WIDE_ROW
        } else {
            NARROW_ROW
        };
        // One blank row separates the headers from the bytes.
        let hex_start = headers.len() + 1;
        let total = hex_start + bytes.len().div_ceil(per_row);
        self.page.set(height);
        self.max_top.set(total.saturating_sub(height));
        let top = self.top.min(self.max_top.get());

        // Only the visible rows are built, so a 256 KiB packet draws quickly.
        let lines: Vec<Line> = (top..total.min(top + height))
            .map(|index| match index.checked_sub(hex_start) {
                Some(row) => hex_row(bytes, row * per_row, per_row),
                None => headers.get(index).cloned().unwrap_or_default(),
            })
            .collect();
        frame.render_widget(Paragraph::new(lines).block(block), area);
    }
}

type Field = (&'static str, String);

fn header_rows(fields: &[Field], width: usize) -> Vec<Line<'static>> {
    let mut rows = Vec::new();
    for (label, text) in fields {
        // Header values come from the network, so they are cleaned like payloads.
        let text = printable(text.as_bytes()).replace('\n', " ");
        for (index, part) in wrap(&text, width.saturating_sub(LABEL_WIDTH))
            .into_iter()
            .enumerate()
        {
            let label = if index == 0 { *label } else { "" };
            rows.push(Line::from(vec![
                Span::styled(format!("{label:<LABEL_WIDTH$}"), theme::TITLE),
                Span::raw(part),
            ]));
        }
    }
    rows
}

fn hex_row(bytes: &[u8], start: usize, per_row: usize) -> Line<'static> {
    let row = &bytes[start..bytes.len().min(start + per_row)];
    let mut hex = String::new();
    let mut text = String::new();
    for index in 0..per_row {
        if index == NARROW_ROW {
            hex.push(' ');
        }
        match row.get(index) {
            Some(&byte) => {
                hex.push_str(&format!("{byte:02x} "));
                text.push(match byte {
                    b' '..=b'~' => char::from(byte),
                    _ => '.',
                });
            }
            None => hex.push_str("   "),
        }
    }
    Line::from(vec![
        Span::styled(format!("{start:05x}  "), theme::MUTED),
        Span::raw(hex),
        Span::raw(" "),
        Span::styled(text, theme::HINT),
    ])
}

fn fields(entry: &Entry, link_type: LinkType, clock: &Clock) -> Vec<Field> {
    let frame = &entry.frame;
    let mut length = format!("{} bytes", frame.len);
    if (frame.data.len() as u64) < u64::from(frame.len) {
        length.push_str(&format!(", {} captured", frame.data.len()));
    }
    let time = match frame.time {
        Some(_) => format!("{} s", clock.since_start(frame.time)),
        None => "unknown".to_string(),
    };
    let mut out = vec![("Time", time), ("Length", length)];
    let packet = match super::parse(link_type, frame) {
        Ok(packet) => packet,
        Err(e) => {
            out.push(("Broken", e.to_string()));
            return out;
        }
    };
    link(&packet, &mut out);
    network(&packet, &mut out);
    transport(&packet, &mut out);
    if packet.cut {
        out.push(("Cut", "a header ends where the capture stopped".to_string()));
    }
    if let Some(app) = entry.message.app(&packet) {
        application(&app, &mut out);
    }
    out.push(("Payload", format!("{} bytes", packet.payload.len())));
    out
}

fn link(packet: &Packet<'_>, out: &mut Vec<Field>) {
    match &packet.link {
        Link::Ethernet(eth) => {
            out.push((
                "Ethernet",
                format!(
                    "{} > {}, type 0x{:04x}",
                    mac(&eth.src_mac),
                    mac(&eth.dst_mac),
                    eth.ethertype
                ),
            ));
            vlans(&eth.vlans, out);
        }
        Link::Cooked(header) => {
            out.push(("Linux", cooked(header)));
            vlans(&header.vlans, out);
        }
        Link::Loopback => out.push(("Loopback", "4-byte header".to_string())),
        Link::Raw => {}
    }
}

fn cooked(header: &CookedHeader) -> String {
    let direction = match header.direction {
        Direction::Incoming => "incoming".to_string(),
        Direction::Broadcast => "broadcast".to_string(),
        Direction::Multicast => "multicast".to_string(),
        Direction::OtherHost => "to another host".to_string(),
        Direction::Outgoing => "outgoing".to_string(),
        Direction::Unknown(value) => format!("direction {value}"),
    };
    let mut text = format!("{direction}, protocol 0x{:04x}", header.protocol);
    if !header.address.is_empty() {
        text.push_str(&format!(", from {}", mac(&header.address)));
    }
    if let Some(interface) = header.interface {
        text.push_str(&format!(", interface {interface}"));
    }
    text
}

fn vlans(tags: &[VlanTag], out: &mut Vec<Field>) {
    for tag in tags {
        let drop = if tag.drop_eligible {
            ", drop eligible"
        } else {
            ""
        };
        out.push((
            "VLAN",
            format!("id {}, priority {}{drop}", tag.id, tag.priority),
        ));
    }
}

fn network(packet: &Packet<'_>, out: &mut Vec<Field>) {
    match &packet.network {
        Some(Network::Ip(IpHeader::V4(ip))) => {
            let mut text = format!(
                "{} > {}, protocol {}, ttl {}, length {}, id 0x{:04x}",
                ip.src, ip.dst, ip.protocol, ip.ttl, ip.total_length, ip.identification
            );
            if ip.dont_fragment {
                text.push_str(", don't fragment");
            }
            if ip.more_fragments || ip.fragment_offset > 0 {
                text.push_str(&format!(", fragment at {}", ip.fragment_offset));
            }
            out.push(("IPv4", text));
        }
        Some(Network::Ip(IpHeader::V6(ip))) => {
            let mut text = format!(
                "{} > {}, protocol {}, hop limit {}, payload length {}",
                ip.src, ip.dst, ip.protocol, ip.hop_limit, ip.payload_length
            );
            if let Some(fragment) = ip.fragment {
                text.push_str(&format!(
                    ", fragment at {}, id 0x{:08x}",
                    fragment.offset, fragment.identification
                ));
            }
            out.push(("IPv6", text));
        }
        Some(Network::Arp(arp)) => {
            let operation = match arp.operation {
                Operation::Request => "request".to_string(),
                Operation::Reply => "reply".to_string(),
                Operation::Other(code) => format!("operation {code}"),
            };
            out.push((
                "ARP",
                format!(
                    "{operation}, {} ({}) > {} ({})",
                    arp.sender_ip,
                    mac(&arp.sender_mac),
                    arp.target_ip,
                    mac(&arp.target_mac)
                ),
            ));
        }
        None => {}
    }
}

fn transport(packet: &Packet<'_>, out: &mut Vec<Field>) {
    match &packet.transport {
        Some(Transport::Tcp(tcp)) => out.push((
            "TCP",
            format!(
                "{} > {} [{}], seq {}, ack {}, window {}, checksum 0x{:04x}, header {} bytes",
                tcp.src_port,
                tcp.dst_port,
                flags(tcp.flags),
                tcp.seq,
                tcp.ack,
                tcp.window,
                tcp.checksum,
                tcp.header_len
            ),
        )),
        Some(Transport::Udp(udp)) => out.push((
            "UDP",
            format!(
                "{} > {}, length {}, checksum 0x{:04x}",
                udp.src_port, udp.dst_port, udp.length, udp.checksum
            ),
        )),
        Some(Transport::Icmp(icmp)) => out.push((
            "ICMP",
            format!(
                "{}, type {}, code {}",
                icmp_text(icmp),
                icmp.kind,
                icmp.code
            ),
        )),
        Some(Transport::Icmpv6(icmp)) => out.push((
            "ICMPv6",
            format!(
                "{}, type {}, code {}",
                icmp_text(icmp),
                icmp.kind,
                icmp.code
            ),
        )),
        Some(Transport::Other(protocol)) => {
            out.push(("Protocol", format!("{protocol}, not read by yeyo")));
        }
        None => {}
    }
}

fn application(app: &App<'_>, out: &mut Vec<Field>) {
    match app {
        App::Http(http) => {
            let start = match http {
                Http::Request {
                    method,
                    path,
                    version,
                    ..
                } => format!("{method} {path} {version}"),
                Http::Response {
                    version,
                    status,
                    reason,
                    ..
                } => format!("{version} {status} {reason}"),
            };
            out.push(("HTTP", start));
            for header in http.headers() {
                out.push(("", format!("{}: {}", header.name, header.value)));
            }
        }
        App::Dns(dns) => {
            let kind = if dns.response { "response" } else { "query" };
            out.push(("DNS", format!("{kind}, id 0x{:04x}, {}", dns.id, dns.rcode)));
            for question in &dns.questions {
                out.push(("", format!("asks {} {}", question.kind, question.name)));
            }
            for answer in &dns.answers {
                out.push((
                    "",
                    format!(
                        "answer {} {} {}, ttl {}",
                        answer.name, answer.kind, answer.data, answer.ttl
                    ),
                ));
            }
        }
        App::Tls(hello) => {
            let name = hello.sni.as_deref().unwrap_or("no server name");
            out.push(("TLS", format!("ClientHello, {name}")));
        }
    }
}
