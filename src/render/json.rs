use super::text::is_hidden;
use crate::dissect::{App, Data, Dns, Http};
use crate::error::YeyoError;
use crate::packet::arp::Operation;
use crate::packet::ethernet::VlanTag;
use crate::packet::icmp::Icmp;
use crate::packet::tcp::TcpFlags;
use crate::packet::{Link, Packet, Transport};
use std::fmt::Display;
use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

const FLAG_NAMES: [(TcpFlags, &str); 8] = [
    (TcpFlags::FIN, "FIN"),
    (TcpFlags::SYN, "SYN"),
    (TcpFlags::RST, "RST"),
    (TcpFlags::PSH, "PSH"),
    (TcpFlags::ACK, "ACK"),
    (TcpFlags::URG, "URG"),
    (TcpFlags::ECE, "ECE"),
    (TcpFlags::CWR, "CWR"),
];

/// Writes one JSON object per packet, each on its own line.
#[derive(Debug)]
pub struct Json<W> {
    out: W,
}

/// What the capture says about a packet, whatever its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// Position in the capture, counting from 1.
    pub number: u64,
    /// Capture time, if known.
    pub time: Option<SystemTime>,
    /// Length on the wire.
    pub len: u32,
    /// Bytes captured.
    pub captured: usize,
}

impl<W: Write> Json<W> {
    /// Writes objects to `out`.
    pub fn new(out: W) -> Self {
        Json { out }
    }

    /// Writes one packet; `app` is the message it completed, if any.
    ///
    /// # Errors
    ///
    /// Any write error from `out`.
    pub fn packet(
        &mut self,
        meta: &Meta,
        packet: &Packet<'_>,
        app: Option<&App<'_>>,
    ) -> io::Result<()> {
        let mut object = common(meta);
        link(&mut object, packet);
        network(&mut object, packet);
        transport(&mut object, packet);
        if packet.cut {
            object.raw("cut", true);
        }
        match app {
            Some(App::Http(message)) => object.object("http", |o| http(o, message)),
            Some(App::Dns(message)) => object.object("dns", |o| dns(o, message)),
            Some(App::Tls(hello)) => object.object("tls", |o| {
                o.optional("sni", hello.sni.as_deref());
            }),
            None => {}
        }
        writeln!(self.out, "{}", object.finish())
    }

    /// Writes a frame that couldn't be parsed, with an `error` field.
    ///
    /// # Errors
    ///
    /// Any write error from `out`.
    pub fn bad(&mut self, meta: &Meta, err: &YeyoError) -> io::Result<()> {
        let mut object = common(meta);
        object.text("error", &err.to_string());
        writeln!(self.out, "{}", object.finish())
    }
}

fn common(meta: &Meta) -> Object {
    let mut object = Object::new();
    object.raw("number", meta.number);
    let since_epoch = meta.time.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    match since_epoch {
        Some(t) => object.raw("time", format!("{}.{:06}", t.as_secs(), t.subsec_micros())),
        None => object.raw("time", "null"),
    }
    object.raw("len", meta.len);
    object.raw("captured", meta.captured);
    object
}

fn link(object: &mut Object, packet: &Packet<'_>) {
    let (vlans, ethertype): (&[VlanTag], _) = match &packet.link {
        Link::Ethernet(eth) => (&eth.vlans, Some(eth.ethertype)),
        Link::Cooked(header) => (&header.vlans, header.ethertype()),
        Link::Loopback | Link::Raw => (&[], None),
    };
    if !vlans.is_empty() {
        object.array("vlans", vlans.iter().map(|tag| tag.id.to_string()));
    }
    // Only worth saying when nothing after it says what the packet is.
    if packet.network.is_none()
        && let Some(ethertype) = ethertype
    {
        object.raw("ethertype", ethertype);
    }
}

fn network(object: &mut Object, packet: &Packet<'_>) {
    if let Some(ip) = packet.ip() {
        let endpoints = packet.endpoints();
        object.text("src", &ip.src().to_string());
        if let Some(endpoints) = endpoints {
            object.raw("src_port", endpoints.src.port());
        }
        object.text("dst", &ip.dst().to_string());
        if let Some(endpoints) = endpoints {
            object.raw("dst_port", endpoints.dst.port());
        }
        object.text("protocol", protocol_name(ip.protocol()));
        object.raw("ip_protocol", ip.protocol());
        if ip.is_later_fragment() {
            object.raw("fragment", true);
        }
    } else if let Some(arp) = packet.arp() {
        object.text("src", &arp.sender_ip.to_string());
        object.text("dst", &arp.target_ip.to_string());
        object.text("protocol", "ARP");
        let operation = match arp.operation {
            Operation::Request => 1,
            Operation::Reply => 2,
            Operation::Other(code) => code,
        };
        object.object("arp", |o| {
            o.raw("operation", operation);
            o.text("sender_mac", &super::summary::mac(&arp.sender_mac));
            o.text("target_mac", &super::summary::mac(&arp.target_mac));
        });
    } else {
        object.text("protocol", "other");
    }
}

fn protocol_name(number: u8) -> &'static str {
    match number {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "other",
    }
}

fn transport(object: &mut Object, packet: &Packet<'_>) {
    match &packet.transport {
        Some(Transport::Tcp(tcp)) => object.object("tcp", |o| {
            let flags = FLAG_NAMES
                .iter()
                .filter(|(flag, _)| tcp.flags.contains(*flag))
                .map(|(_, name)| quote(name));
            o.array("flags", flags);
            o.raw("seq", tcp.seq);
            o.raw("ack", tcp.ack);
            o.raw("window", tcp.window);
        }),
        Some(Transport::Icmp(message)) => object.object("icmp", |o| icmp(o, message)),
        Some(Transport::Icmpv6(message)) => object.object("icmpv6", |o| icmp(o, message)),
        Some(Transport::Udp(_) | Transport::Other(_)) | None => {}
    }
    object.raw("payload_len", packet.payload.len());
}

fn icmp(object: &mut Object, message: &Icmp) {
    object.raw("type", message.kind);
    object.raw("code", message.code);
    object.optional("name", message.name());
    if let Some(echo) = message.echo {
        object.raw("id", echo.id);
        object.raw("seq", echo.seq);
    }
}

fn http(object: &mut Object, message: &Http<'_>) {
    match message {
        Http::Request {
            method,
            path,
            version,
            ..
        } => {
            object.text("method", method);
            object.text("uri", path);
            object.text("version", version);
        }
        Http::Response {
            version,
            status,
            reason,
            ..
        } => {
            object.raw("code", status);
            object.text("reason", reason);
            object.text("version", version);
        }
    }
    object.optional("host", message.host());
    let headers = message.headers().iter().map(|header| {
        let mut object = Object::new();
        object.text("name", header.name);
        object.text("value", header.value);
        object.finish()
    });
    object.array("headers", headers);
}

fn dns(object: &mut Object, message: &Dns) {
    object.raw("id", message.id);
    object.raw("response", message.response);
    object.text("rcode", &message.rcode.to_string());
    let questions = message.questions.iter().map(|question| {
        let mut object = Object::new();
        object.text("name", &question.name);
        object.text("type", &question.kind.to_string());
        object.finish()
    });
    object.array("questions", questions);
    let answers = message.answers.iter().map(|answer| {
        let mut object = Object::new();
        object.text("name", &answer.name);
        object.text("type", &answer.kind.to_string());
        object.raw("ttl", answer.ttl);
        if answer.data != Data::Other {
            object.text("data", &answer.data.to_string());
        }
        object.finish()
    });
    object.array("answers", answers);
}

/// A JSON object being written, one field at a time.
struct Object {
    text: String,
}

impl Object {
    fn new() -> Self {
        Object {
            text: "{".to_string(),
        }
    }

    fn finish(mut self) -> String {
        self.text.push('}');
        self.text
    }

    /// Adds a value whose text is already JSON, such as a number.
    fn raw(&mut self, key: &str, value: impl Display) {
        if self.text.len() > 1 {
            self.text.push(',');
        }
        self.text.push_str(&format!("\"{key}\":{value}"));
    }

    fn text(&mut self, key: &str, value: &str) {
        self.raw(key, quote(value));
    }

    fn optional(&mut self, key: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.text(key, value);
        }
    }

    fn array(&mut self, key: &str, values: impl Iterator<Item = String>) {
        let values: Vec<String> = values.collect();
        self.raw(key, format!("[{}]", values.join(",")));
    }

    fn object(&mut self, key: &str, fill: impl FnOnce(&mut Object)) {
        let mut inner = Object::new();
        fill(&mut inner);
        self.raw(key, inner.finish());
    }
}

/// A JSON string; characters that could affect a terminal are escaped too.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // Line separators end a line in some readers, which would split the object.
            c if is_hidden(c) || matches!(c, '\u{2028}' | '\u{2029}') => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
