use super::escape_byte;
use super::head::Scan;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// UDP or TCP ports that carry DNS messages: DNS, mDNS and LLMNR.
pub const PORTS: [u16; 3] = [53, 5353, 5355];

const HEADER_LEN: usize = 12;
const TCP_PREFIX_LEN: usize = 2;
/// The longest message TCP can carry, with its length prefix.
pub(super) const MAX_TCP_LEN: usize = TCP_PREFIX_LEN + u16::MAX as usize;
// A name is at most 255 bytes on the wire, including the final zero byte.
const MAX_NAME_WIRE: usize = 255;
// Bounds the work and memory a hostile message can cause; real queries ask one
// question, and mDNS a handful.
const MAX_QUESTIONS: usize = 16;
const MAX_ANSWERS: usize = 32;
const OPCODE_QUERY: u16 = 0;
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const POINTER: u8 = 0b11;
const LABEL: u8 = 0b00;

/// A DNS query or response (also mDNS and LLMNR, which share the format).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns {
    /// Transaction ID, shared by a query and its response.
    pub id: u16,
    /// Whether this is a response rather than a query.
    pub response: bool,
    /// Response code; 0 means no error.
    pub rcode: Rcode,
    /// The questions, at most 16.
    pub questions: Vec<Question>,
    /// The answer records that parsed, at most 32, in order.
    pub answers: Vec<Answer>,
}

/// One question: a name and the record type asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The name, dot-separated, with unusual bytes escaped as `\DDD`.
    pub name: String,
    /// The record type asked for.
    pub kind: RecordType,
}

/// One answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The name the record is for.
    pub name: String,
    /// The record type.
    pub kind: RecordType,
    /// Seconds the answer may be cached.
    pub ttl: u32,
    /// The record's data, for the types yeyo reads.
    pub data: Data,
}

/// The data of an answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// An IPv4 address (type A).
    A(Ipv4Addr),
    /// An IPv6 address (type AAAA).
    Aaaa(Ipv6Addr),
    /// The canonical name this name is an alias for (type CNAME).
    Cname(String),
    /// Any other type; its data isn't read.
    Other,
}

/// A DNS record type number, shown by name when it's a common one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordType(pub u16);

/// A DNS response code, shown by name when it's a common one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rcode(pub u8);

impl Dns {
    /// Parses a DNS message as carried by UDP: no length prefix.
    ///
    /// Returns `None` unless the header and every question parse and the message
    /// holds at least one question or answer. Answers are read until the first
    /// one that doesn't parse. Only standard queries (opcode 0) are read.
    pub fn parse(message: &[u8]) -> Option<Dns> {
        let header = message.get(..HEADER_LEN)?;
        let flags = u16::from_be_bytes([header[2], header[3]]);
        if (flags >> 11) & 0xf != OPCODE_QUERY {
            return None;
        }
        let questions_count = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let answers_count = usize::from(u16::from_be_bytes([header[6], header[7]]));
        if questions_count == 0 && answers_count == 0 {
            return None;
        }

        let mut pos = HEADER_LEN;
        let mut questions = Vec::new();
        // Every question is read, even past the cap, to find where the answers start.
        // Each takes at least 5 bytes, so the loop is bounded by the message length.
        for _ in 0..questions_count {
            let (name, next) = name(message, pos)?;
            let kind = u16_at(message, next)?;
            u16_at(message, next + 2)?;
            pos = next + 4;
            if questions.len() < MAX_QUESTIONS {
                questions.push(Question {
                    name,
                    kind: RecordType(kind),
                });
            }
        }

        let mut answers = Vec::new();
        for _ in 0..answers_count.min(MAX_ANSWERS) {
            match answer(message, pos) {
                Some((answer, next)) => {
                    answers.push(answer);
                    pos = next;
                }
                None => break,
            }
        }
        if questions.is_empty() && answers.is_empty() {
            return None;
        }

        Some(Dns {
            id: u16::from_be_bytes([header[0], header[1]]),
            response: flags >> 15 == 1,
            rcode: Rcode((flags & 0xf) as u8),
            questions,
            answers,
        })
    }

    /// Parses a DNS message as carried by TCP: a 2-byte length, then the message.
    ///
    /// Returns `None` if the payload holds less than the length says.
    pub fn parse_tcp(payload: &[u8]) -> Option<Dns> {
        let len = usize::from(u16_at(payload, 0)?);
        Dns::parse(payload.get(2..2 + len)?)
    }
}

/// Whether `stream` starts with a DNS message as TCP carries it, and has all of it.
pub(super) fn scan_tcp(stream: &[u8]) -> Scan<()> {
    let Some(len) = u16_at(stream, 0) else {
        return Scan::More;
    };
    let len = usize::from(len);
    let message = &stream[TCP_PREFIX_LEN..];
    let other_opcode = message
        .get(2)
        .is_some_and(|flags| u16::from(flags >> 3) & 0xf != OPCODE_QUERY);
    if len < HEADER_LEN || other_opcode {
        return Scan::Not;
    }
    match message.get(..len).map(Dns::parse) {
        None => Scan::More,
        Some(None) => Scan::Not,
        Some(Some(_)) => Scan::Done(()),
    }
}

fn answer(message: &[u8], pos: usize) -> Option<(Answer, usize)> {
    let (name, next) = name(message, pos)?;
    let kind = u16_at(message, next)?;
    let ttl = u32::from_be_bytes(message.get(next + 4..next + 8)?.try_into().ok()?);
    let data_len = usize::from(u16_at(message, next + 8)?);
    let start = next + 10;
    let end = start + data_len;
    let bytes = message.get(start..end)?;
    let data = match kind {
        TYPE_A => Data::A(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        TYPE_AAAA => Data::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        TYPE_CNAME => {
            let (cname, after) = self::name(message, start)?;
            if after != end {
                return None;
            }
            Data::Cname(cname)
        }
        _ => Data::Other,
    };
    let answer = Answer {
        name,
        kind: RecordType(kind),
        ttl,
        data,
    };
    Some((answer, end))
}

/// Reads a possibly compressed name at `start`; returns it and the position after it.
fn name(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut pos = start;
    // A pointer must point before everything read so far, so every jump goes
    // further back and a loop of pointers can't run forever.
    let mut limit = start;
    let mut after = None;
    let mut wire = 1;
    loop {
        let len = *message.get(pos)?;
        match len >> 6 {
            LABEL if len == 0 => {
                pos += 1;
                break;
            }
            LABEL => {
                let len = usize::from(len);
                wire += len + 1;
                if wire > MAX_NAME_WIRE {
                    return None;
                }
                let label = message.get(pos + 1..pos + 1 + len)?;
                if !text.is_empty() {
                    text.push('.');
                }
                for &byte in label {
                    if byte == b'.' {
                        text.push_str("\\.");
                    } else {
                        escape_byte(&mut text, byte);
                    }
                }
                pos += 1 + len;
            }
            POINTER => {
                let low = *message.get(pos + 1)?;
                let target = usize::from(len & 0x3f) << 8 | usize::from(low);
                if target >= limit {
                    return None;
                }
                after.get_or_insert(pos + 2);
                limit = target;
                pos = target;
            }
            // 0b01 and 0b10 are reserved label types.
            _ => return None,
        }
    }
    if text.is_empty() {
        text.push('.');
    }
    Some((text, after.unwrap_or(pos)))
}

fn u16_at(bytes: &[u8], pos: usize) -> Option<u16> {
    let pair = bytes.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([pair[0], pair[1]]))
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            1 => "A",
            2 => "NS",
            5 => "CNAME",
            6 => "SOA",
            12 => "PTR",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            33 => "SRV",
            47 => "NSEC",
            64 => "SVCB",
            65 => "HTTPS",
            255 => "ANY",
            // RFC 3597's form for types without a name.
            other => return write!(f, "TYPE{other}"),
        };
        f.write_str(name)
    }
}

impl fmt::Display for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            other => return write!(f, "RCODE{other}"),
        };
        f.write_str(name)
    }
}

impl fmt::Display for Data {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Data::A(ip) => write!(f, "{ip}"),
            Data::Aaaa(ip) => write!(f, "{ip}"),
            Data::Cname(name) => f.write_str(name),
            Data::Other => Ok(()),
        }
    }
}
