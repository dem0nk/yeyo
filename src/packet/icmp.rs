//! ICMP and ICMPv6 messages: type, code, and echo identifier and sequence.

use crate::error::{Layer, YeyoError};

/// Smallest ICMP message: type, code, checksum and a 4-byte rest-of-header.
pub const V4_MIN_LEN: usize = 8;
/// Smallest ICMPv6 message: type, code and checksum.
pub const V6_MIN_LEN: usize = 4;
const ECHO_LEN: usize = 8;

const V4_ECHO_REPLY: u8 = 0;
const V4_ECHO_REQUEST: u8 = 8;
const V6_ECHO_REQUEST: u8 = 128;
const V6_ECHO_REPLY: u8 = 129;

const V4_NAMES: [(u8, &str); 6] = [
    (0, "echo reply"),
    (3, "destination unreachable"),
    (5, "redirect"),
    (8, "echo request"),
    (11, "time exceeded"),
    (12, "parameter problem"),
];
const V6_NAMES: [(u8, &str); 11] = [
    (1, "destination unreachable"),
    (2, "packet too big"),
    (3, "time exceeded"),
    (4, "parameter problem"),
    (128, "echo request"),
    (129, "echo reply"),
    (133, "router solicitation"),
    (134, "router advertisement"),
    (135, "neighbor solicitation"),
    (136, "neighbor advertisement"),
    (137, "redirect"),
];

/// Which ICMP a message belongs to; their type numbers differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// ICMP for IPv4 (protocol 1).
    V4,
    /// ICMPv6 (next header 58).
    V6,
}

/// Identifier and sequence number of an echo request or reply (ping).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo {
    /// Identifier, usually per ping process.
    pub id: u16,
    /// Sequence number, counting up per echo.
    pub seq: u16,
}

/// An ICMP or ICMPv6 message header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmp {
    /// ICMP for IPv4, or ICMPv6.
    pub version: Version,
    /// Message type, e.g. 8 for an IPv4 echo request.
    pub kind: u8,
    /// Subtype within the type.
    pub code: u8,
    /// Checksum as sent; not verified.
    pub checksum: u16,
    /// Echo fields, for echo requests and replies only.
    pub echo: Option<Echo>,
    /// Bytes this header uses; the rest is payload.
    pub header_len: usize,
}

impl Icmp {
    /// Parses an ICMP or ICMPv6 header.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] under the minimum length, or under 8 bytes for an
    /// echo message.
    pub fn parse(version: Version, bytes: &[u8]) -> Result<Icmp, YeyoError> {
        let (layer, min) = match version {
            Version::V4 => (Layer::Icmp, V4_MIN_LEN),
            Version::V6 => (Layer::Icmpv6, V6_MIN_LEN),
        };
        if bytes.len() < min {
            return Err(YeyoError::Truncated {
                layer,
                needed: min,
                got: bytes.len(),
            });
        }

        let kind = bytes[0];
        let is_echo = match version {
            Version::V4 => matches!(kind, V4_ECHO_REQUEST | V4_ECHO_REPLY),
            Version::V6 => matches!(kind, V6_ECHO_REQUEST | V6_ECHO_REPLY),
        };
        let echo = if is_echo {
            if bytes.len() < ECHO_LEN {
                return Err(YeyoError::Truncated {
                    layer,
                    needed: ECHO_LEN,
                    got: bytes.len(),
                });
            }
            Some(Echo {
                id: u16::from_be_bytes([bytes[4], bytes[5]]),
                seq: u16::from_be_bytes([bytes[6], bytes[7]]),
            })
        } else {
            None
        };

        Ok(Icmp {
            version,
            kind,
            code: bytes[1],
            checksum: u16::from_be_bytes([bytes[2], bytes[3]]),
            echo,
            header_len: if echo.is_some() { ECHO_LEN } else { min },
        })
    }

    // Type, code and checksum from a message the capture cut short; no echo fields.
    pub(crate) fn parse_fixed(version: Version, bytes: &[u8]) -> Option<Icmp> {
        if bytes.len() < V6_MIN_LEN {
            return None;
        }
        Some(Icmp {
            version,
            kind: bytes[0],
            code: bytes[1],
            checksum: u16::from_be_bytes([bytes[2], bytes[3]]),
            echo: None,
            header_len: bytes.len(),
        })
    }

    /// Common name of the message type, e.g. `"echo request"`; `None` if unknown.
    pub fn name(&self) -> Option<&'static str> {
        let names: &[(u8, &str)] = match self.version {
            Version::V4 => &V4_NAMES,
            Version::V6 => &V6_NAMES,
        };
        names
            .iter()
            .find(|(kind, _)| *kind == self.kind)
            .map(|&(_, name)| name)
    }
}
