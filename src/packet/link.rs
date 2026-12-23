//! Link-layer types yeyo can parse, mapped from libpcap's DLT numbers.

use crate::error::YeyoError;

const DLT_NULL: i32 = 0;
const DLT_EN10MB: i32 = 1;
const DLT_RAW: i32 = 12;
const LINKTYPE_RAW: i32 = 101;
const DLT_LOOP: i32 = 108;
const DLT_LINUX_SLL: i32 = 113;
const DLT_IPV4: i32 = 228;
const DLT_IPV6: i32 = 229;
const DLT_LINUX_SLL2: i32 = 276;

/// Link layers yeyo can parse, built from a libpcap DLT number with `TryFrom<i32>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet II (DLT 1).
    #[default]
    Ethernet,
    /// BSD loopback with a 4-byte family header (DLT 0 and 108).
    Loopback,
    /// Raw IP with no link header (DLT 12, 101, 228 and 229).
    Raw,
    /// Linux cooked capture, from the `any` device (DLT 113).
    Cooked,
    /// Linux cooked capture version 2 (DLT 276).
    Cooked2,
}

impl TryFrom<i32> for LinkType {
    type Error = YeyoError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            DLT_EN10MB => Ok(LinkType::Ethernet),
            DLT_NULL | DLT_LOOP => Ok(LinkType::Loopback),
            DLT_RAW | LINKTYPE_RAW | DLT_IPV4 | DLT_IPV6 => Ok(LinkType::Raw),
            DLT_LINUX_SLL => Ok(LinkType::Cooked),
            DLT_LINUX_SLL2 => Ok(LinkType::Cooked2),
            other => Err(YeyoError::UnsupportedLinkType(other)),
        }
    }
}
