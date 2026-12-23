//! Linux "cooked" headers, used by captures on the `any` device.

use super::ethernet::{VlanTag, vlan_tags};
use crate::error::{Layer, YeyoError};

const V1_LEN: usize = 16;
const V2_LEN: usize = 20;
const ADDRESS_LEN: usize = 8;
// Below this the protocol field is a Linux-internal frame type, not an ethertype.
const MIN_ETHERTYPE: u16 = 0x0600;
// Devices whose protocol field isn't an ethertype either (LINKTYPE_LINUX_SLL).
const ARPHRD_FRAD: u16 = 770;
const ARPHRD_IEEE80211_RADIOTAP: u16 = 803;
const ARPHRD_NETLINK: u16 = 824;

/// Who a cooked packet was sent to, seen from the capturing machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Sent to this machine.
    Incoming,
    /// Broadcast by another machine.
    Broadcast,
    /// Multicast by another machine.
    Multicast,
    /// Sent between two other machines.
    OtherHost,
    /// Sent by this machine.
    Outgoing,
    /// A value Linux doesn't define.
    Unknown(u16),
}

/// A Linux cooked header (SLL or SLL2) and any VLAN tags after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookedHeader {
    /// Who the packet was sent to.
    pub direction: Direction,
    /// Interface index; only SLL2 records it.
    pub interface: Option<u32>,
    /// Hardware type of the device (`ARPHRD_*`), e.g. 1 for Ethernet.
    pub hardware: u16,
    /// The sender's hardware address, up to 8 bytes; may be empty.
    pub address: Vec<u8>,
    /// VLAN tags, outermost first.
    pub vlans: Vec<VlanTag>,
    /// Protocol field after the last tag; see [`ethertype`](Self::ethertype).
    pub protocol: u16,
    /// Bytes used by the header and its tags.
    pub header_len: usize,
}

impl CookedHeader {
    /// Parses a version 1 header (`LINKTYPE_LINUX_SLL`).
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] if the header or a VLAN tag is cut short.
    pub fn parse_v1(bytes: &[u8]) -> Result<CookedHeader, YeyoError> {
        need(bytes, V1_LEN)?;
        Self::build(
            bytes,
            V1_LEN,
            Fields {
                direction: u16_at(bytes, 0),
                interface: None,
                hardware: u16_at(bytes, 2),
                address_len: usize::from(u16_at(bytes, 4)),
                address: 6,
                protocol: u16_at(bytes, 14),
            },
        )
    }

    /// Parses a version 2 header (`LINKTYPE_LINUX_SLL2`).
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] if the header or a VLAN tag is cut short.
    pub fn parse_v2(bytes: &[u8]) -> Result<CookedHeader, YeyoError> {
        need(bytes, V2_LEN)?;
        Self::build(
            bytes,
            V2_LEN,
            Fields {
                direction: u16::from(bytes[10]),
                interface: Some(u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])),
                hardware: u16_at(bytes, 8),
                address_len: usize::from(bytes[11]),
                address: 12,
                protocol: u16_at(bytes, 0),
            },
        )
    }

    fn build(bytes: &[u8], len: usize, fields: Fields) -> Result<CookedHeader, YeyoError> {
        // The declared length can exceed the field; Linux then stores only its start.
        let address_len = fields.address_len.min(ADDRESS_LEN);
        let mut header = CookedHeader {
            direction: Direction::from(fields.direction),
            interface: fields.interface,
            hardware: fields.hardware,
            address: bytes[fields.address..fields.address + address_len].to_vec(),
            vlans: Vec::new(),
            protocol: fields.protocol,
            header_len: len,
        };
        if let Some(ethertype) = header.ethertype() {
            (header.vlans, header.protocol, header.header_len) = vlan_tags(bytes, ethertype, len)?;
        }
        Ok(header)
    }

    /// The payload's ethertype, or `None` when the device's protocol field isn't one.
    pub fn ethertype(&self) -> Option<u16> {
        let other = matches!(
            self.hardware,
            ARPHRD_FRAD | ARPHRD_IEEE80211_RADIOTAP | ARPHRD_NETLINK
        );
        (!other && self.protocol >= MIN_ETHERTYPE).then_some(self.protocol)
    }
}

struct Fields {
    direction: u16,
    interface: Option<u32>,
    hardware: u16,
    address_len: usize,
    address: usize,
    protocol: u16,
}

impl From<u16> for Direction {
    fn from(value: u16) -> Self {
        match value {
            0 => Direction::Incoming,
            1 => Direction::Broadcast,
            2 => Direction::Multicast,
            3 => Direction::OtherHost,
            4 => Direction::Outgoing,
            other => Direction::Unknown(other),
        }
    }
}

fn need(bytes: &[u8], needed: usize) -> Result<(), YeyoError> {
    if bytes.len() < needed {
        return Err(YeyoError::Truncated {
            layer: Layer::Cooked,
            needed,
            got: bytes.len(),
        });
    }
    Ok(())
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}
