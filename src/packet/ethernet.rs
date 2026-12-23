//! Ethernet II headers, including stacked VLAN tags.

use crate::error::{Layer, YeyoError};

const HEADER_LEN: usize = 14;
const TAG_LEN: usize = 4;
const TPID_8021Q: u16 = 0x8100;
const TPID_8021AD: u16 = 0x88a8;
// Pre-802.1ad Q-in-Q tag, still sent by some switches.
const TPID_QINQ_LEGACY: u16 = 0x9100;

/// One 802.1Q or 802.1ad VLAN tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanTag {
    /// Priority code point (0-7).
    pub priority: u8,
    /// Drop eligible indicator.
    pub drop_eligible: bool,
    /// VLAN identifier (0-4095).
    pub id: u16,
}

/// An Ethernet II header and any VLAN tags after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetHeader {
    /// Destination hardware address.
    pub dst_mac: [u8; 6],
    /// Source hardware address.
    pub src_mac: [u8; 6],
    /// VLAN tags, outermost first.
    pub vlans: Vec<VlanTag>,
    /// Type of the payload after the last tag, e.g. `0x0800` for IPv4.
    pub ethertype: u16,
    /// Bytes used by the header and its tags.
    pub header_len: usize,
}

impl EthernetHeader {
    /// Parses an Ethernet header and any stacked VLAN tags.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] if the header or a tag is cut short.
    pub fn parse(bytes: &[u8]) -> Result<EthernetHeader, YeyoError> {
        if bytes.len() < HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Ethernet,
                needed: HEADER_LEN,
                got: bytes.len(),
            });
        }

        let ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
        let (vlans, ethertype, header_len) = vlan_tags(bytes, ethertype, HEADER_LEN)?;

        Ok(EthernetHeader {
            dst_mac: [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]],
            src_mac: [bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11]],
            vlans,
            ethertype,
            header_len,
        })
    }
}

/// Reads the VLAN tags at `offset`, if `ethertype` announces one.
///
/// Returns the tags, the ethertype after the last one and the offset past it.
pub(super) fn vlan_tags(
    bytes: &[u8],
    mut ethertype: u16,
    mut offset: usize,
) -> Result<(Vec<VlanTag>, u16, usize), YeyoError> {
    let mut vlans = Vec::new();
    // Tags can be stacked (Q-in-Q); each one hides the real ethertype behind it.
    while matches!(ethertype, TPID_8021Q | TPID_8021AD | TPID_QINQ_LEGACY) {
        if bytes.len() < offset + TAG_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Vlan,
                needed: offset + TAG_LEN,
                got: bytes.len(),
            });
        }

        let tci = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        vlans.push(VlanTag {
            priority: (tci >> 13) as u8,
            drop_eligible: tci & 0x1000 != 0,
            id: tci & 0x0fff,
        });
        ethertype = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
        offset += TAG_LEN;
    }
    Ok((vlans, ethertype, offset))
}
