use crate::common;

use std::error::Error;
use yeyo::error::{Layer, YeyoError};
use yeyo::packet::cooked::{CookedHeader, Direction};
use yeyo::packet::link::LinkType;
use yeyo::packet::{Link, Packet, Transport};

const IPV4: u16 = 0x0800;
const NETLINK: u16 = 824;

fn udp() -> Vec<u8> {
    common::ipv4(
        17,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::udp(5000, 53, b"hi"),
    )
}

#[test]
fn test_parse_v1_fields_ok() -> Result<(), Box<dyn Error>> {
    let header = CookedHeader::parse_v1(&common::cooked(IPV4, &[]))?;

    assert_eq!(header.direction, Direction::Outgoing);
    assert_eq!(header.interface, None);
    assert_eq!(header.hardware, 1);
    assert_eq!(header.address, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    assert_eq!(header.ethertype(), Some(IPV4));
    assert_eq!(header.header_len, 16);
    Ok(())
}

#[test]
fn test_parse_v2_fields_ok() -> Result<(), Box<dyn Error>> {
    let header = CookedHeader::parse_v2(&common::cooked2(IPV4, &[]))?;

    assert_eq!(header.direction, Direction::Incoming);
    assert_eq!(header.interface, Some(3));
    assert_eq!(header.address, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    assert_eq!(header.ethertype(), Some(IPV4));
    assert_eq!(header.header_len, 20);
    Ok(())
}

#[test]
fn test_parse_short_header_err() {
    let v1 = common::cooked(IPV4, &[]);
    let v2 = common::cooked2(IPV4, &[]);
    let truncated = |needed, got| {
        Err(YeyoError::Truncated {
            layer: Layer::Cooked,
            needed,
            got,
        })
    };

    assert_eq!(CookedHeader::parse_v1(&v1[..15]), truncated(16, 15));
    assert_eq!(CookedHeader::parse_v2(&v2[..19]), truncated(20, 19));
    assert_eq!(CookedHeader::parse_v1(&[]), truncated(16, 0));
}

#[test]
fn test_parse_address_length_past_field_is_capped_ok() -> Result<(), Box<dyn Error>> {
    let mut v1 = common::cooked(IPV4, &[]);
    v1[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    let mut v2 = common::cooked2(IPV4, &[]);
    v2[11] = u8::MAX;

    assert_eq!(CookedHeader::parse_v1(&v1)?.address.len(), 8);
    assert_eq!(CookedHeader::parse_v2(&v2)?.address.len(), 8);
    Ok(())
}

#[test]
fn test_parse_no_address_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::cooked(IPV4, &[]);
    bytes[4..6].copy_from_slice(&[0, 0]);

    assert!(CookedHeader::parse_v1(&bytes)?.address.is_empty());
    Ok(())
}

#[test]
fn test_parse_unknown_direction_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::cooked(IPV4, &[]);
    bytes[1] = 9;

    let header = CookedHeader::parse_v1(&bytes)?;

    assert_eq!(header.direction, Direction::Unknown(9));
    Ok(())
}

#[test]
fn test_packet_both_versions_reach_payload_ok() -> Result<(), Box<dyn Error>> {
    for (link, bytes) in [
        (LinkType::Cooked, common::cooked(IPV4, &udp())),
        (LinkType::Cooked2, common::cooked2(IPV4, &udp())),
    ] {
        let packet = Packet::parse(link, &bytes)?;

        assert!(matches!(packet.link, Link::Cooked(_)));
        assert!(matches!(packet.transport, Some(Transport::Udp(_))));
        assert_eq!(packet.payload, b"hi");
    }
    Ok(())
}

#[test]
fn test_packet_vlan_tag_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::cooked(0x8100, &common::vlan_tag(42, IPV4, &udp()));

    let packet = Packet::parse(LinkType::Cooked, &bytes)?;

    let Link::Cooked(header) = &packet.link else {
        return Err("not cooked".into());
    };
    assert_eq!(header.vlans[0].id, 42);
    assert_eq!(header.header_len, 20);
    assert_eq!(packet.payload, b"hi");
    Ok(())
}

#[test]
fn test_packet_cut_vlan_tag_err() {
    let bytes = common::cooked(0x8100, &[0, 42]);

    assert_eq!(
        Packet::parse(LinkType::Cooked, &bytes).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Vlan,
            needed: 20,
            got: 18,
        })
    );
}

#[test]
fn test_packet_arp_ok() -> Result<(), Box<dyn Error>> {
    let arp = common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]);
    let bytes = common::cooked2(0x0806, &arp);

    assert!(Packet::parse(LinkType::Cooked2, &bytes)?.arp().is_some());
    Ok(())
}

#[test]
fn test_packet_protocol_is_not_an_ethertype_ok() -> Result<(), Box<dyn Error>> {
    // A netlink device reuses the field for its own numbers, which can look like IPv4's.
    let mut netlink = common::cooked(IPV4, &udp());
    netlink[2..4].copy_from_slice(&NETLINK.to_be_bytes());
    // 4 marks an 802.2 LLC frame.
    let llc = common::cooked(4, &udp());

    for bytes in [netlink, llc] {
        let packet = Packet::parse(LinkType::Cooked, &bytes)?;
        assert!(packet.network.is_none());
        assert!(!packet.payload.is_empty());
    }
    Ok(())
}
