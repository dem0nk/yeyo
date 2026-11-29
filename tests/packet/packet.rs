use crate::common;

use std::error::Error;
use std::net::{Ipv4Addr, Ipv6Addr};
use yeyo::error::{Layer, YeyoError};
use yeyo::packet::arp::Operation;
use yeyo::packet::link::LinkType;
use yeyo::packet::{Endpoints, IpHeader, Packet, Transport, tcp::TcpFlags};
use yeyo::packet::{Link, Network};

#[test]
fn test_parse_ipv4_udp_ok() -> Result<(), Box<dyn Error>> {
    let udp_bytes = common::udp(12345, 53, &[]);
    let ip_bytes = common::ipv4(17, [192, 168, 1, 2], [8, 8, 8, 8], &udp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    match pkt.ip() {
        Some(IpHeader::V4(ip)) => {
            assert_eq!(ip.src, Ipv4Addr::new(192, 168, 1, 2));
            assert_eq!(ip.dst, Ipv4Addr::new(8, 8, 8, 8));
            assert_eq!(ip.protocol, 17);
        }
        _ => panic!("expected IPv4"),
    }

    match pkt.transport {
        Some(Transport::Udp(udp)) => {
            assert_eq!(udp.src_port, 12345);
            assert_eq!(udp.dst_port, 53);
        }
        _ => panic!("expected UDP"),
    }

    Ok(())
}

#[test]
fn test_parse_ipv4_first_fragment_has_transport_ok() -> Result<(), Box<dyn Error>> {
    let udp_bytes = common::udp(12345, 53, &[]);
    let mut ip_bytes = common::ipv4(17, [192, 168, 1, 2], [8, 8, 8, 8], &udp_bytes);
    ip_bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.transport, Some(Transport::Udp(_))));
    Ok(())
}

#[test]
fn test_parse_ipv4_later_fragment_has_no_transport_ok() -> Result<(), Box<dyn Error>> {
    let data = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00];
    let mut ip_bytes = common::ipv4(17, [192, 168, 1, 2], [8, 8, 8, 8], &data);
    ip_bytes[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.ip(), Some(IpHeader::V4(_))));
    assert!(pkt.transport.is_none());
    Ok(())
}

#[test]
fn test_parse_ipv6_udp_ok() -> Result<(), Box<dyn Error>> {
    let src = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111);
    let udp_bytes = common::udp(54321, 53, &[]);
    let bytes = common::ethernet(0x86dd, &common::ipv6(17, src, dst, &udp_bytes));

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    match pkt.ip() {
        Some(IpHeader::V6(ip)) => {
            assert_eq!(ip.src, src);
            assert_eq!(ip.dst, dst);
        }
        _ => panic!("expected IPv6"),
    }
    assert!(matches!(pkt.transport, Some(Transport::Udp(_))));
    Ok(())
}

#[test]
fn test_parse_ipv6_hop_by_hop_udp_ok() -> Result<(), Box<dyn Error>> {
    let src = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111);
    let hbh = common::ipv6_ext(17, &common::udp(54321, 53, &[]));
    let bytes = common::ethernet(0x86dd, &common::ipv6(0, src, dst, &hbh));

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.transport, Some(Transport::Udp(_))));
    Ok(())
}

#[test]
fn test_parse_ipv6_later_fragment_has_no_transport_ok() -> Result<(), Box<dyn Error>> {
    let src = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111);
    let frag = common::ipv6_fragment(17, 1448, false, 7, &[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0]);
    let bytes = common::ethernet(0x86dd, &common::ipv6(44, src, dst, &frag));

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.ip(), Some(IpHeader::V6(_))));
    assert!(pkt.transport.is_none());
    Ok(())
}

#[test]
fn test_parse_truncated_ipv6_propagates_err() {
    let bytes = common::ethernet(0x86dd, &[0x60; 20]);

    assert_eq!(
        Packet::parse(LinkType::Ethernet, &bytes).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Ipv6,
            needed: 40,
            got: 20
        })
    );
}

#[test]
fn test_parse_ipv4_tcp_ok() -> Result<(), Box<dyn Error>> {
    let tcp_bytes = common::tcp(52814, 443, 0x02, &[]);
    let ip_bytes = common::ipv4(6, [192, 168, 1, 2], [93, 184, 216, 34], &tcp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    match pkt.transport {
        Some(Transport::Tcp(tcp)) => {
            assert_eq!(tcp.dst_port, 443);
            assert!(tcp.flags.contains(TcpFlags::SYN));
        }
        _ => panic!("expected TCP"),
    }
    Ok(())
}

#[test]
fn test_parse_truncated_tcp_propagates_err() {
    let ip_bytes = common::ipv4(6, [192, 168, 1, 2], [93, 184, 216, 34], &[0; 10]);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    assert_eq!(
        Packet::parse(LinkType::Ethernet, &bytes).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Tcp,
            needed: 20,
            got: 10
        })
    );
}

#[test]
fn test_parse_truncated_udp_propagates_err() {
    let ip_bytes = common::ipv4(17, [192, 168, 1, 2], [8, 8, 8, 8], &[0; 4]);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    assert_eq!(
        Packet::parse(LinkType::Ethernet, &bytes).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Udp,
            needed: 8,
            got: 4
        })
    );
}

#[test]
fn test_parse_loopback_ipv4_udp_ok() -> Result<(), Box<dyn Error>> {
    let udp_bytes = common::udp(54321, 53, &[]);
    let ip_bytes = common::ipv4(17, [127, 0, 0, 1], [127, 0, 0, 1], &udp_bytes);
    let bytes = common::loopback(2, &ip_bytes);

    let pkt = Packet::parse(LinkType::Loopback, &bytes)?;

    assert!(matches!(pkt.link, Link::Loopback));
    assert!(matches!(pkt.ip(), Some(IpHeader::V4(_))));
    assert!(matches!(pkt.transport, Some(Transport::Udp(_))));
    Ok(())
}

#[test]
fn test_parse_loopback_ipv6_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::loopback(
        30,
        &common::ipv6(
            17,
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::LOCALHOST,
            &common::udp(1, 2, &[]),
        ),
    );

    let pkt = Packet::parse(LinkType::Loopback, &bytes)?;

    assert!(matches!(pkt.ip(), Some(IpHeader::V6(_))));
    Ok(())
}

#[test]
fn test_parse_loopback_truncated_err() {
    assert_eq!(
        Packet::parse(LinkType::Loopback, &[2, 0]).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Loopback,
            needed: 4,
            got: 2
        })
    );
}

#[test]
fn test_parse_raw_ipv6_tcp_ok() -> Result<(), Box<dyn Error>> {
    let src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let bytes = common::ipv6(6, src, dst, &common::tcp(52814, 443, 0x02, &[]));

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    assert!(matches!(pkt.link, Link::Raw));
    assert!(matches!(pkt.transport, Some(Transport::Tcp(_))));
    Ok(())
}

#[test]
fn test_parse_raw_ipv4_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &common::udp(1, 2, &[]));

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    assert!(matches!(pkt.ip(), Some(IpHeader::V4(_))));
    Ok(())
}

#[test]
fn test_parse_raw_empty_err() {
    assert_eq!(
        Packet::parse(LinkType::Raw, &[]).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Ipv4,
            needed: 20,
            got: 0
        })
    );
}

#[test]
fn test_parse_raw_bad_version_err() {
    let mut bytes = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    bytes[0] = 0x55;

    assert_eq!(
        Packet::parse(LinkType::Raw, &bytes).err(),
        Some(YeyoError::Malformed {
            layer: Layer::Ipv4,
            reason: "version 5, expected 4".to_string(),
        })
    );
}

#[test]
fn test_parse_ethernet_non_ip_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x88cc, &[0; 28]);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.link, Link::Ethernet(_)));
    assert!(pkt.ip().is_none());
    Ok(())
}

#[test]
fn test_payload_tcp_ok() -> Result<(), Box<dyn Error>> {
    let tcp_bytes = common::tcp(51000, 80, 0x18, b"GET / HTTP/1.1\r\n");
    let ip_bytes = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"GET / HTTP/1.1\r\n");
    Ok(())
}

#[test]
fn test_payload_udp_ok() -> Result<(), Box<dyn Error>> {
    let udp_bytes = common::udp(12345, 53, b"query");
    let ip_bytes = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &udp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"query");
    Ok(())
}

#[test]
fn test_payload_empty_ok() -> Result<(), Box<dyn Error>> {
    let tcp_bytes = common::tcp(51000, 80, 0x10, &[]);
    let ip_bytes = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(pkt.payload.is_empty());
    Ok(())
}

#[test]
fn test_payload_ipv4_ethernet_padding_trimmed_ok() -> Result<(), Box<dyn Error>> {
    let tcp_bytes = common::tcp(51000, 80, 0x18, b"hi");
    let ip_bytes = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp_bytes);
    let mut bytes = common::ethernet(0x0800, &ip_bytes);
    bytes.extend_from_slice(&[0; 6]);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"hi");
    Ok(())
}

#[test]
fn test_payload_ipv6_ethernet_padding_trimmed_ok() -> Result<(), Box<dyn Error>> {
    let udp_bytes = common::udp(5353, 5353, b"mdns");
    let ip_bytes = common::ipv6(17, Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &udp_bytes);
    let mut bytes = common::ethernet(0x86dd, &ip_bytes);
    bytes.extend_from_slice(&[0; 6]);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"mdns");
    Ok(())
}

#[test]
fn test_payload_ipv6_zero_length_uses_captured_ok() -> Result<(), Box<dyn Error>> {
    let tcp_bytes = common::tcp(51000, 443, 0x18, b"big");
    let mut ip_bytes = common::ipv6(6, Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &tcp_bytes);
    ip_bytes[4..6].copy_from_slice(&0u16.to_be_bytes());

    let pkt = Packet::parse(LinkType::Raw, &ip_bytes)?;

    assert_eq!(pkt.payload, b"big");
    Ok(())
}

#[test]
fn test_payload_snaplen_cut_keeps_captured_bytes_ok() -> Result<(), Box<dyn Error>> {
    let tcp_bytes = common::tcp(51000, 80, 0x18, b"GET / HTTP/1.1\r\n");
    let ip_bytes = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);
    let cut = &bytes[..bytes.len() - 11];

    let pkt = Packet::parse(LinkType::Ethernet, cut)?;

    assert_eq!(pkt.payload, b"GET /");
    Ok(())
}

#[test]
fn test_payload_udp_length_shorter_than_ip_ok() -> Result<(), Box<dyn Error>> {
    let mut udp_bytes = common::udp(12345, 53, b"query");
    udp_bytes.extend_from_slice(b"junk");
    let ip_bytes = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &udp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"query");
    Ok(())
}

#[test]
fn test_payload_udp_length_longer_than_data_clamped_ok() -> Result<(), Box<dyn Error>> {
    let mut udp_bytes = common::udp(12345, 53, b"query");
    udp_bytes[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    let ip_bytes = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &udp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"query");
    Ok(())
}

#[test]
fn test_payload_ip_length_cuts_tcp_header_err() {
    let tcp_bytes = common::tcp(51000, 80, 0x18, b"data");
    let mut ip_bytes = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp_bytes);
    ip_bytes[2..4].copy_from_slice(&30u16.to_be_bytes());
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let result = Packet::parse(LinkType::Ethernet, &bytes);

    assert_eq!(
        result.err(),
        Some(YeyoError::Truncated {
            layer: Layer::Tcp,
            needed: 20,
            got: 10,
        })
    );
}

#[test]
fn test_payload_later_fragment_is_fragment_data_ok() -> Result<(), Box<dyn Error>> {
    let data = [0xde, 0xad, 0xbe, 0xef];
    let mut ip_bytes = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &data);
    ip_bytes[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, &data);
    Ok(())
}

#[test]
fn test_payload_unknown_ip_protocol_is_ip_payload_ok() -> Result<(), Box<dyn Error>> {
    let gre = [0, 0, 0x08, 0x00, 1, 2, 3];
    let ip_bytes = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &gre);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.transport, Some(Transport::Other(47))));
    assert_eq!(pkt.payload, &gre);
    Ok(())
}

#[test]
fn test_payload_non_ip_is_after_link_ok() -> Result<(), Box<dyn Error>> {
    let lldp = [0x02, 0x07, 0x04, 1, 2, 3];
    let bytes = common::ethernet(0x88cc, &lldp);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(pkt.network.is_none());
    assert_eq!(pkt.payload, &lldp);
    Ok(())
}

#[test]
fn test_endpoints_tcp_ok() -> Result<(), Box<dyn Error>> {
    let tcp = common::tcp(51000, 80, 0x02, &[]);
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);

    let pkt = Packet::parse(LinkType::Raw, &ip)?;

    assert_eq!(
        pkt.endpoints(),
        Some(Endpoints {
            protocol: 6,
            src: "10.0.0.1:51000".parse()?,
            dst: "10.0.0.2:80".parse()?,
        })
    );
    Ok(())
}

#[test]
fn test_endpoints_ipv6_udp_ok() -> Result<(), Box<dyn Error>> {
    let udp = common::udp(5353, 53, &[]);
    let ip = common::ipv6(17, Ipv6Addr::LOCALHOST, "2001:db8::1".parse()?, &udp);

    let pkt = Packet::parse(LinkType::Raw, &ip)?;

    assert_eq!(
        pkt.endpoints(),
        Some(Endpoints {
            protocol: 17,
            src: "[::1]:5353".parse()?,
            dst: "[2001:db8::1]:53".parse()?,
        })
    );
    Ok(())
}

#[test]
fn test_endpoints_none_without_ports_ok() -> Result<(), Box<dyn Error>> {
    let icmp = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(8, 0, [0, 1, 0, 1]),
    );
    let arp = common::ethernet(0x0806, &common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]));
    let mut fragment = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 8]);
    fragment[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());

    assert_eq!(Packet::parse(LinkType::Raw, &icmp)?.endpoints(), None);
    assert_eq!(Packet::parse(LinkType::Ethernet, &arp)?.endpoints(), None);
    assert_eq!(Packet::parse(LinkType::Raw, &fragment)?.endpoints(), None);
    Ok(())
}

#[test]
fn test_parse_arp_network_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x0806, &common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]));

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.network, Some(Network::Arp(_))));
    assert!(pkt.ip().is_none());
    assert!(pkt.transport.is_none());
    assert!(pkt.endpoints().is_none());
    assert_eq!(
        pkt.arp().map(|arp| arp.target_ip),
        Some(Ipv4Addr::new(10, 0, 0, 2))
    );
    Ok(())
}

#[test]
fn test_parse_arp_in_vlan_ok() -> Result<(), Box<dyn Error>> {
    let tagged = common::vlan_tag(10, 0x0806, &common::arp(2, [10, 0, 0, 2], [10, 0, 0, 1]));
    let bytes = common::ethernet(0x8100, &tagged);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.arp().map(|arp| arp.operation), Some(Operation::Reply));
    Ok(())
}

#[test]
fn test_parse_arp_truncated_err() {
    let arp = common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]);
    let bytes = common::ethernet(0x0806, &arp[..27]);

    assert_eq!(
        Packet::parse(LinkType::Ethernet, &bytes).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Arp,
            needed: 28,
            got: 27,
        })
    );
}

#[test]
fn test_parse_icmp_transport_and_payload_ok() -> Result<(), Box<dyn Error>> {
    let mut icmp = common::icmp(8, 0, [0, 1, 0, 9]);
    icmp.extend_from_slice(b"ping data");
    let bytes = common::ipv4(1, [10, 0, 0, 1], [10, 0, 0, 2], &icmp);

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    match &pkt.transport {
        Some(Transport::Icmp(icmp)) => assert_eq!(icmp.echo.map(|echo| echo.seq), Some(9)),
        _ => panic!("expected ICMP"),
    }
    assert_eq!(pkt.payload, b"ping data");
    assert!(pkt.endpoints().is_none());
    Ok(())
}

#[test]
fn test_parse_icmp_truncated_err() {
    let bytes = common::ipv4(1, [10, 0, 0, 1], [10, 0, 0, 2], &[8, 0, 0, 0]);

    assert_eq!(
        Packet::parse(LinkType::Raw, &bytes).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Icmp,
            needed: 8,
            got: 4,
        })
    );
}

#[test]
fn test_parse_icmpv6_after_extension_headers_ok() -> Result<(), Box<dyn Error>> {
    let icmp = common::icmp(135, 0, [0; 4]);
    let chain = common::ipv6_ext(58, &icmp);
    let bytes = common::ipv6(0, Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &chain);

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    match &pkt.transport {
        Some(Transport::Icmpv6(icmp)) => assert_eq!(icmp.name(), Some("neighbor solicitation")),
        _ => panic!("expected ICMPv6"),
    }
    Ok(())
}

#[test]
fn test_parse_icmp_number_over_ipv6_is_icmp_v4_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ipv6(
        1,
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::LOCALHOST,
        &common::icmp(8, 0, [0, 1, 0, 1]),
    );

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    assert!(matches!(pkt.transport, Some(Transport::Icmp(_))));
    Ok(())
}

#[test]
fn test_parse_later_icmp_fragment_has_no_transport_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::ipv4(1, [10, 0, 0, 1], [10, 0, 0, 2], &[1, 2, 3]);
    bytes[6..8].copy_from_slice(&0x0010u16.to_be_bytes());

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    assert!(pkt.transport.is_none());
    assert_eq!(pkt.payload, &[1, 2, 3]);
    Ok(())
}

#[test]
fn test_parse_other_protocol_over_ipv6_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ipv6(132, Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &[9; 12]);

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    assert!(matches!(pkt.transport, Some(Transport::Other(132))));
    assert_eq!(pkt.payload, &[9; 12]);
    Ok(())
}

#[test]
fn test_payload_total_length_equals_header_is_empty_ok() -> Result<(), Box<dyn Error>> {
    let mut ip_bytes = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[9; 6]);
    ip_bytes[2..4].copy_from_slice(&20u16.to_be_bytes());
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.transport, Some(Transport::Other(47))));
    assert!(pkt.payload.is_empty());
    Ok(())
}

fn ethernet_ipv4(protocol: u8, transport: &[u8]) -> Vec<u8> {
    let ip = common::ipv4(protocol, [10, 0, 0, 1], [10, 0, 0, 2], transport);
    common::ethernet(0x0800, &ip)
}

#[test]
fn test_partial_tcp_options_cut_keeps_ports_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(6, &common::tcp_with_options(443, 5000, 3, b"data"));

    let strict = Packet::parse(LinkType::Ethernet, &bytes[..64]);
    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..64])?;

    assert!(matches!(
        strict,
        Err(YeyoError::Truncated {
            layer: Layer::Tcp,
            needed: 32,
            got: 30
        })
    ));
    let Some(Transport::Tcp(tcp)) = &pkt.transport else {
        return Err("expected TCP".into());
    };
    assert_eq!(
        (tcp.src_port, tcp.dst_port, tcp.header_len),
        (443, 5000, 32)
    );
    assert!(pkt.cut);
    assert!(pkt.payload.is_empty());
    assert!(pkt.endpoints().is_some());
    Ok(())
}

#[test]
fn test_partial_tcp_fixed_header_cut_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x10, b"data"));

    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20 + 19])?;

    assert!(pkt.ip().is_some());
    assert!(pkt.transport.is_none());
    assert!(pkt.cut);
    assert!(pkt.payload.is_empty());
    Ok(())
}

#[test]
fn test_partial_tcp_payload_cut_not_marked_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x18, b"hello world"));

    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20 + 20 + 5])?;

    assert!(matches!(pkt.transport, Some(Transport::Tcp(_))));
    assert_eq!(pkt.payload, b"hello");
    assert!(!pkt.cut);
    Ok(())
}

#[test]
fn test_partial_udp_header_cut_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(17, &common::udp(5353, 53, b"query"));

    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20 + 7])?;

    assert!(pkt.ip().is_some());
    assert!(pkt.transport.is_none());
    assert!(pkt.cut);
    Ok(())
}

#[test]
fn test_partial_icmp_echo_cut_keeps_type_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(1, &common::icmp(8, 0, [0, 1, 0, 5]));

    let strict = Packet::parse(LinkType::Ethernet, &bytes[..14 + 20 + 4]);
    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20 + 4])?;

    assert!(strict.is_err());
    let Some(Transport::Icmp(icmp)) = &pkt.transport else {
        return Err("expected ICMP".into());
    };
    assert_eq!((icmp.kind, icmp.echo), (8, None));
    assert!(pkt.cut);
    Ok(())
}

#[test]
fn test_partial_icmp_under_four_bytes_has_no_transport_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(1, &common::icmp(8, 0, [0, 1, 0, 5]));

    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20 + 3])?;

    assert!(pkt.transport.is_none());
    assert!(pkt.cut);
    Ok(())
}

#[test]
fn test_partial_ip_header_cut_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x10, &[]));

    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 10])?;

    assert!(matches!(pkt.link, Link::Ethernet(_)));
    assert!(pkt.network.is_none());
    assert!(pkt.cut);
    Ok(())
}

#[test]
fn test_partial_arp_cut_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x0806, &common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]));

    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20])?;

    assert!(pkt.network.is_none());
    assert!(pkt.cut);
    Ok(())
}

#[test]
fn test_partial_ethernet_cut_err() {
    let bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x10, &[]));

    let result = Packet::parse_partial(LinkType::Ethernet, &bytes[..10]);

    assert!(matches!(
        result,
        Err(YeyoError::Truncated {
            layer: Layer::Ethernet,
            ..
        })
    ));
}

#[test]
fn test_partial_malformed_tcp_still_err() {
    let mut bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x10, b"data"));
    bytes[14 + 20 + 12] = 0x40;

    let result = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20 + 21]);

    assert!(matches!(
        result,
        Err(YeyoError::Malformed {
            layer: Layer::Tcp,
            ..
        })
    ));
}

#[test]
fn test_partial_malformed_ip_still_err() {
    let mut bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x10, b"data"));
    bytes[14] = 0x55;

    let result = Packet::parse_partial(LinkType::Ethernet, &bytes[..40]);

    assert!(matches!(
        result,
        Err(YeyoError::Malformed {
            layer: Layer::Ipv4,
            ..
        })
    ));
}

#[test]
fn test_partial_whole_packet_same_as_strict_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x18, b"hello"));

    let strict = Packet::parse(LinkType::Ethernet, &bytes)?;
    let partial = Packet::parse_partial(LinkType::Ethernet, &bytes)?;

    assert!(!strict.cut && !partial.cut);
    assert_eq!(strict.payload, partial.payload);
    assert_eq!(strict.endpoints(), partial.endpoints());
    Ok(())
}
