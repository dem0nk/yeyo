use crate::common;

use std::error::Error;
use std::net::Ipv6Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use yeyo::error::{Layer, YeyoError};
use yeyo::packet::Packet;
use yeyo::packet::link::LinkType;
use yeyo::render::Lines;

fn at(micros: u64) -> Option<SystemTime> {
    Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_micros(micros))
}

fn render(link_type: LinkType, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let packet = Packet::parse(link_type, bytes)?;
    let mut out = Vec::new();
    Lines::new(&mut out).packet(at(0), 99, &packet, None)?;
    Ok(String::from_utf8(out)?)
}

fn tcp_line(flags: u8) -> Result<String, Box<dyn Error>> {
    let tcp = common::tcp(51000, 80, flags, &[]);
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);
    render(LinkType::Raw, &ip)
}

#[test]
fn test_line_ipv4_tcp_ok() -> Result<(), Box<dyn Error>> {
    let line = tcp_line(0x02)?;

    assert_eq!(
        line,
        "0.000000 10.0.0.1:51000 > 10.0.0.2:80 TCP [S] len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_ipv6_udp_brackets_ok() -> Result<(), Box<dyn Error>> {
    let udp = common::udp(5353, 53, b"q");
    let ip = common::ipv6(17, Ipv6Addr::LOCALHOST, "2001:db8::1".parse()?, &udp);

    let line = render(LinkType::Raw, &ip)?;

    assert_eq!(line, "0.000000 [::1]:5353 > [2001:db8::1]:53 UDP len 99\n");
    Ok(())
}

#[test]
fn test_line_tcp_flags_order_ok() -> Result<(), Box<dyn Error>> {
    assert!(tcp_line(0x12)?.contains("TCP [SA]"));
    assert!(tcp_line(0x18)?.contains("TCP [PA]"));
    assert!(tcp_line(0x11)?.contains("TCP [FA]"));
    assert!(tcp_line(0x04)?.contains("TCP [R]"));
    assert!(tcp_line(0xff)?.contains("TCP [FSRPAUEW]"));
    Ok(())
}

#[test]
fn test_line_tcp_no_flags_ok() -> Result<(), Box<dyn Error>> {
    assert!(tcp_line(0x00)?.contains("TCP [none]"));
    Ok(())
}

#[test]
fn test_line_unknown_protocol_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 4]);

    let line = render(LinkType::Raw, &ip)?;

    assert_eq!(line, "0.000000 10.0.0.1 > 10.0.0.2 proto 47 len 99\n");
    Ok(())
}

#[test]
fn test_line_icmp_echo_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(8, 0, [0, 1, 0, 5]),
    );

    let line = render(LinkType::Raw, &ip)?;

    assert_eq!(
        line,
        "0.000000 10.0.0.1 > 10.0.0.2 ICMP echo request id 1 seq 5 len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_icmp_unknown_type_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(42, 0, [0; 4]),
    );

    let line = render(LinkType::Raw, &ip)?;

    assert_eq!(line, "0.000000 10.0.0.1 > 10.0.0.2 ICMP type 42 len 99\n");
    Ok(())
}

#[test]
fn test_line_icmpv6_neighbor_advertisement_ok() -> Result<(), Box<dyn Error>> {
    let src: std::net::Ipv6Addr = "fe80::1".parse()?;
    let dst: std::net::Ipv6Addr = "ff02::1".parse()?;
    let ip = common::ipv6(58, src, dst, &common::icmp(136, 0, [0; 4]));

    let line = render(LinkType::Raw, &ip)?;

    assert_eq!(
        line,
        "0.000000 fe80::1 > ff02::1 ICMPv6 neighbor advertisement len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_arp_reply_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x0806, &common::arp(2, [10, 0, 0, 2], [10, 0, 0, 1]));

    let line = render(LinkType::Ethernet, &bytes)?;

    assert_eq!(
        line,
        "0.000000 ARP 10.0.0.2 is-at aa:bb:cc:dd:ee:ff len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_arp_other_operation_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x0806, &common::arp(3, [10, 0, 0, 2], [10, 0, 0, 1]));

    let line = render(LinkType::Ethernet, &bytes)?;

    assert_eq!(
        line,
        "0.000000 ARP operation 3 10.0.0.2 > 10.0.0.1 len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_later_fragment_ok() -> Result<(), Box<dyn Error>> {
    let mut ip = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 8]);
    ip[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());

    let line = render(LinkType::Raw, &ip)?;

    assert_eq!(
        line,
        "0.000000 10.0.0.1 > 10.0.0.2 fragment proto 17 len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_arp_request_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x0806, &common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]));

    let line = render(LinkType::Ethernet, &bytes)?;

    assert_eq!(line, "0.000000 ARP who-has 10.0.0.2 tell 10.0.0.1 len 99\n");
    Ok(())
}

#[test]
fn test_line_non_ip_ethertype_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x88cc, &[0; 28]);

    let line = render(LinkType::Ethernet, &bytes)?;

    assert_eq!(line, "0.000000 ethertype 0x88cc len 99\n");
    Ok(())
}

#[test]
fn test_line_time_relative_to_first_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    let mut out = Vec::new();
    let mut lines = Lines::new(&mut out);

    lines.packet(at(5_000_000), 1, &packet, None)?;
    lines.packet(at(6_500_001), 1, &packet, None)?;
    lines.packet(at(4_999_999), 1, &packet, None)?;
    lines.packet(None, 1, &packet, None)?;

    let text = String::from_utf8(out)?;
    let times: Vec<&str> = text.lines().filter_map(|l| l.split(' ').next()).collect();
    assert_eq!(times, ["0.000000", "1.500001", "-0.000001", "?"]);
    Ok(())
}

#[test]
fn test_line_untimed_first_does_not_set_start_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    let mut out = Vec::new();
    let mut lines = Lines::new(&mut out);

    lines.packet(None, 1, &packet, None)?;
    lines.packet(at(7), 1, &packet, None)?;

    let text = String::from_utf8(out)?;
    let times: Vec<&str> = text.lines().filter_map(|l| l.split(' ').next()).collect();
    assert_eq!(times, ["?", "0.000000"]);
    Ok(())
}

#[test]
fn test_line_bad_packet_ok() -> Result<(), Box<dyn Error>> {
    let err = YeyoError::Truncated {
        layer: Layer::Tcp,
        needed: 20,
        got: 4,
    };
    let mut out = Vec::new();

    Lines::new(&mut out).bad(at(0), 58, &err)?;

    assert_eq!(
        String::from_utf8(out)?,
        "0.000000 bad packet: truncated TCP header: needed 20 bytes, got 4, len 58\n"
    );
    Ok(())
}

#[test]
fn test_line_write_failure_err() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    let mut full = [0u8; 4];

    let result = Lines::new(&mut full[..]).packet(at(0), 1, &packet, None);

    assert_eq!(
        result.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::WriteZero)
    );
    Ok(())
}

fn render_partial(link_type: LinkType, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let packet = Packet::parse_partial(link_type, bytes)?;
    let mut out = Vec::new();
    Lines::new(&mut out).packet(at(0), 99, &packet, None)?;
    Ok(String::from_utf8(out)?)
}

#[test]
fn test_line_cut_tcp_marked_ok() -> Result<(), Box<dyn Error>> {
    let tcp = common::tcp_with_options(443, 5000, 3, &[]);
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);

    let line = render_partial(LinkType::Raw, &ip[..50])?;

    assert_eq!(
        line,
        "0.000000 10.0.0.1:443 > 10.0.0.2:5000 TCP [A] [cut] len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_cut_icmp_echo_marked_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(8, 0, [0, 1, 0, 5]),
    );

    let line = render_partial(LinkType::Raw, &ip[..24])?;

    assert_eq!(
        line,
        "0.000000 10.0.0.1 > 10.0.0.2 ICMP echo request [cut] len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_cut_udp_header_marked_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(
        17,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::udp(5353, 53, b"q"),
    );

    let line = render_partial(LinkType::Raw, &ip[..25])?;

    assert_eq!(line, "0.000000 10.0.0.1 > 10.0.0.2 proto 17 [cut] len 99\n");
    Ok(())
}

#[test]
fn test_line_cut_ip_header_marked_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    let bytes = common::ethernet(0x0800, &ip);

    let line = render_partial(LinkType::Ethernet, &bytes[..20])?;

    assert_eq!(line, "0.000000 ethertype 0x0800 [cut] len 99\n");
    Ok(())
}

fn app_line(bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let packet = Packet::parse(LinkType::Raw, bytes)?;
    let app = yeyo::dissect::dissect(&packet);
    let mut out = Vec::new();
    Lines::new(&mut out).packet(at(0), 99, &packet, app.as_ref())?;
    Ok(String::from_utf8(out)?)
}

fn dns_line(message: &[u8]) -> Result<String, Box<dyn Error>> {
    let udp = common::udp(40000, 53, message);
    app_line(&common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &udp))
}

fn hello_line(sni: Option<&str>) -> Result<String, Box<dyn Error>> {
    let tcp = common::tcp(51000, 443, 0x18, &common::client_hello(sni, 0));
    app_line(&common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp))
}

#[test]
fn test_line_dns_query_name_last_ok() -> Result<(), Box<dyn Error>> {
    let line = dns_line(&common::dns_query("drive.google.com", 1))?;

    assert_eq!(
        line,
        "0.000000 10.0.0.1:40000 > 10.0.0.2:53 UDP DNS query A drive.google.com len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_dns_response_answers_ok() -> Result<(), Box<dyn Error>> {
    let mut cname = vec![3];
    cname.extend_from_slice(b"cdn");
    cname.extend_from_slice(&[0xc0, 12 + 6]);
    let message = common::dns_response(
        "drive.google.com",
        1,
        0,
        &[
            common::dns_answer(5, &cname),
            common::dns_answer(1, &[142, 250, 1, 1]),
            common::dns_answer(65, &[1]),
        ],
    );

    let line = dns_line(&message)?;

    assert!(
        line.ends_with(
            "UDP DNS response A drive.google.com: cdn.google.com 142.250.1.1 HTTPS len 99\n"
        ),
        "{line}"
    );
    Ok(())
}

#[test]
fn test_line_dns_nxdomain_ok() -> Result<(), Box<dyn Error>> {
    let line = dns_line(&common::dns_response("nope.example", 28, 3, &[]))?;

    assert!(
        line.ends_with("DNS response AAAA nope.example: NXDOMAIN len 99\n"),
        "{line}"
    );
    Ok(())
}

#[test]
fn test_line_dns_answers_without_question_ok() -> Result<(), Box<dyn Error>> {
    let mut message = common::dns_header(0, 0x8400, [0, 1, 0, 0]);
    message.extend(common::dns_name("printer.local"));
    message.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 50]);

    let line = dns_line(&message)?;

    assert!(
        line.ends_with("DNS response: A printer.local 192.168.1.50 len 99\n"),
        "{line}"
    );
    Ok(())
}

#[test]
fn test_line_tls_server_name_ok() -> Result<(), Box<dyn Error>> {
    assert!(
        hello_line(Some("login.example"))?
            .ends_with("TCP [PA] TLS ClientHello login.example len 99\n")
    );
    assert!(hello_line(None)?.ends_with("TCP [PA] TLS ClientHello len 99\n"));
    Ok(())
}

#[test]
fn test_line_hostile_names_stay_one_word_ok() -> Result<(), Box<dyn Error>> {
    let line = hello_line(Some("a b\x1b[2J\nc"))?;

    assert!(
        line.ends_with("TLS ClientHello a\\032b\\027[2J\\010c len 99\n"),
        "{line:?}"
    );
    assert_eq!(line.matches('\n').count(), 1);
    Ok(())
}
