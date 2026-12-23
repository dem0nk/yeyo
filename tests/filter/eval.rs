use crate::common;
use std::error::Error;
use std::net::Ipv6Addr;
use yeyo::filter::Filter;
use yeyo::packet::Packet;
use yeyo::packet::link::LinkType;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMP: u8 = 1;
const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [192, 168, 1, 2];
const LOGIN: &[u8] = b"POST /login HTTP/1.1\r\nHost: Example.COM\r\n\r\nuser=bob";

fn tcp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    common::ipv4(
        PROTO_TCP,
        CLIENT,
        SERVER,
        &common::tcp(src_port, dst_port, 0x18, payload),
    )
}

fn udp(src_port: u16, dst_port: u16) -> Vec<u8> {
    common::ipv4(
        PROTO_UDP,
        CLIENT,
        SERVER,
        &common::udp(src_port, dst_port, &[]),
    )
}

fn icmp() -> Vec<u8> {
    common::ipv4(
        PROTO_ICMP,
        CLIENT,
        SERVER,
        &common::icmp(8, 0, [0, 1, 0, 1]),
    )
}

fn v6_tcp() -> Result<Vec<u8>, Box<dyn Error>> {
    let src: Ipv6Addr = "2001:db8::1".parse()?;
    let dst: Ipv6Addr = "fe80::2".parse()?;
    Ok(common::ipv6(
        PROTO_TCP,
        src,
        dst,
        &common::tcp(5000, 443, 0x02, &[]),
    ))
}

fn matches(expr: &str, bytes: &[u8]) -> Result<bool, Box<dyn Error>> {
    let filter = Filter::parse(expr)?;
    let packet = Packet::parse(LinkType::Raw, bytes)?;
    Ok(filter.matches(&packet))
}

fn check(expr: &str, bytes: &[u8], want: bool) -> Result<(), Box<dyn Error>> {
    assert_eq!(matches(expr, bytes)?, want, "filter {expr:?}");
    Ok(())
}

#[test]
fn test_eval_presence_fields_ok() -> Result<(), Box<dyn Error>> {
    check("ip", &icmp(), true)?;
    check("tcp", &tcp(1, 2, &[]), true)?;
    check("tcp", &udp(1, 2), false)?;
    check("udp", &udp(1, 2), true)?;
    check("udp", &icmp(), false)?;
    check("http", &tcp(51000, 80, LOGIN), true)?;
    check("http", &tcp(51000, 80, b"hello"), false)
}

#[test]
fn test_eval_ip_fields_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(1, 2, &[]);

    check("ip.src == 10.0.0.1", &packet, true)?;
    check("ip.src == 192.168.1.2", &packet, false)?;
    check("ip.dst == 192.168.1.2", &packet, true)?;
    check("ip.addr == 10.0.0.1", &packet, true)?;
    check("ip.addr == 192.168.1.2", &packet, true)?;
    check("ip.addr == 8.8.8.8", &packet, false)
}

#[test]
fn test_eval_cidr_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(1, 2, &[]);

    check("ip.src == 10.0.0.0/8", &packet, true)?;
    check("ip.src == 11.0.0.0/8", &packet, false)?;
    check("ip.src == 0.0.0.0/0", &packet, true)?;
    check("ip.src == 10.0.0.1/32", &packet, true)?;
    check("ip.src == 10.0.0.0/32", &packet, false)?;
    check("ip.src == 10.0.0.0/31", &packet, true)?;
    check("ip.dst == 192.168.0.0/16", &packet, true)
}

#[test]
fn test_eval_ipv6_ok() -> Result<(), Box<dyn Error>> {
    let packet = v6_tcp()?;

    check("ip.src == 2001:db8::1", &packet, true)?;
    check("ip.src == 2001:db8::/32", &packet, true)?;
    check("ip.src == 2001:db9::/32", &packet, false)?;
    check("ip.src == ::/0", &packet, true)?;
    check("ip.src == 2001:db8::1/128", &packet, true)?;
    check("ip.src == 2001:db8::/128", &packet, false)?;
    check("ip.dst == fe80::/10", &packet, true)?;
    check("tcp.dstport == 443", &packet, true)
}

#[test]
fn test_eval_families_never_mix_ok() -> Result<(), Box<dyn Error>> {
    check("ip.addr == ::/0", &tcp(1, 2, &[]), false)?;
    check("ip.addr == 0.0.0.0/0", &v6_tcp()?, false)
}

#[test]
fn test_eval_protocol_ok() -> Result<(), Box<dyn Error>> {
    check("ip.proto == tcp", &tcp(1, 2, &[]), true)?;
    check("ip.proto == 17", &udp(1, 2), true)?;
    check("ip.proto == icmp", &icmp(), true)?;
    check("ip.proto != tcp", &icmp(), true)?;
    check("ip.proto < 6", &icmp(), true)
}

#[test]
fn test_eval_port_fields_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(51000, 80, &[]);

    check("tcp.port == 80", &packet, true)?;
    check("tcp.port == 51000", &packet, true)?;
    check("tcp.port == 443", &packet, false)?;
    check("tcp.srcport == 51000", &packet, true)?;
    check("tcp.srcport == 80", &packet, false)?;
    check("tcp.dstport == 80", &packet, true)?;
    check("udp.port == 53", &udp(53, 40000), true)?;
    check("udp.srcport == 53", &udp(53, 40000), true)?;
    check("udp.dstport == 53", &udp(53, 40000), false)
}

#[test]
fn test_eval_port_ordering_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(51000, 80, &[]);

    check("tcp.dstport < 1024", &packet, true)?;
    check("tcp.dstport <= 80", &packet, true)?;
    check("tcp.dstport < 80", &packet, false)?;
    check("tcp.dstport >= 80", &packet, true)?;
    check("tcp.dstport > 80", &packet, false)?;
    check("tcp.port > 50000", &packet, true)?;
    check("tcp.port > 60000", &packet, false)
}

#[test]
fn test_eval_not_equal_means_neither_side_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(51000, 80, &[]);

    check("tcp.port != 80", &packet, false)?;
    check("tcp.port != 443", &packet, true)?;
    check("ip.addr != 10.0.0.1", &packet, false)?;
    check("ip.addr != 8.8.8.8", &packet, true)
}

#[test]
fn test_eval_absent_field_is_false_ok() -> Result<(), Box<dyn Error>> {
    let packet = udp(1, 2);

    check("tcp.port == 1", &packet, false)?;
    check("tcp.port != 80", &packet, false)?;
    check("!(tcp.port == 80)", &packet, true)?;
    check("tcp.port", &packet, false)?;
    check("udp.port", &packet, true)?;
    check("udp.port == 1", &tcp(1, 2, &[]), false)
}

#[test]
fn test_eval_non_ip_packet_ok() -> Result<(), Box<dyn Error>> {
    let frame = common::ethernet(0x0806, &common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]));
    let filter = Filter::parse("ip || ip.addr != 1.2.3.4 || tcp")?;
    let packet = Packet::parse(LinkType::Ethernet, &frame)?;

    assert!(!filter.matches(&packet));
    assert!(Filter::parse("!ip")?.matches(&packet));
    Ok(())
}

#[test]
fn test_eval_http_fields_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(51000, 80, LOGIN);

    check("http.request.method == POST", &packet, true)?;
    check("http.request.method == \"POST\"", &packet, true)?;
    check("http.request.method == post", &packet, false)?;
    check("http.request.method != GET", &packet, true)?;
    check("http.host == example.com", &packet, true)?;
    check("http.host == \"EXAMPLE.com\"", &packet, true)?;
    check("http.host == other.com", &packet, false)?;
    check("http.host", &packet, true)
}

#[test]
fn test_eval_http_fields_absent_ok() -> Result<(), Box<dyn Error>> {
    let response = tcp(80, 51000, b"HTTP/1.1 200 OK\r\n\r\n");
    let plain = tcp(51000, 80, b"hello");
    let no_host = tcp(51000, 80, b"GET / HTTP/1.1\r\n\r\n");

    check("http.request.method == GET", &response, false)?;
    check("http.request.method != GET", &response, false)?;
    check("http.request.method", &response, false)?;
    check("http", &response, true)?;
    check("http.host == a.com", &plain, false)?;
    check("http.host", &no_host, false)?;
    check("http.request.method == GET", &no_host, true)
}

#[test]
fn test_eval_http_over_udp_payload_ok() -> Result<(), Box<dyn Error>> {
    let packet = common::ipv4(PROTO_UDP, CLIENT, SERVER, &common::udp(1, 2, LOGIN));

    check("http.request.method == POST", &packet, true)
}

#[test]
fn test_eval_logic_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(51000, 80, LOGIN);

    check("tcp && tcp.port == 80", &packet, true)?;
    check("tcp && udp", &packet, false)?;
    check("udp || tcp.port == 80", &packet, true)?;
    check("!udp", &packet, true)?;
    check("!!tcp", &packet, true)?;
    check(
        "ip.src == 10.0.0.0/8 && (tcp.port == 443 || http.request.method == POST)",
        &packet,
        true,
    )?;
    check("not (tcp and tcp.port == 80) or udp", &packet, false)
}

#[test]
fn test_eval_later_fragment_has_no_ports_ok() -> Result<(), Box<dyn Error>> {
    let mut packet = tcp(51000, 80, &[]);
    packet[6] = 0x00;
    packet[7] = 0x10;

    check("tcp.port == 80", &packet, false)?;
    check("tcp", &packet, false)?;
    check("ip.proto == tcp", &packet, true)
}

fn arp_frame() -> Vec<u8> {
    common::ethernet(0x0806, &common::arp(1, CLIENT, SERVER))
}

fn on_ethernet(expr: &str, frame: &[u8]) -> Result<bool, Box<dyn Error>> {
    Ok(Filter::parse(expr)?.matches(&Packet::parse(LinkType::Ethernet, frame)?))
}

#[test]
fn test_eval_arp_fields_ok() -> Result<(), Box<dyn Error>> {
    let frame = arp_frame();

    assert!(on_ethernet("arp", &frame)?);
    assert!(!on_ethernet("ip", &frame)?);
    assert!(!on_ethernet("ip.addr == 10.0.0.1", &frame)?);
    assert!(!on_ethernet("ip.addr != 10.0.0.1", &frame)?);
    assert!(!on_ethernet("icmp || tcp || udp", &frame)?);
    check("arp", &tcp(1, 2, &[]), false)
}

#[test]
fn test_eval_icmp_fields_ok() -> Result<(), Box<dyn Error>> {
    let echo = icmp();
    let unreachable = common::ipv4(PROTO_ICMP, CLIENT, SERVER, &common::icmp(3, 1, [0; 4]));

    check("icmp", &echo, true)?;
    check("icmpv6", &echo, false)?;
    check("icmp.type == 8", &echo, true)?;
    check("icmp.type == 0", &echo, false)?;
    check("icmp.type != 8", &unreachable, true)?;
    check("icmp.type < 8", &unreachable, true)?;
    check("icmp.type >= 3 && icmp.type <= 3", &unreachable, true)?;
    check("icmpv6.type == 8", &echo, false)?;
    check("icmp.type == 8", &tcp(1, 2, &[]), false)?;
    check("icmp.type != 8", &tcp(1, 2, &[]), false)
}

#[test]
fn test_eval_icmpv6_fields_ok() -> Result<(), Box<dyn Error>> {
    let src: Ipv6Addr = "fe80::1".parse()?;
    let dst: Ipv6Addr = "ff02::1".parse()?;
    let packet = common::ipv6(58, src, dst, &common::icmp(135, 0, [0; 4]));

    check("icmpv6", &packet, true)?;
    check("icmp", &packet, false)?;
    check("icmpv6.type == 135", &packet, true)?;
    check("icmpv6.type > 132 && icmpv6.type < 138", &packet, true)?;
    check("icmp.type == 135", &packet, false)?;
    check("ip.proto == icmpv6", &packet, true)
}

#[test]
fn test_eval_other_protocol_ok() -> Result<(), Box<dyn Error>> {
    let gre = common::ipv4(47, CLIENT, SERVER, &[0; 4]);

    check("ip.proto == 47", &gre, true)?;
    check("tcp || udp || icmp", &gre, false)?;
    check("ip && !tcp", &gre, true)
}

fn dns_udp(message: &[u8]) -> Vec<u8> {
    common::ipv4(PROTO_UDP, CLIENT, SERVER, &common::udp(40000, 53, message))
}

fn drive_response() -> Vec<u8> {
    dns_udp(&common::dns_response(
        "Drive.Google.com",
        1,
        0,
        &[
            common::dns_answer(1, &[142, 250, 1, 1]),
            common::dns_answer(28, &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7).octets()),
        ],
    ))
}

#[test]
fn test_eval_dns_fields_ok() -> Result<(), Box<dyn Error>> {
    let query = dns_udp(&common::dns_query("drive.google.com", 1));
    let response = drive_response();

    check("dns", &query, true)?;
    check("dns.qry.name == DRIVE.google.com", &query, true)?;
    check("dns.qry.name == google.com", &query, false)?;
    check("dns.flags.response == 0", &query, true)?;
    check("dns.flags.response == 1", &response, true)?;
    check("dns.a == 142.250.0.0/16", &response, true)?;
    check("dns.a == 10.0.0.0/8", &response, false)?;
    check("dns.aaaa == 2001:db8::/32", &response, true)?;
    check("dns.a", &query, false)?;
    check(
        "dns.qry.name == drive.google.com && !dns.flags.response == 1",
        &query,
        true,
    )
}

#[test]
fn test_eval_dns_fields_absent_ok() -> Result<(), Box<dyn Error>> {
    let plain = udp(40000, 53);

    check("dns", &plain, false)?;
    check("dns.qry.name", &plain, false)?;
    check("dns.qry.name != x", &plain, false)?;
    check("dns.flags.response == 0", &tcp(51000, 80, LOGIN), false)
}

#[test]
fn test_eval_tls_fields_ok() -> Result<(), Box<dyn Error>> {
    let hello = tcp(
        51000,
        443,
        &common::client_hello(Some("Login.Example.com"), 0),
    );
    let bare = tcp(51000, 443, &common::client_hello(None, 0));

    check("tls", &hello, true)?;
    check("tls.sni == login.example.com", &hello, true)?;
    check(
        "tls.handshake.extensions_server_name == login.example.com",
        &hello,
        true,
    )?;
    check("tls.sni != login.example.com", &hello, false)?;
    check("tls", &bare, true)?;
    check("tls.sni", &bare, false)?;
    check("tls", &tcp(51000, 443, b"\x17\x03\x03\x00\x01x"), false)
}

#[test]
fn test_eval_matches_app_uses_given_dissection_ok() -> Result<(), Box<dyn Error>> {
    use yeyo::dissect::{App, ClientHello};

    let filter = Filter::parse("tls.sni == late.example")?;
    let bytes = tcp(51000, 443, b"second half of a hello");
    let packet = Packet::parse(LinkType::Raw, &bytes)?;
    let joined = App::Tls(ClientHello {
        sni: Some("late.example".to_string()),
    });

    assert!(!filter.matches(&packet));
    assert!(filter.matches_app(&packet, Some(&joined)));
    assert!(!filter.matches_app(&packet, None));
    Ok(())
}

#[test]
fn test_eval_tcp_flags_ok() -> Result<(), Box<dyn Error>> {
    let flags = |bits| common::ipv4(PROTO_TCP, CLIENT, SERVER, &common::tcp(5000, 80, bits, &[]));
    let opening = "tcp.flags.syn == 1 && tcp.flags.ack == 0";

    check(opening, &flags(0x02), true)?;
    check(opening, &flags(0x12), false)?;
    check("tcp.flags.fin == 1", &flags(0x11), true)?;
    check("tcp.flags.reset == 1", &flags(0x04), true)?;
    check("tcp.flags.reset == 1", &flags(0x10), false)?;
    check("tcp.flags.push != 1", &flags(0x10), true)?;
    // Present on every TCP packet, like Wireshark; absent elsewhere.
    check("tcp.flags.syn", &flags(0), true)?;
    check("tcp.flags.syn == 0", &udp(1, 2), false)
}

#[test]
fn test_eval_frame_len_ok() -> Result<(), Box<dyn Error>> {
    let packet = udp(1, 2);

    check("frame.len == 28", &packet, true)?;
    check("frame.len > 28", &packet, false)?;
    check("frame.len <= 28", &packet, true)
}

#[test]
fn test_eval_frame_len_uses_wire_length_ok() -> Result<(), Box<dyn Error>> {
    let bytes = udp(1, 2);
    let mut packet = Packet::parse(LinkType::Raw, &bytes)?;
    packet.wire_len = 100_000;

    assert!(Filter::parse("frame.len == 100000")?.matches(&packet));
    Ok(())
}

#[test]
fn test_eval_http_uri_and_code_ok() -> Result<(), Box<dyn Error>> {
    let request = tcp(51000, 80, b"GET /Search?q=a HTTP/1.1\r\n\r\n");
    let response = tcp(80, 51000, b"HTTP/1.1 404 Not Found\r\n\r\n");

    check("http.request.uri == \"/Search?q=a\"", &request, true)?;
    check("http.request.uri contains Search", &request, true)?;
    check("http.request.uri contains search", &request, false)?;
    check("http.request.uri", &response, false)?;
    check("http.response.code >= 400", &response, true)?;
    check("http.response.code == 200", &response, false)?;
    check("http.response.code", &request, false)
}

#[test]
fn test_eval_contains_names_ignore_case_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(51000, 80, LOGIN);

    check("http.host contains EXAMPLE", &packet, true)?;
    check("http.host contains example.org", &packet, false)?;
    check("http.host contains \"\"", &packet, true)?;
    check("!(http.host contains example)", &packet, false)?;
    check("http.host contains x", &udp(1, 2), false)
}
