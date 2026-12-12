use crate::common;

use std::error::Error;
use yeyo::dissect::{App, dissect};
use yeyo::packet::Packet;
use yeyo::packet::link::LinkType;

const A: u16 = 1;

fn over_udp(src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
    common::ipv4(
        17,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::udp(src, dst, payload),
    )
}

fn over_tcp(src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
    common::ipv4(
        6,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::tcp(src, dst, 0x18, payload),
    )
}

fn kind(bytes: &[u8]) -> Result<&'static str, Box<dyn Error>> {
    let packet = Packet::parse(LinkType::Raw, bytes)?;
    Ok(match dissect(&packet) {
        Some(App::Http(_)) => "http",
        Some(App::Dns(_)) => "dns",
        Some(App::Tls(_)) => "tls",
        None => "none",
    })
}

#[test]
fn test_dissect_http_ok() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        kind(&over_tcp(51000, 8080, b"GET / HTTP/1.1\r\n\r\n"))?,
        "http"
    );
    Ok(())
}

#[test]
fn test_dissect_dns_ports_either_side_ok() -> Result<(), Box<dyn Error>> {
    let query = common::dns_query("example.com", A);

    for (src, dst) in [(40000, 53), (53, 40000), (5353, 5353), (40000, 5355)] {
        assert_eq!(kind(&over_udp(src, dst, &query))?, "dns", "{src} > {dst}");
    }
    Ok(())
}

#[test]
fn test_dissect_dns_other_port_none_err() -> Result<(), Box<dyn Error>> {
    let query = common::dns_query("example.com", A);

    assert_eq!(kind(&over_udp(40000, 1234, &query))?, "none");
    Ok(())
}

#[test]
fn test_dissect_dns_over_tcp_ok() -> Result<(), Box<dyn Error>> {
    let query = common::dns_query("example.com", A);
    let mut payload = (query.len() as u16).to_be_bytes().to_vec();
    payload.extend(query);

    assert_eq!(kind(&over_tcp(40000, 53, &payload))?, "dns");
    Ok(())
}

#[test]
fn test_dissect_tls_any_tcp_port_ok() -> Result<(), Box<dyn Error>> {
    let hello = common::client_hello(Some("a.example"), 0);

    assert_eq!(kind(&over_tcp(40000, 8443, &hello))?, "tls");
    Ok(())
}

#[test]
fn test_dissect_tls_over_udp_none_err() -> Result<(), Box<dyn Error>> {
    let hello = common::client_hello(Some("a.example"), 0);

    assert_eq!(kind(&over_udp(40000, 443, &hello))?, "none");
    Ok(())
}

#[test]
fn test_dissect_split_hello_first_segment_none_err() -> Result<(), Box<dyn Error>> {
    let hello = common::client_hello(Some("late.example"), 1600);

    assert_eq!(kind(&over_tcp(40000, 443, &hello[..1400]))?, "none");
    Ok(())
}

#[test]
fn test_dissect_empty_and_unknown_none_err() -> Result<(), Box<dyn Error>> {
    assert_eq!(kind(&over_tcp(40000, 443, b""))?, "none");
    assert_eq!(
        kind(&over_tcp(40000, 443, b"\x17\x03\x03\x00\x10secret"))?,
        "none"
    );
    Ok(())
}
