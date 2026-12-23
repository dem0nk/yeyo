use crate::common;

use std::error::Error;
use std::time::{Duration, UNIX_EPOCH};
use yeyo::dissect::dissect;
use yeyo::error::{Layer, YeyoError};
use yeyo::packet::Packet;
use yeyo::packet::link::LinkType;
use yeyo::render::{Json, Meta};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];

fn meta(len: usize) -> Meta {
    Meta {
        number: 7,
        time: Some(UNIX_EPOCH + Duration::from_micros(1_700_000_000_000_042)),
        len: len as u32,
        captured: len,
    }
}

/// The object for one packet, without the fields every object starts with.
fn object(link_type: LinkType, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let packet = Packet::parse(link_type, bytes)?;
    let mut out = Vec::new();
    Json::new(&mut out).packet(&meta(bytes.len()), &packet, dissect(&packet).as_ref())?;
    let text = String::from_utf8(out)?;
    let start = format!(
        "{{\"number\":7,\"time\":1700000000.000042,\"len\":{0},\"captured\":{0},",
        bytes.len()
    );
    let rest = text.strip_prefix(&start).ok_or("wrong start")?;
    Ok(rest.strip_suffix("}\n").ok_or("wrong end")?.to_string())
}

fn over_tcp(payload: &[u8]) -> Vec<u8> {
    common::ipv4(6, A, B, &common::tcp(51000, 80, 0x18, payload))
}

const TCP: &str = r#""src":"10.0.0.1","src_port":51000,"dst":"10.0.0.2","dst_port":80,"protocol":"TCP","ip_protocol":6,"tcp":{"flags":["PSH","ACK"],"seq":1000,"ack":2000,"window":65535}"#;

#[test]
fn test_json_tcp_ok() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        object(LinkType::Raw, &over_tcp(b"abc"))?,
        format!(r#"{TCP},"payload_len":3"#)
    );
    Ok(())
}

#[test]
fn test_json_http_request_and_response_ok() -> Result<(), Box<dyn Error>> {
    let request = object(
        LinkType::Raw,
        &over_tcp(b"GET /a?b=\"c\" HTTP/1.1\r\nHost: a.com\r\n\r\n"),
    )?;
    let response = object(LinkType::Raw, &over_tcp(b"HTTP/1.1 404 Not Found\r\n\r\n"))?;

    assert!(request.ends_with(r#""http":{"method":"GET","uri":"/a?b=\"c\"","version":"HTTP/1.1","host":"a.com","headers":[{"name":"Host","value":"a.com"}]}"#), "{request}");
    assert!(
        response.ends_with(
            r#""http":{"code":404,"reason":"Not Found","version":"HTTP/1.1","headers":[]}"#
        ),
        "{response}"
    );
    Ok(())
}

#[test]
fn test_json_dns_ok() -> Result<(), Box<dyn Error>> {
    let message = common::dns_response(
        "a.com",
        1,
        0,
        &[
            common::dns_answer(1, &[1, 2, 3, 4]),
            common::dns_answer(16, b"x"),
        ],
    );
    let packet = common::ipv4(17, A, B, &common::udp(53, 4000, &message));

    let got = object(LinkType::Raw, &packet)?;

    assert!(got.ends_with(r#""dns":{"id":4660,"response":true,"rcode":"NOERROR","questions":[{"name":"a.com","type":"A"}],"answers":[{"name":"a.com","type":"A","ttl":300,"data":"1.2.3.4"},{"name":"a.com","type":"TXT","ttl":300}]}"#), "{got}");
    Ok(())
}

#[test]
fn test_json_tls_with_and_without_name_ok() -> Result<(), Box<dyn Error>> {
    let named = object(
        LinkType::Raw,
        &over_tcp(&common::client_hello(Some("a.com"), 0)),
    )?;
    let unnamed = object(LinkType::Raw, &over_tcp(&common::client_hello(None, 0)))?;

    assert!(named.ends_with(r#""tls":{"sni":"a.com"}"#));
    assert!(unnamed.ends_with(r#""tls":{}"#));
    Ok(())
}

#[test]
fn test_json_icmp_arp_and_others_ok() -> Result<(), Box<dyn Error>> {
    let ping = common::ipv4(1, A, B, &common::icmp(8, 0, [0, 1, 0, 5]));
    let arp = common::ethernet(0x0806, &common::arp(1, A, B));
    let gre = common::ipv4(47, A, B, &[0; 4]);
    let lldp = common::ethernet(0x88cc, &[1, 2]);

    assert!(object(LinkType::Raw, &ping)?.contains(
        r#""protocol":"ICMP","ip_protocol":1,"icmp":{"type":8,"code":0,"name":"echo request","id":1,"seq":5}"#
    ));
    assert_eq!(
        object(LinkType::Ethernet, &arp)?,
        r#""src":"10.0.0.1","dst":"10.0.0.2","protocol":"ARP","arp":{"operation":1,"sender_mac":"aa:bb:cc:dd:ee:ff","target_mac":"00:00:00:00:00:00"},"payload_len":0"#
    );
    assert!(object(LinkType::Raw, &gre)?.contains(r#""protocol":"other","ip_protocol":47"#));
    assert_eq!(
        object(LinkType::Ethernet, &lldp)?,
        r#""ethertype":35020,"protocol":"other","payload_len":2"#
    );
    Ok(())
}

#[test]
fn test_json_vlans_and_fragment_ok() -> Result<(), Box<dyn Error>> {
    let mut fragment = common::ipv4(17, A, B, b"later piece");
    fragment[6..8].copy_from_slice(&0x0010u16.to_be_bytes());
    let bytes = common::ethernet(0x8100, &common::vlan_tag(42, 0x0800, &fragment));

    let got = object(LinkType::Ethernet, &bytes)?;

    assert!(got.starts_with(r#""vlans":[42],"src":"#));
    assert!(got.contains(r#""protocol":"UDP","ip_protocol":17,"fragment":true,"payload_len":11"#));
    Ok(())
}

#[test]
fn test_json_hostile_text_escaped_ok() -> Result<(), Box<dyn Error>> {
    let request = "GET / HTTP/1.1\r\nX: \\\u{1b}[2J\t\u{9b}\u{202e}\u{2028}é\r\n\r\n";

    let got = object(LinkType::Raw, &over_tcp(request.as_bytes()))?;

    assert!(
        got.contains(r#""value":"\\\u001b[2J\u0009\u009b\u202e\u2028é""#),
        "{got}"
    );
    Ok(())
}

#[test]
fn test_json_bad_and_untimed_packet_ok() -> Result<(), Box<dyn Error>> {
    let err = YeyoError::Truncated {
        layer: Layer::Tcp,
        needed: 20,
        got: 4,
    };
    let mut out = Vec::new();
    let untimed = Meta {
        time: None,
        ..meta(58)
    };

    Json::new(&mut out).bad(&untimed, &err)?;

    assert_eq!(
        String::from_utf8(out)?,
        "{\"number\":7,\"time\":null,\"len\":58,\"captured\":58,\"error\":\"truncated TCP header: needed 20 bytes, got 4\"}\n"
    );
    Ok(())
}
