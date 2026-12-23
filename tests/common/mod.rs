#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::path::Path;
use std::path::PathBuf;
use yeyo::capture::{Capture, Frame};
use yeyo::error::YeyoError;

pub fn ipv6(next_header: u8, src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let payload_length = payload.len() as u16;
    let mut bytes = vec![0x60, 0x00, 0x00, 0x00];
    bytes.extend_from_slice(&payload_length.to_be_bytes());
    bytes.push(next_header);
    bytes.push(64);
    bytes.extend_from_slice(&src.octets());
    bytes.extend_from_slice(&dst.octets());
    bytes.extend_from_slice(payload);
    bytes
}

pub fn ipv6_ext(next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![next_header, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(payload);
    bytes
}

pub fn ipv6_fragment(next_header: u8, offset: u16, more: bool, id: u32, payload: &[u8]) -> Vec<u8> {
    let field = offset | u16::from(more);
    let mut bytes = vec![next_header, 0];
    bytes.extend_from_slice(&field.to_be_bytes());
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

pub fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
    ];
    bytes.extend_from_slice(&ethertype.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

pub fn ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total_length = (20 + payload.len()) as u16;
    let mut bytes = vec![0x45, 0x00];
    bytes.extend_from_slice(&total_length.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
    bytes.extend_from_slice(&src);
    bytes.extend_from_slice(&dst);
    bytes.extend_from_slice(payload);
    bytes
}

pub fn tcp(src_port: u16, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&src_port.to_be_bytes());
    bytes.extend_from_slice(&dst_port.to_be_bytes());
    bytes.extend_from_slice(&1000u32.to_be_bytes());
    bytes.extend_from_slice(&2000u32.to_be_bytes());
    bytes.push(0x50);
    bytes.push(flags);
    bytes.extend_from_slice(&65535u16.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes.extend_from_slice(payload);
    bytes
}

pub fn tcp_with_options(src_port: u16, dst_port: u16, words: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = tcp(src_port, dst_port, 0x10, &[]);
    bytes[12] = (5 + words) << 4;
    bytes.extend(std::iter::repeat_n(0x01, usize::from(words) * 4));
    bytes.extend_from_slice(payload);
    bytes
}

pub fn udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let length = (8 + payload.len()) as u16;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&src_port.to_be_bytes());
    bytes.extend_from_slice(&dst_port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(payload);
    bytes
}

pub fn vlan_tag(id: u16, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend_from_slice(&ethertype.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

pub fn loopback(family: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = family.to_le_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

pub fn pcap_header(link_type: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&0i32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&262_144u32.to_le_bytes());
    b.extend_from_slice(&link_type.to_le_bytes());
    b
}

pub fn pcap_record(data: &[u8], orig_len: u32) -> Vec<u8> {
    pcap_record_at(1, 0, data, orig_len)
}

pub fn pcap_record_at(sec: u32, usec: u32, data: &[u8], orig_len: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&sec.to_le_bytes());
    b.extend_from_slice(&usec.to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&orig_len.to_le_bytes());
    b.extend_from_slice(data);
    b
}

pub fn temp_file(name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let path = std::env::temp_dir().join(format!("yeyo-test-{name}.pcap"));
    std::fs::write(&path, bytes)?;
    Ok(path)
}

pub fn two_frames() -> Vec<u8> {
    let mut bytes = pcap_header(1);
    bytes.extend(pcap_record(&[1, 2, 3], 3));
    bytes.extend(pcap_record(&[4, 5], 2));
    bytes
}

pub fn read_all(path: &Path) -> Result<Vec<Frame>, YeyoError> {
    let mut cap = Capture::file(path)?;
    let mut frames = Vec::new();
    while let Some(frame) = cap.next_frame()? {
        frames.push(frame);
    }
    Ok(frames)
}

pub fn icmp(kind: u8, code: u8, rest: [u8; 4]) -> Vec<u8> {
    let mut bytes = vec![kind, code, 0, 0];
    bytes.extend_from_slice(&rest);
    bytes
}

pub fn arp(operation: u16, sender: [u8; 4], target: [u8; 4]) -> Vec<u8> {
    let mut bytes = vec![0, 1, 0x08, 0x00, 6, 4];
    bytes.extend_from_slice(&operation.to_be_bytes());
    bytes.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    bytes.extend_from_slice(&sender);
    bytes.extend_from_slice(&[0; 6]);
    bytes.extend_from_slice(&target);
    bytes
}

pub fn tcp_seq(src_port: u16, dst_port: u16, flags: u8, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = tcp(src_port, dst_port, flags, payload);
    bytes[4..8].copy_from_slice(&seq.to_be_bytes());
    bytes
}

/// A name in DNS wire format, without compression.
pub fn dns_name(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

/// A DNS header: id, flags and the four section counts.
pub fn dns_header(id: u16, flags: u16, counts: [u16; 4]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&flags.to_be_bytes());
    for count in counts {
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    bytes
}

/// A standard query for one name.
pub fn dns_query(name: &str, kind: u16) -> Vec<u8> {
    let mut bytes = dns_header(0x1234, 0x0100, [1, 0, 0, 0]);
    bytes.extend(dns_name(name));
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes
}

/// An answer record whose name points back at the question's name (offset 12).
pub fn dns_answer(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xc0, 12];
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&300u32.to_be_bytes());
    bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// A response to `dns_query(name, kind)` carrying these answer records.
pub fn dns_response(name: &str, kind: u16, rcode: u16, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = dns_query(name, kind);
    bytes[2..4].copy_from_slice(&(0x8180 | rcode).to_be_bytes());
    bytes[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
    for answer in answers {
        bytes.extend_from_slice(answer);
    }
    bytes
}

/// A TLS extension: type, length, data.
pub fn tls_extension(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = kind.to_be_bytes().to_vec();
    bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// A `server_name` extension holding one host name.
pub fn sni_extension(host: &[u8]) -> Vec<u8> {
    let mut entry = vec![0];
    entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    entry.extend_from_slice(host);
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend(entry);
    tls_extension(0, &list)
}

/// A ClientHello handshake message (no record header) with these extensions.
pub fn client_hello_message(extensions: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0xab; 32]);
    body.push(32);
    body.extend_from_slice(&[0xcd; 32]);
    body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02]);
    body.extend_from_slice(&[1, 0]);
    let joined: Vec<u8> = extensions.concat();
    body.extend_from_slice(&(joined.len() as u16).to_be_bytes());
    body.extend(joined);
    let mut message = vec![1];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend(body);
    message
}

/// Wraps handshake bytes in one TLS record.
pub fn tls_record(fragment: &[u8]) -> Vec<u8> {
    let mut bytes = vec![22, 3, 1];
    bytes.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
    bytes.extend_from_slice(fragment);
    bytes
}

/// A ClientHello in one record: padding first, then the server name if any, like
/// a browser that sends a large key share before it.
pub fn client_hello(sni: Option<&str>, padding: usize) -> Vec<u8> {
    let mut extensions = vec![tls_extension(21, &vec![0; padding])];
    if let Some(sni) = sni {
        extensions.push(sni_extension(sni.as_bytes()));
    }
    tls_record(&client_hello_message(&extensions))
}

/// A Linux cooked v1 header (hardware type Ethernet) before a payload.
pub fn cooked(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 4, 0, 1, 0, 6, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0, 0];
    bytes.extend_from_slice(&protocol.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// A Linux cooked v2 header on interface 3 before a payload.
pub fn cooked2(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = protocol.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0, 0, 0, 0, 0, 3, 0, 1, 0, 6]);
    bytes.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0, 0]);
    bytes.extend_from_slice(payload);
    bytes
}

/// A captured frame holding all of `bytes`.
pub fn frame(bytes: &[u8]) -> Frame {
    Frame {
        data: bytes.to_vec(),
        len: bytes.len() as u32,
        time: None,
    }
}

type Address = ([u8; 4], u16);

/// An IPv4 + TCP packet carrying the next bytes from `src` to `dst`.
///
/// Sequence and acknowledgment numbers continue from this test's earlier calls.
pub fn tcp_stream(src: Address, dst: Address, payload: &[u8]) -> Vec<u8> {
    thread_local! {
        static NEXT: RefCell<HashMap<(Address, Address), u32>> = RefCell::default();
    }
    let (seq, ack) = NEXT.with_borrow_mut(|next| {
        let ack = *next.entry((dst, src)).or_insert(5000);
        let seq = next.entry((src, dst)).or_insert(5000);
        let start = *seq;
        *seq += payload.len() as u32;
        (start, ack)
    });
    let mut tcp = tcp_seq(src.1, dst.1, 0x18, seq, payload);
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    ipv4(6, src.0, dst.0, &tcp)
}
