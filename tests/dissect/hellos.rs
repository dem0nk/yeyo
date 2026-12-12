use crate::common;

use std::error::Error;
use yeyo::dissect::{App, ClientHello, Dissector};
use yeyo::packet::Packet;
use yeyo::packet::link::LinkType;

const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH_ACK: u8 = 0x18;
const FIN_ACK: u8 = 0x11;
const RST: u8 = 0x04;
const ISN: u32 = 5000;

/// Feeds one client-to-server segment; returns the server name if a hello completed.
fn feed(
    dissector: &mut Dissector,
    port: u16,
    flags: u8,
    seq: u32,
    payload: &[u8],
) -> Result<Option<Option<String>>, Box<dyn Error>> {
    let tcp = common::tcp_seq(port, 443, flags, seq, payload);
    let ip = common::ipv4(6, CLIENT, SERVER, &tcp);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    Ok(match dissector.dissect(&packet) {
        Some(App::Tls(ClientHello { sni })) => Some(sni),
        _ => None,
    })
}

/// A hello whose server name is in its second half, split there into two segments.
fn halves() -> (Vec<u8>, Vec<u8>) {
    let hello = common::client_hello(Some("late.example"), 1600);
    let (first, second) = hello.split_at(1400);
    (first.to_vec(), second.to_vec())
}

fn late() -> Option<Option<String>> {
    Some(Some("late.example".to_string()))
}

#[test]
fn test_hellos_one_segment_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let hello = common::client_hello(Some("one.example"), 0);

    let got = feed(&mut d, 50000, PSH_ACK, ISN, &hello)?;

    assert_eq!(got, Some(Some("one.example".to_string())));
    Ok(())
}

#[test]
fn test_hellos_two_segments_in_order_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();

    let one = feed(&mut d, 50000, ACK, ISN, &first)?;
    let two = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;

    assert_eq!(one, None);
    assert_eq!(two, late());
    Ok(())
}

#[test]
fn test_hellos_sni_in_first_segment_reported_early_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let message = common::client_hello_message(&[
        common::sni_extension(b"early.example"),
        common::tls_extension(21, &[0; 1600]),
    ]);
    let hello = common::tls_record(&message);

    let one = feed(&mut d, 50000, ACK, ISN, &hello[..1400])?;
    let two = feed(&mut d, 50000, PSH_ACK, ISN + 1400, &hello[1400..])?;

    assert_eq!(one, Some(Some("early.example".to_string())));
    assert_eq!(two, None);
    Ok(())
}

#[test]
fn test_hellos_out_of_order_after_syn_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();

    feed(&mut d, 50000, SYN, ISN - 1, &[])?;
    let two = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;
    let one = feed(&mut d, 50000, ACK, ISN, &first)?;

    assert_eq!(two, None);
    assert_eq!(one, late());
    Ok(())
}

#[test]
fn test_hellos_out_of_order_without_syn_waits_for_retransmit_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();
    let second_seq = ISN + first.len() as u32;

    let early = feed(&mut d, 50000, PSH_ACK, second_seq, &second)?;
    let one = feed(&mut d, 50000, ACK, ISN, &first)?;
    let again = feed(&mut d, 50000, PSH_ACK, second_seq, &second)?;

    assert_eq!((early, one), (None, None));
    assert_eq!(again, late());
    Ok(())
}

#[test]
fn test_hellos_duplicate_and_overlap_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();

    feed(&mut d, 50000, ACK, ISN, &first)?;
    feed(&mut d, 50000, ACK, ISN, &first)?;
    // A retransmission that starts 100 bytes back and runs to the end.
    let mut overlap = first[first.len() - 100..].to_vec();
    overlap.extend_from_slice(&second);
    let got = feed(
        &mut d,
        50000,
        PSH_ACK,
        ISN + first.len() as u32 - 100,
        &overlap,
    )?;

    assert_eq!(got, late());
    Ok(())
}

#[test]
fn test_hellos_sequence_wraps_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();
    let start = u32::MAX - 100;

    feed(&mut d, 50000, ACK, start, &first)?;
    let got = feed(
        &mut d,
        50000,
        PSH_ACK,
        start.wrapping_add(first.len() as u32),
        &second,
    )?;

    assert_eq!(got, late());
    Ok(())
}

#[test]
fn test_hellos_fin_and_rst_drop_flow_err() -> Result<(), Box<dyn Error>> {
    for end in [FIN_ACK, RST] {
        let mut d = Dissector::new();
        let (first, second) = halves();

        feed(&mut d, 50000, ACK, ISN, &first)?;
        feed(&mut d, 50000, end, ISN + first.len() as u32, &[])?;
        let got = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;

        assert_eq!(got, None, "flags {end:#x}");
    }
    Ok(())
}

#[test]
fn test_hellos_reported_once_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();
    let second_seq = ISN + first.len() as u32;

    feed(&mut d, 50000, ACK, ISN, &first)?;
    feed(&mut d, 50000, PSH_ACK, second_seq, &second)?;
    let again = feed(&mut d, 50000, PSH_ACK, second_seq, &second)?;

    assert_eq!(again, None);
    Ok(())
}

#[test]
fn test_hellos_not_tls_after_syn_err() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    feed(&mut d, 50000, SYN, ISN - 1, &[])?;
    let got = feed(&mut d, 50000, PSH_ACK, ISN, b"SSH-2.0-OpenSSH_9.6\r\n")?;

    assert_eq!(got, None);
    Ok(())
}

#[test]
fn test_hellos_too_many_segments_err() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let hello = common::client_hello(Some("tiny.example"), 100);
    let chunks: Vec<&[u8]> = hello.chunks(hello.len().div_ceil(20)).collect();
    assert!(chunks.len() > 16);

    let mut seq = ISN;
    let mut got = Vec::new();
    for chunk in chunks {
        got.push(feed(&mut d, 50000, ACK, seq, chunk)?);
        seq += chunk.len() as u32;
    }

    assert!(got.iter().all(Option::is_none), "{got:?}");
    Ok(())
}

#[test]
fn test_hellos_segment_far_ahead_drops_flow_err() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();

    feed(&mut d, 50000, ACK, ISN, &first)?;
    feed(&mut d, 50000, ACK, ISN + 1_000_000, b"far")?;
    let got = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;

    assert_eq!(got, None);
    Ok(())
}

#[test]
fn test_hellos_oldest_flow_evicted_at_256_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();
    let second_seq = ISN + first.len() as u32;

    for port in 40000..40000 + 257 {
        feed(&mut d, port, ACK, ISN, &first)?;
    }
    let oldest = feed(&mut d, 40000, PSH_ACK, second_seq, &second)?;
    let newest = feed(&mut d, 40000 + 256, PSH_ACK, second_seq, &second)?;

    assert_eq!(oldest, None);
    assert_eq!(newest, late());
    Ok(())
}

#[test]
fn test_hellos_connections_kept_apart_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();
    let other = common::client_hello(Some("other.example"), 1600);

    feed(&mut d, 50000, ACK, ISN, &first)?;
    feed(&mut d, 50001, ACK, ISN, &other[..1400])?;
    let mine = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;
    let theirs = feed(&mut d, 50001, PSH_ACK, ISN + 1400, &other[1400..])?;

    assert_eq!(mine, late());
    assert_eq!(theirs, Some(Some("other.example".to_string())));
    Ok(())
}

#[test]
fn test_hellos_other_protocols_still_dissected_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let udp = common::udp(40000, 53, &common::dns_query("example.com", 1));
    let ip = common::ipv4(17, CLIENT, SERVER, &udp);

    let app = d.dissect(&Packet::parse(LinkType::Raw, &ip)?);

    assert!(matches!(app, Some(App::Dns(_))));
    Ok(())
}
