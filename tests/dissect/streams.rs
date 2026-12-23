use crate::common;

use proptest::prelude::*;
use std::error::Error;
use yeyo::dissect::{App, Chunk, ClientHello, Dissected, Dissector, Http, Message, Piece};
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
    Ok(match dissector.dissect(&packet).message.app(&packet) {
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
fn test_hello_one_segment_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let hello = common::client_hello(Some("one.example"), 0);

    let got = feed(&mut d, 50000, PSH_ACK, ISN, &hello)?;

    assert_eq!(got, Some(Some("one.example".to_string())));
    Ok(())
}

#[test]
fn test_hello_two_segments_in_order_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();

    let one = feed(&mut d, 50000, ACK, ISN, &first)?;
    let two = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;

    assert_eq!(one, None);
    assert_eq!(two, late());
    Ok(())
}

#[test]
fn test_hello_sni_in_first_segment_reported_early_ok() -> Result<(), Box<dyn Error>> {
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
fn test_hello_out_of_order_after_syn_ok() -> Result<(), Box<dyn Error>> {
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
fn test_hello_out_of_order_without_syn_waits_for_retransmit_ok() -> Result<(), Box<dyn Error>> {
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
fn test_hello_duplicate_and_overlap_ok() -> Result<(), Box<dyn Error>> {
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
fn test_hello_sequence_wraps_ok() -> Result<(), Box<dyn Error>> {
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
fn test_hello_fin_and_rst_drop_flow_err() -> Result<(), Box<dyn Error>> {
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
fn test_hello_reported_once_ok() -> Result<(), Box<dyn Error>> {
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
fn test_hello_not_tls_after_syn_err() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    feed(&mut d, 50000, SYN, ISN - 1, &[])?;
    let got = feed(&mut d, 50000, PSH_ACK, ISN, b"SSH-2.0-OpenSSH_9.6\r\n")?;

    assert_eq!(got, None);
    Ok(())
}

#[test]
fn test_hello_too_many_segments_err() -> Result<(), Box<dyn Error>> {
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
fn test_hello_joins_despite_segment_far_ahead_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();

    feed(&mut d, 50000, ACK, ISN, &first)?;
    feed(&mut d, 50000, ACK, ISN + 1_000_000, b"far")?;
    let got = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;

    assert_eq!(got, late());
    Ok(())
}

#[test]
fn test_hello_quietest_stream_evicted_at_1024_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();
    let second_seq = ISN + first.len() as u32;

    for port in 40000..40000 + 1025 {
        feed(&mut d, port, ACK, ISN, &first)?;
    }
    let oldest = feed(&mut d, 40000, PSH_ACK, second_seq, &second)?;
    let newest = feed(&mut d, 40000 + 1024, PSH_ACK, second_seq, &second)?;

    assert_eq!(oldest, None);
    assert_eq!(newest, late());
    Ok(())
}

#[test]
fn test_hello_connections_kept_apart_ok() -> Result<(), Box<dyn Error>> {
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
fn test_hello_other_protocols_still_dissected_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let udp = common::udp(40000, 53, &common::dns_query("example.com", 1));
    let ip = common::ipv4(17, CLIENT, SERVER, &udp);

    let packet = Packet::parse(LinkType::Raw, &ip)?;
    let message = d.dissect(&packet).message;

    assert!(matches!(message.app(&packet), Some(App::Dns(_))));
    Ok(())
}

const CLIENT_PORT: u16 = 50000;

/// One packet of a connection between CLIENT and SERVER, port 80.
struct Sent<'a> {
    from_client: bool,
    flags: u8,
    seq: u32,
    ack: u32,
    payload: &'a [u8],
}

fn client(seq: u32, payload: &[u8]) -> Sent<'_> {
    Sent {
        from_client: true,
        flags: PSH_ACK,
        seq,
        ack: 1,
        payload,
    }
}

fn server_ack(ack: u32) -> Sent<'static> {
    Sent {
        from_client: false,
        flags: ACK,
        seq: 1,
        ack,
        payload: &[],
    }
}

fn bytes_of(sent: &Sent, server_port: u16) -> Vec<u8> {
    let (src, dst) = if sent.from_client {
        ((CLIENT, CLIENT_PORT), (SERVER, server_port))
    } else {
        ((SERVER, server_port), (CLIENT, CLIENT_PORT))
    };
    let mut tcp = common::tcp_seq(src.1, dst.1, sent.flags, sent.seq, sent.payload);
    tcp[8..12].copy_from_slice(&sent.ack.to_be_bytes());
    common::ipv4(6, src.0, dst.0, &tcp)
}

/// Chunks as text, `<n>` for a gap; the server's are prefixed with `S:`.
fn text(chunks: &[Chunk]) -> String {
    chunks
        .iter()
        .map(|chunk| {
            let side = if chunk.sender.src.port() == CLIENT_PORT {
                ""
            } else {
                "S:"
            };
            match &chunk.piece {
                Piece::Data(bytes) => format!("{side}{}", String::from_utf8_lossy(bytes)),
                Piece::Gap(len) => format!("{side}<{len}>"),
            }
        })
        .collect()
}

fn feed_all(d: &mut Dissector, packets: &[Sent]) -> Result<String, Box<dyn Error>> {
    let mut out = String::new();
    for sent in packets {
        let bytes = bytes_of(sent, 80);
        out.push_str(&text(
            &d.dissect(&Packet::parse(LinkType::Raw, &bytes)?).chunks,
        ));
    }
    Ok(out)
}

#[test]
fn test_stream_reorders_and_drops_repeats_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let got = feed_all(
        &mut d,
        &[
            client(100, b"ab"),
            client(104, b"ef"),
            client(104, b"ef"),
            client(102, b"cd"),
            client(100, b"abcdefgh"),
            client(102, b"cd"),
        ],
    )?;

    assert_eq!(got, "abcdefgh");
    Ok(())
}

#[test]
fn test_stream_gap_marked_once_receiver_acknowledges_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let held = feed_all(&mut d, &[client(100, b"ab"), client(110, b"kl")])?;
    let early = feed_all(&mut d, &[server_ack(102)])?;
    let released = feed_all(&mut d, &[server_ack(112)])?;

    assert_eq!(held, "ab");
    assert_eq!(early, "");
    assert_eq!(released, "<8>kl");
    Ok(())
}

#[test]
fn test_stream_ack_up_to_held_segment_releases_it_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let got = feed_all(
        &mut d,
        &[client(100, b"ab"), client(110, b"kl"), server_ack(110)],
    )?;

    assert_eq!(got, "ab<8>kl");
    Ok(())
}

#[test]
fn test_stream_late_data_after_gap_still_delivered_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let got = feed_all(
        &mut d,
        &[
            client(100, b"ab"),
            server_ack(110),
            client(102, b"cdefghij"),
            client(102, b"cdefghij"),
            client(110, b"kl"),
        ],
    )?;

    assert_eq!(got, "ab<8>cdefghijkl");
    Ok(())
}

#[test]
fn test_stream_data_before_first_seen_segment_delivered_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let got = feed_all(&mut d, &[client(104, b"ef"), client(100, b"abcd")])?;

    assert_eq!(got, "efabcd");
    Ok(())
}

#[test]
fn test_stream_fin_is_not_a_missing_byte_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let mut last = client(100, b"bye");
    last.flags = FIN_ACK;

    let got = feed_all(&mut d, &[last, server_ack(104), client(100, b"bye")])?;

    assert_eq!(got, "bye");
    Ok(())
}

#[test]
fn test_stream_reset_releases_held_bytes_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let mut reset = client(120, b"");
    reset.flags = RST;

    let got = feed_all(&mut d, &[client(100, b"ab"), client(110, b"kl"), reset])?;

    assert_eq!(got, "ab<8>kl");
    Ok(())
}

#[test]
fn test_stream_reused_ports_start_over_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let syn = |seq| Sent {
        flags: SYN,
        ..client(seq, b"")
    };

    let got = feed_all(
        &mut d,
        &[
            syn(99),
            client(100, b"old"),
            syn(49),
            syn(49),
            client(50, b"new"),
            // Far outside any window: another connection whose SYN wasn't captured.
            client(3_000_000_000, b"far"),
        ],
    )?;

    assert_eq!(got, "oldnewfar");
    Ok(())
}

#[test]
fn test_stream_wild_ack_ignored_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let got = feed_all(
        &mut d,
        &[
            client(100, b"ab"),
            server_ack(1_500_000_000),
            client(102, b"cd"),
        ],
    )?;

    assert_eq!(got, "abcd");
    Ok(())
}

#[test]
fn test_stream_held_bytes_are_bounded_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let big = vec![b'x'; 1000];
    feed_all(&mut d, &[client(100, b"ab")])?;

    let mut released = String::new();
    let mut sent = 0;
    while released.is_empty() && sent < 1000 {
        released = feed_all(&mut d, &[client(200 + sent * 1000, &big)])?;
        sent += 1;
    }

    assert!(released.starts_with("<98>x"));
    assert!((250..300).contains(&sent), "gave up after {sent} KB");
    Ok(())
}

#[test]
fn test_stream_finish_returns_held_bytes_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    feed_all(&mut d, &[client(100, b"ab"), client(110, b"kl")])?;

    assert_eq!(text(&d.finish()), "<8>kl");
    assert!(d.finish().is_empty());
    Ok(())
}

#[test]
fn test_stream_snaplen_cut_marked_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let whole = bytes_of(&client(100, b"abcdefgh"), 80);
    let mut cut = Packet::parse_partial(LinkType::Raw, &whole[..43])?;
    cut.wire_len = whole.len();

    let first = text(&d.dissect(&cut).chunks);
    let next = feed_all(&mut d, &[client(108, b"ij")])?;

    assert_eq!(first, "abc<5>");
    assert_eq!(next, "ij");
    Ok(())
}

#[test]
fn test_stream_lying_ip_length_is_not_a_gap_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    // The header claims 60,000 bytes, but the frame wasn't cut by the capture.
    let mut lying = bytes_of(&client(100, b"ab"), 80);
    lying[2..4].copy_from_slice(&60_000u16.to_be_bytes());

    let first = text(
        &d.dissect(&Packet::parse_partial(LinkType::Raw, &lying)?)
            .chunks,
    );
    let next = feed_all(&mut d, &[client(102, b"cd")])?;

    assert_eq!((first.as_str(), next.as_str()), ("ab", "cd"));
    Ok(())
}

/// Feeds packets and returns, for each, the request's method and `Host`.
fn requests(packets: &[Sent]) -> Result<Vec<Option<String>>, Box<dyn Error>> {
    let mut d = Dissector::new();
    let mut found = Vec::new();
    for sent in packets {
        let bytes = bytes_of(sent, 80);
        let packet = Packet::parse(LinkType::Raw, &bytes)?;
        let Dissected { message, .. } = d.dissect(&packet);
        found.push(match message.app(&packet) {
            Some(App::Http(http @ Http::Request { .. })) => Some(format!(
                "{} {}",
                http.method().unwrap_or("?"),
                http.host().unwrap_or("-")
            )),
            _ => None,
        });
    }
    Ok(found)
}

#[test]
fn test_http_split_headers_reported_once_on_last_ok() -> Result<(), Box<dyn Error>> {
    let got = requests(&[
        client(100, b"PO"),
        client(102, b"ST / HTTP/1.1\r\nHost: a.c"),
        client(126, b"om\r\n\r\nbody"),
        client(126, b"om\r\n\r\nbody"),
    ])?;

    assert_eq!(got, [None, None, Some("POST a.com".to_string()), None]);
    Ok(())
}

#[test]
fn test_http_incomplete_headers_reported_when_stream_ends_ok() -> Result<(), Box<dyn Error>> {
    let start = b"GET / HTTP/1.1\r\nHost: a.com\r\nX: ";
    for flags in [FIN_ACK, RST] {
        let end = Sent {
            flags,
            ..client(100 + start.len() as u32, b"")
        };

        let got = requests(&[client(100, start), end])?;

        assert_eq!(got, [None, Some("GET a.com".to_string())]);
    }
    Ok(())
}

#[test]
fn test_http_headers_cut_by_gap_reported_on_senders_next_packet_ok() -> Result<(), Box<dyn Error>> {
    let got = requests(&[
        client(100, b"GET / HTTP/1.1\r\nHost: a.com\r\nX: "),
        server_ack(1000),
        client(1000, b"later"),
    ])?;

    assert_eq!(got, [None, None, Some("GET a.com".to_string())]);
    Ok(())
}

#[test]
fn test_http_request_after_false_start_found_ok() -> Result<(), Box<dyn Error>> {
    let got = requests(&[
        client(100, b"G"),
        client(101, b"GET / HTTP/1.1\r\nHost: b\r\n\r\n"),
    ])?;

    assert_eq!(got, [None, Some("GET b".to_string())]);
    Ok(())
}

#[test]
fn test_http_endless_headers_given_up_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let filler = vec![b'a'; 1400];
    let mut seq = 100;
    let mut reported = None;
    for i in 0..100 {
        let payload = if i == 0 {
            b"GET / HTTP/1.1\r\nHost: a\r\nX: ".as_slice()
        } else {
            &filler
        };
        let bytes = bytes_of(&client(seq, payload), 80);
        let packet = Packet::parse(LinkType::Raw, &bytes)?;
        if d.dissect(&packet).message != Message::None {
            reported = Some(i);
            break;
        }
        seq += payload.len() as u32;
    }

    assert!(matches!(reported, Some(40..50)), "{reported:?}");
    Ok(())
}

#[test]
fn test_dns_over_tcp_split_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let query = common::dns_query("example.com", 1);
    let mut message = (query.len() as u16).to_be_bytes().to_vec();
    message.extend(query);
    let first = bytes_of(&client(100, &message[..1]), 53);
    let second = bytes_of(&client(101, &message[1..]), 53);

    let one = d.dissect(&Packet::parse(LinkType::Raw, &first)?);
    let packet = Packet::parse(LinkType::Raw, &second)?;
    let two = d.dissect(&packet);

    assert_eq!(one.message, Message::None);
    assert!(matches!(two.message.app(&packet), Some(App::Dns(_))));
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn test_stream_any_order_and_overlap_gives_original_ok(
        original in prop::collection::vec(any::<u8>(), 1..3000),
        start in any::<u32>(),
        cuts in prop::collection::vec((any::<prop::sample::Index>(), 1usize..400), 0..30),
        order in any::<u64>(),
    ) {
        // Even pieces cover everything; random ones overlap them.
        let mut pieces: Vec<(usize, usize)> = (0..original.len())
            .step_by(100)
            .map(|from| (from, (from + 100).min(original.len())))
            .collect();
        for (at, len) in cuts {
            let from = at.index(original.len());
            pieces.push((from, (from + len).min(original.len())));
        }
        // A cheap shuffle, different for each `order`.
        pieces.sort_by_key(|&(from, to)| {
            (from as u64 ^ order).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ to as u64
        });

        let mut d = Dissector::new();
        let syn = Sent { flags: SYN, ..client(start.wrapping_sub(1), b"") };
        let mut got = Vec::new();
        let mut packets = vec![bytes_of(&syn, 9999)];
        for (from, to) in pieces {
            let seq = start.wrapping_add(from as u32);
            packets.push(bytes_of(&client(seq, &original[from..to]), 9999));
        }
        for bytes in &packets {
            let packet = Packet::parse(LinkType::Raw, bytes).expect("a valid packet");
            for chunk in d.dissect(&packet).chunks {
                match chunk.piece {
                    Piece::Data(bytes) => got.extend_from_slice(&bytes),
                    Piece::Gap(len) => prop_assert!(false, "gap of {len}"),
                }
            }
        }
        prop_assert_eq!(got, original);
    }

    #[test]
    fn test_stream_random_packets_never_panic_ok(
        packets in prop::collection::vec(
            (any::<bool>(), any::<u8>(), prop_oneof![0u32..5000, any::<u32>()],
             prop_oneof![0u32..5000, any::<u32>()], 0usize..600, 0usize..600),
            1..120,
        ),
    ) {
        let mut d = Dissector::new();
        let payload: Vec<u8> = b"GET / HTTP/1.1\r\nA: b\r\n".iter().copied().cycle().take(600).collect();
        for (from_client, flags, seq, ack, len, kept) in packets {
            let sent = Sent { from_client, flags, seq, ack, payload: &payload[..len] };
            let bytes = bytes_of(&sent, 53);
            let kept = 40 + kept.min(len);
            let mut packet = Packet::parse_partial(LinkType::Raw, &bytes[..kept]).expect("cut packets parse");
            packet.wire_len = bytes.len();
            let found = d.dissect(&packet);
            let _ = found.message.app(&packet);
        }
        d.finish();
    }
}
