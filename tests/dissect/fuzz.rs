use crate::common;

use proptest::prelude::*;
use yeyo::dissect::{ClientHello, Dissector, Dns};
use yeyo::packet::Packet;
use yeyo::packet::link::LinkType;

fn mutated(
    mut bytes: Vec<u8>,
    edits: Vec<(prop::sample::Index, u8)>,
    cut: prop::sample::Index,
) -> Vec<u8> {
    for (at, value) in edits {
        let i = at.index(bytes.len());
        bytes[i] = value;
    }
    let keep = cut.index(bytes.len() + 1);
    bytes.truncate(keep);
    bytes
}

fn dns_response() -> Vec<u8> {
    let mut cname = vec![3];
    cname.extend_from_slice(b"cdn");
    cname.extend_from_slice(&[0xc0, 14]);
    common::dns_response(
        "a.example",
        1,
        0,
        &[
            common::dns_answer(5, &cname),
            common::dns_answer(1, &[1, 2, 3, 4]),
        ],
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn test_dns_random_bytes_never_panics_ok(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        let _ = Dns::parse(&bytes);
        let _ = Dns::parse_tcp(&bytes);
    }

    #[test]
    fn test_dns_mutated_response_never_panics_ok(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..12),
        cut in any::<prop::sample::Index>(),
    ) {
        let _ = Dns::parse(&mutated(dns_response(), edits, cut));
    }

    #[test]
    fn test_tls_random_bytes_never_panics_ok(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        let _ = ClientHello::parse(&bytes);
    }

    #[test]
    fn test_tls_mutated_hello_never_panics_ok(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..12),
        cut in any::<prop::sample::Index>(),
    ) {
        let hello = common::client_hello(Some("a.example"), 40);
        let _ = ClientHello::parse(&mutated(hello, edits, cut));
    }

    #[test]
    fn test_dissector_scrambled_segments_never_panics_ok(
        segments in prop::collection::vec(
            (any::<u16>(), any::<u8>(), any::<u32>(), any::<prop::sample::Index>(), 0usize..400),
            1..40,
        ),
    ) {
        // Pieces of a real hello at random sequence numbers, flags and ports.
        let hello = common::client_hello(Some("a.example"), 1600);
        let mut dissector = Dissector::new();
        for (port, flags, seq, start, len) in segments {
            let from = start.index(hello.len());
            let piece = &hello[from..(from + len).min(hello.len())];
            let tcp = common::tcp_seq(port % 4 + 50000, 443, flags, seq, piece);
            let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);
            if let Ok(packet) = Packet::parse(LinkType::Raw, &ip) {
                let _ = dissector.dissect(&packet);
            }
        }
    }
}
