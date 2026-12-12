use crate::common;

use std::error::Error;
use std::net::{Ipv4Addr, Ipv6Addr};
use yeyo::dissect::{Answer, Data, Dns, Question, Rcode, RecordType};

const A: u16 = 1;
const CNAME: u16 = 5;
const AAAA: u16 = 28;
const HTTPS: u16 = 65;

fn names(dns: &Dns) -> Vec<&str> {
    dns.questions.iter().map(|q| q.name.as_str()).collect()
}

/// A query whose only label is `label`, raw bytes.
fn query_with_label(label: &[u8]) -> Vec<u8> {
    let mut bytes = common::dns_header(1, 0x0100, [1, 0, 0, 0]);
    bytes.push(label.len() as u8);
    bytes.extend_from_slice(label);
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

#[test]
fn test_dns_query_ok() -> Result<(), Box<dyn Error>> {
    let dns = Dns::parse(&common::dns_query("drive.google.com", A)).ok_or("not DNS")?;

    assert_eq!(dns.id, 0x1234);
    assert!(!dns.response);
    assert_eq!(dns.rcode, Rcode(0));
    assert_eq!(
        dns.questions,
        vec![Question {
            name: "drive.google.com".to_string(),
            kind: RecordType(A),
        }]
    );
    assert!(dns.answers.is_empty());
    Ok(())
}

#[test]
fn test_dns_response_answers_ok() -> Result<(), Box<dyn Error>> {
    // The CNAME's target is "cdn" plus a pointer to "google.com" in the question.
    let mut cname = vec![3];
    cname.extend_from_slice(b"cdn");
    cname.extend_from_slice(&[0xc0, 12 + 6]);
    let message = common::dns_response(
        "drive.google.com",
        A,
        0,
        &[
            common::dns_answer(CNAME, &cname),
            common::dns_answer(A, &[142, 250, 1, 1]),
            common::dns_answer(AAAA, &Ipv6Addr::LOCALHOST.octets()),
            common::dns_answer(HTTPS, &[1, 2, 3]),
        ],
    );

    let dns = Dns::parse(&message).ok_or("not DNS")?;

    assert!(dns.response);
    let data: Vec<&Data> = dns.answers.iter().map(|a| &a.data).collect();
    assert_eq!(
        data,
        [
            &Data::Cname("cdn.google.com".to_string()),
            &Data::A(Ipv4Addr::new(142, 250, 1, 1)),
            &Data::Aaaa(Ipv6Addr::LOCALHOST),
            &Data::Other,
        ]
    );
    assert_eq!(dns.answers[1].name, "drive.google.com");
    assert_eq!(dns.answers[1].ttl, 300);
    assert_eq!(dns.answers[3].kind, RecordType(HTTPS));
    Ok(())
}

#[test]
fn test_dns_nxdomain_rcode_ok() -> Result<(), Box<dyn Error>> {
    let dns = Dns::parse(&common::dns_response("nope.example", A, 3, &[])).ok_or("not DNS")?;

    assert_eq!(dns.rcode, Rcode(3));
    assert_eq!(dns.rcode.to_string(), "NXDOMAIN");
    Ok(())
}

#[test]
fn test_dns_root_name_ok() -> Result<(), Box<dyn Error>> {
    let dns = Dns::parse(&common::dns_query("", 2)).ok_or("not DNS")?;

    assert_eq!(names(&dns), ["."]);
    Ok(())
}

#[test]
fn test_dns_label_bytes_escaped_ok() -> Result<(), Box<dyn Error>> {
    let dns = Dns::parse(&query_with_label(b"a.b c\x1b[2J\\\xff")).ok_or("not DNS")?;

    assert_eq!(names(&dns), ["a\\.b\\032c\\027[2J\\092\\255"]);
    Ok(())
}

#[test]
fn test_dns_name_at_255_bytes_ok() -> Result<(), Box<dyn Error>> {
    // Three 63-byte labels and one 61-byte label: 4 + 63*3 + 61 + 1 = 255 bytes.
    let long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(61));
    let dns = Dns::parse(&common::dns_query(&long, A)).ok_or("not DNS")?;

    assert_eq!(names(&dns), [long.as_str()]);
    Ok(())
}

#[test]
fn test_dns_name_over_255_bytes_err() {
    let long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(62));

    assert_eq!(Dns::parse(&common::dns_query(&long, A)), None);
}

#[test]
fn test_dns_pointer_to_itself_err() {
    let mut bytes = common::dns_header(1, 0x0100, [1, 0, 0, 0]);
    bytes.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);

    assert_eq!(Dns::parse(&bytes), None);
}

#[test]
fn test_dns_pointer_forward_err() {
    let mut bytes = common::dns_header(1, 0x0100, [1, 0, 0, 0]);
    bytes.extend_from_slice(&[0xc0, 20, 0, 1, 0, 1, 0, 0, 1, b'a', 0]);

    assert_eq!(Dns::parse(&bytes), None);
}

#[test]
fn test_dns_pointer_loop_through_labels_err() {
    // Question at 12: label "a", then a pointer at 14 back to 12, which is
    // earlier than the pointer but not earlier than where this name started.
    let mut bytes = common::dns_header(1, 0x0100, [1, 0, 0, 0]);
    bytes.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);

    assert_eq!(Dns::parse(&bytes), None);
}

#[test]
fn test_dns_answer_pointer_loop_stops_answers_err() -> Result<(), Box<dyn Error>> {
    // An answer name at offset 30 that points to 32, which points back to 30.
    let mut message = common::dns_query("a.b", A);
    message[6..8].copy_from_slice(&1u16.to_be_bytes());
    let at = message.len();
    let target = (at + 2) as u8;
    message.extend_from_slice(&[0xc0, target, 0xc0, at as u8]);

    let dns = Dns::parse(&message).ok_or("not DNS")?;

    assert!(dns.answers.is_empty());
    Ok(())
}

#[test]
fn test_dns_reserved_label_types_err() {
    for first in [0x40, 0x80] {
        let mut bytes = common::dns_header(1, 0x0100, [1, 0, 0, 0]);
        bytes.extend_from_slice(&[first, 0, 0, 1, 0, 1]);

        assert_eq!(Dns::parse(&bytes), None, "label byte {first:#x}");
    }
}

#[test]
fn test_dns_every_truncation_err() {
    let query = common::dns_query("example.com", A);

    for len in 0..query.len() {
        assert_eq!(Dns::parse(&query[..len]), None, "cut at {len}");
    }
}

#[test]
fn test_dns_other_opcode_err() {
    let mut query = common::dns_query("example.com", A);
    // Opcode 5: dynamic update, whose sections mean something else.
    query[2] |= 5 << 3;

    assert_eq!(Dns::parse(&query), None);
}

#[test]
fn test_dns_empty_message_err() {
    assert_eq!(
        Dns::parse(&common::dns_header(1, 0x0100, [0, 0, 0, 0])),
        None
    );
}

#[test]
fn test_dns_huge_question_count_short_message_err() {
    let mut query = common::dns_query("example.com", A);
    query[4..6].copy_from_slice(&u16::MAX.to_be_bytes());

    assert_eq!(Dns::parse(&query), None);
}

#[test]
fn test_dns_questions_capped_at_16_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::dns_header(1, 0x0100, [20, 0, 0, 0]);
    for i in 0..20 {
        bytes.extend(common::dns_name(&format!("host{i}.local")));
        bytes.extend_from_slice(&[0, 1, 0, 1]);
    }

    let dns = Dns::parse(&bytes).ok_or("not DNS")?;

    assert_eq!(dns.questions.len(), 16);
    assert_eq!(dns.questions[15].name, "host15.local");
    Ok(())
}

#[test]
fn test_dns_answers_after_many_questions_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::dns_header(1, 0x8180, [20, 1, 0, 0]);
    for i in 0..20 {
        bytes.extend(common::dns_name(&format!("host{i}.local")));
        bytes.extend_from_slice(&[0, 1, 0, 1]);
    }
    bytes.extend(common::dns_answer(A, &[10, 0, 0, 9]));

    let dns = Dns::parse(&bytes).ok_or("not DNS")?;

    assert_eq!(dns.answers.len(), 1);
    assert_eq!(dns.answers[0].name, "host0.local");
    Ok(())
}

#[test]
fn test_dns_answers_capped_at_32_ok() -> Result<(), Box<dyn Error>> {
    let answers: Vec<Vec<u8>> = (0..40u8)
        .map(|i| common::dns_answer(A, &[10, 0, 0, i]))
        .collect();

    let dns = Dns::parse(&common::dns_response("a.b", A, 0, &answers)).ok_or("not DNS")?;

    assert_eq!(dns.answers.len(), 32);
    Ok(())
}

#[test]
fn test_dns_bad_answer_keeps_earlier_ok() -> Result<(), Box<dyn Error>> {
    let message = common::dns_response(
        "a.b",
        A,
        0,
        &[
            common::dns_answer(A, &[10, 0, 0, 1]),
            common::dns_answer(A, &[10, 0, 0, 2, 9]),
            common::dns_answer(A, &[10, 0, 0, 3]),
        ],
    );

    let dns = Dns::parse(&message).ok_or("not DNS")?;

    assert_eq!(dns.answers.len(), 1);
    Ok(())
}

#[test]
fn test_dns_cname_shorter_than_data_err() -> Result<(), Box<dyn Error>> {
    let mut cname = common::dns_name("x.y");
    cname.push(0);
    let message = common::dns_response("a.b", A, 0, &[common::dns_answer(CNAME, &cname)]);

    let dns = Dns::parse(&message).ok_or("not DNS")?;

    assert!(dns.answers.is_empty());
    Ok(())
}

#[test]
fn test_dns_answer_data_past_end_err() -> Result<(), Box<dyn Error>> {
    let mut message = common::dns_response("a.b", A, 0, &[common::dns_answer(A, &[1, 2, 3, 4])]);
    message.truncate(message.len() - 1);

    let dns = Dns::parse(&message).ok_or("not DNS")?;

    assert!(dns.answers.is_empty());
    Ok(())
}

#[test]
fn test_dns_answers_without_question_ok() -> Result<(), Box<dyn Error>> {
    // An mDNS announcement: no question, one answer with its own name.
    let mut bytes = common::dns_header(0, 0x8400, [0, 1, 0, 0]);
    bytes.extend(common::dns_name("printer.local"));
    bytes.extend_from_slice(&[0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 50]);

    let dns = Dns::parse(&bytes).ok_or("not DNS")?;

    assert!(dns.questions.is_empty());
    assert_eq!(
        dns.answers,
        vec![Answer {
            name: "printer.local".to_string(),
            kind: RecordType(A),
            ttl: 120,
            data: Data::A(Ipv4Addr::new(192, 168, 1, 50)),
        }]
    );
    Ok(())
}

#[test]
fn test_dns_tcp_length_prefix_ok() -> Result<(), Box<dyn Error>> {
    let query = common::dns_query("example.com", A);
    let mut payload = (query.len() as u16).to_be_bytes().to_vec();
    payload.extend_from_slice(&query);
    payload.extend_from_slice(b"next message");

    let dns = Dns::parse_tcp(&payload).ok_or("not DNS")?;

    assert_eq!(names(&dns), ["example.com"]);
    Ok(())
}

#[test]
fn test_dns_tcp_short_of_length_err() {
    let query = common::dns_query("example.com", A);
    let mut payload = ((query.len() + 1) as u16).to_be_bytes().to_vec();
    payload.extend_from_slice(&query);

    assert_eq!(Dns::parse_tcp(&payload), None);
    assert_eq!(Dns::parse_tcp(&[0]), None);
}

#[test]
fn test_dns_type_and_rcode_names_ok() {
    assert_eq!(RecordType(A).to_string(), "A");
    assert_eq!(RecordType(HTTPS).to_string(), "HTTPS");
    assert_eq!(RecordType(999).to_string(), "TYPE999");
    assert_eq!(Rcode(2).to_string(), "SERVFAIL");
    assert_eq!(Rcode(9).to_string(), "RCODE9");
}
