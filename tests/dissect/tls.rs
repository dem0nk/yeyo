use crate::common;

use yeyo::dissect::ClientHello;

fn sni(bytes: &[u8]) -> Option<Option<String>> {
    ClientHello::parse(bytes).map(|hello| hello.sni)
}

#[test]
fn test_tls_hello_sni_ok() {
    let hello = common::client_hello(Some("drive.google.com"), 0);

    assert_eq!(sni(&hello), Some(Some("drive.google.com".to_string())));
}

#[test]
fn test_tls_hello_without_sni_ok() {
    assert_eq!(sni(&common::client_hello(None, 10)), Some(None));
}

#[test]
fn test_tls_hello_without_extensions_ok() {
    let mut message = common::client_hello_message(&[]);
    // Drop the empty extensions block and shorten the declared length to match.
    message.truncate(message.len() - 2);
    let len = (message.len() - 4) as u32;
    message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);

    assert_eq!(sni(&common::tls_record(&message)), Some(None));
}

#[test]
fn test_tls_sni_escaped_ok() {
    let extension = common::sni_extension(b"evil host\x1b[2J");
    let hello = common::tls_record(&common::client_hello_message(&[extension]));

    assert_eq!(sni(&hello), Some(Some("evil\\032host\\027[2J".to_string())));
}

#[test]
fn test_tls_sni_found_before_end_ok() {
    // The name comes first, so it's found even though the rest is missing.
    let extensions = [
        common::sni_extension(b"a.example"),
        common::tls_extension(21, &[0; 500]),
    ];
    let hello = common::tls_record(&common::client_hello_message(&extensions));

    assert_eq!(sni(&hello[..120]), Some(Some("a.example".to_string())));
}

#[test]
fn test_tls_sni_after_cut_none_err() {
    let hello = common::client_hello(Some("a.example"), 500);

    assert_eq!(sni(&hello[..300]), None);
}

#[test]
fn test_tls_every_prefix_never_wrong_ok() {
    let hello = common::client_hello(Some("a.example"), 40);

    for len in 0..hello.len() {
        let got = sni(&hello[..len]);
        assert!(
            got.is_none() || got == Some(Some("a.example".to_string())),
            "cut at {len}: {got:?}"
        );
    }
}

#[test]
fn test_tls_split_across_records_ok() {
    let message = common::client_hello_message(&[
        common::tls_extension(21, &[0; 100]),
        common::sni_extension(b"split.example"),
    ]);
    let (first, second) = message.split_at(60);
    let mut stream = common::tls_record(first);
    stream.extend(common::tls_record(second));

    assert_eq!(sni(&stream), Some(Some("split.example".to_string())));
}

#[test]
fn test_tls_not_handshake_record_err() {
    let mut hello = common::client_hello(Some("a.example"), 0);
    hello[0] = 23;

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_bad_record_version_err() {
    for (at, value) in [(1, 2), (2, 5)] {
        let mut hello = common::client_hello(Some("a.example"), 0);
        hello[at] = value;

        assert_eq!(sni(&hello), None, "byte {at} = {value}");
    }
}

#[test]
fn test_tls_record_too_long_err() {
    let mut hello = common::client_hello(Some("a.example"), 0);
    hello[3..5].copy_from_slice(&(16 * 1024 + 1u16).to_be_bytes());

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_server_hello_err() {
    let mut hello = common::client_hello(Some("a.example"), 0);
    hello[5] = 2;

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_session_id_too_long_err() {
    let mut hello = common::client_hello(Some("a.example"), 0);
    // Record header 5, handshake header 4, version 2, random 32.
    hello[5 + 4 + 2 + 32] = 33;

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_odd_cipher_suites_err() {
    let mut hello = common::client_hello(Some("a.example"), 0);
    let at = 5 + 4 + 2 + 32 + 1 + 32;
    hello[at..at + 2].copy_from_slice(&3u16.to_be_bytes());

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_extensions_not_filling_message_err() {
    let mut message = common::client_hello_message(&[common::sni_extension(b"a.example")]);
    message.push(0);
    let len = (message.len() - 4) as u32;
    message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);

    assert_eq!(sni(&common::tls_record(&message)), None);
}

#[test]
fn test_tls_extension_past_block_err() {
    let mut extension = common::sni_extension(b"a.example");
    extension[3] += 1;

    let hello = common::tls_record(&common::client_hello_message(&[extension]));

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_empty_host_name_err() {
    let hello = common::tls_record(&common::client_hello_message(&[common::sni_extension(b"")]));

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_host_name_256_bytes_err() {
    let host = vec![b'a'; 256];
    let hello = common::tls_record(&common::client_hello_message(&[common::sni_extension(
        &host,
    )]));

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_host_name_255_bytes_ok() {
    let host = "a".repeat(255);
    let hello = common::tls_record(&common::client_hello_message(&[common::sni_extension(
        host.as_bytes(),
    )]));

    assert_eq!(sni(&hello), Some(Some(host)));
}

#[test]
fn test_tls_hello_too_long_err() {
    let mut hello = common::client_hello(Some("a.example"), 0);
    // Declares a 16 KiB + 1 message.
    hello[6..9].copy_from_slice(&(16 * 1024 + 1u32).to_be_bytes()[1..]);

    assert_eq!(sni(&hello), None);
}

#[test]
fn test_tls_plain_text_err() {
    assert_eq!(sni(b"GET / HTTP/1.1\r\n\r\n"), None);
    assert_eq!(sni(b""), None);
}
