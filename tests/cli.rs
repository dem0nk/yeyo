mod common;

use std::error::Error;
use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};

fn yeyo(args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_yeyo")).args(args).output()
}

fn rejected(args: &[&str], mentions: &str) -> Result<(), Box<dyn Error>> {
    let out = yeyo(args)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "args {args:?}, stderr: {stderr}"
    );
    assert!(stderr.contains(mentions), "args {args:?}, stderr: {stderr}");
    Ok(())
}

fn accepted(args: &[&str]) -> Result<(), Box<dyn Error>> {
    let out = yeyo(args)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "args {args:?}, stderr: {stderr}"
    );
    assert!(
        stderr.contains("yeyo-no-such-device"),
        "args {args:?}, stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn test_snaplen_zero_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-s", "0"], "--snaplen")
}

#[test]
fn test_snaplen_too_large_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-s", "262145"], "--snaplen")
}

#[test]
fn test_snaplen_not_a_number_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-s", "abc"], "--snaplen")
}

#[test]
fn test_buffer_zero_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-B", "0"], "--buffer-size")
}

#[test]
fn test_buffer_too_large_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-B", "2097152"], "--buffer-size")
}

#[test]
fn test_capture_options_conflict_with_read_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-r", "x.pcap", "-s", "96"], "cannot be used with")?;
    rejected(&["-r", "x.pcap", "-p"], "cannot be used with")?;
    rejected(&["-r", "x.pcap", "-B", "1024"], "cannot be used with")
}

#[test]
fn test_list_conflicts_with_capture_options_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-D", "-s", "96"], "cannot be used with")
}

#[test]
fn test_option_boundaries_accepted_ok() -> Result<(), Box<dyn Error>> {
    let dev = ["-i", "yeyo-no-such-device"];
    accepted(&[&dev[..], &["-s", "1"]].concat())?;
    accepted(&[&dev[..], &["-s", "262144"]].concat())?;
    accepted(&[&dev[..], &["-B", "1"]].concat())?;
    accepted(&[&dev[..], &["-B", "2097151"]].concat())?;
    accepted(&[&dev[..], &["-p"]].concat())
}

#[test]
fn test_closed_pipe_stops_quietly_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &common::udp(1, 2, &[]));
    let mut bytes = common::pcap_header(101);
    for _ in 0..100_000 {
        bytes.extend(common::pcap_record(&ip, ip.len() as u32));
    }
    let path = common::temp_file("cli-closed-pipe", &bytes)?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_yeyo"))
        .arg("-r")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut first = String::new();
    BufReader::new(child.stdout.take().ok_or("no stdout")?).read_line(&mut first)?;
    let out = child.wait_with_output()?;
    std::fs::remove_file(&path)?;

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(first.contains("UDP"), "first line: {first}");
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(stderr.contains("packets captured"), "stderr: {stderr}");
    Ok(())
}

fn http_capture(name: &str) -> std::io::Result<std::path::PathBuf> {
    let get = common::ipv4(
        6,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::tcp(51000, 80, 0x18, b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n"),
    );
    let post = common::ipv4(
        6,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::tcp(51001, 80, 0x18, b"POST /login HTTP/1.1\r\n\r\nuser=bob"),
    );
    let dns = common::ipv4(
        17,
        [10, 0, 0, 1],
        [10, 0, 0, 3],
        &common::udp(40000, 53, &[]),
    );
    let mut bytes = common::pcap_header(101);
    for packet in [&get, &post, &dns, &vec![0x45]] {
        bytes.extend(common::pcap_record(packet, packet.len() as u32));
    }
    common::temp_file(name, &bytes)
}

#[test]
fn test_linux_any_capture_file_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &common::udp(1, 2, b"x"));
    for (link, frame) in [
        (113, common::cooked(0x0800, &ip)),
        (276, common::cooked2(0x0800, &ip)),
    ] {
        let mut bytes = common::pcap_header(link);
        bytes.extend(common::pcap_record(&frame, frame.len() as u32));
        let path = common::temp_file(&format!("cli-cooked-{link}"), &bytes)?;

        let out = Command::new(env!("CARGO_BIN_EXE_yeyo"))
            .arg("-r")
            .arg(&path)
            .output()?;
        std::fs::remove_file(&path)?;

        assert!(out.status.success(), "link type {link}: {out:?}");
        assert!(stdout_lines(&out)[0].contains("10.0.0.1:1 > 10.0.0.2:2 UDP"));
    }
    Ok(())
}

#[test]
fn test_json_filter_and_broken_packets_ok() -> Result<(), Box<dyn Error>> {
    let path = http_capture("cli-json")?;
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_yeyo"))
            .arg("--json")
            .arg("-r")
            .arg(&path)
            .args(extra)
            .output()
    };
    let all = run(&[])?;
    let posts = run(&["-Y", "http.request.method == POST"])?;
    std::fs::remove_file(&path)?;

    let (all, posts) = (stdout_lines(&all), stdout_lines(&posts));
    assert_eq!(all.len(), 4);
    assert!(
        all[3].contains(r#""error":"truncated IPv4 header"#),
        "{all:?}"
    );
    assert_eq!(posts.len(), 1);
    // Hidden packets are counted, so numbers match an unfiltered run.
    assert!(posts[0].starts_with(r#"{"number":2,"#), "{posts:?}");
    assert!(posts[0].contains(r#""uri":"/login""#));
    Ok(())
}

#[test]
fn test_json_conflicts_with_list_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-D", "--json"], "cannot be used with")
}

fn stdout_lines(out: &Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn test_display_filter_syntax_error_exits_err() -> Result<(), Box<dyn Error>> {
    let out = yeyo(&["-r", "yeyo-missing.pcap", "-Y", "tcp.port =="])?;
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("invalid display filter 'tcp.port ==': column 12: expected a value"),
        "stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn test_display_filter_conflicts_with_list_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-D", "-Y", "tcp"], "cannot be used with")
}

#[test]
fn test_display_filter_keeps_matching_lines_ok() -> Result<(), Box<dyn Error>> {
    let path = http_capture("cli-display-filter")?;
    let path_text = path.to_str().ok_or("temp path not UTF-8")?;

    let out = yeyo(&["-r", path_text, "-Y", "http.request.method == POST"])?;
    let long = yeyo(&["-r", path_text, "--display-filter", "tcp.dstport == 80"])?;
    let unfiltered = yeyo(&["-r", path_text])?;
    std::fs::remove_file(&path)?;

    let lines = stdout_lines(&out);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(lines.len(), 1, "lines: {lines:?}");
    assert!(lines[0].contains(":51001 > "), "lines: {lines:?}");
    assert_eq!(stdout_lines(&long).len(), 2);
    let all = stdout_lines(&unfiltered);
    assert_eq!(all.len(), 4, "lines: {all:?}");
    assert!(all[3].contains("bad packet"), "lines: {all:?}");
    Ok(())
}

fn snaplen_capture(name: &str) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let tcp = common::tcp_with_options(443, 5000, 3, b"secret payload");
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);
    let frame = common::ethernet(0x0800, &ip);
    let mut broken = frame.clone();
    broken.truncate(50);
    let mut bytes = common::pcap_header(1);
    bytes.extend(common::pcap_record(&frame[..64], frame.len() as u32));
    bytes.extend(common::pcap_record(&broken, broken.len() as u32));
    Ok(common::temp_file(name, &bytes)?)
}

#[test]
fn test_read_snaplen_cut_frames_marked_ok() -> Result<(), Box<dyn Error>> {
    let path = snaplen_capture("cli-snaplen-cut")?;
    let path_text = path.to_str().ok_or("temp path not UTF-8")?;

    let out = yeyo(&["-r", path_text])?;
    let filtered = yeyo(&["-r", path_text, "-Y", "tcp.port == 443"])?;
    std::fs::remove_file(&path)?;

    let lines = stdout_lines(&out);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(lines.len(), 2, "lines: {lines:?}");
    assert!(
        lines[0].contains("10.0.0.1:443 > 10.0.0.2:5000 TCP [A] [cut] len 80"),
        "lines: {lines:?}"
    );
    assert!(
        lines[1].contains("bad packet: truncated TCP header"),
        "lines: {lines:?}"
    );
    assert_eq!(stdout_lines(&filtered).len(), 1);
    Ok(())
}

const FLAGS: [&str; 14] = [
    "--interface <NAME>",
    "--read <FILE>",
    "--write <FILE>",
    "--capture-filter <BPF>",
    "--display-filter <EXPR>",
    "--keywords <LIST>",
    "--keywords-file <FILE>",
    "--snaplen <BYTES>",
    "--no-promiscuous-mode",
    "--buffer-size <KiB>",
    // Indented as in the option list, since the examples mention it too.
    "      --json",
    "--list-interfaces",
    "--help",
    "--version",
];

const FILTER_FIELDS: [&str; 36] = [
    "frame.len",
    "ip",
    "ip.src",
    "ip.dst",
    "ip.addr",
    "ip.proto",
    "tcp",
    "tcp.port",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.flags.fin",
    "tcp.flags.reset",
    "tcp.flags.push",
    "udp",
    "udp.port",
    "udp.srcport",
    "udp.dstport",
    "arp",
    "icmp",
    "icmp.type",
    "icmpv6",
    "icmpv6.type",
    "http",
    "http.request.method",
    "http.request.uri",
    "http.response.code",
    "http.host",
    "dns",
    "dns.qry.name",
    "dns.flags.response",
    "dns.a",
    "dns.aaaa",
    "tls",
    "tls.sni",
];

fn help(flag: &str) -> Result<String, Box<dyn Error>> {
    let out = yeyo(&[flag])?;
    assert_eq!(out.status.code(), Some(0), "{flag} failed");
    Ok(String::from_utf8(out.stdout)?)
}

#[test]
fn test_help_lists_every_flag_ok() -> Result<(), Box<dyn Error>> {
    for flag in ["-h", "--help"] {
        let text = help(flag)?;
        for wanted in FLAGS {
            assert!(text.contains(wanted), "{flag} is missing {wanted}");
        }
    }
    Ok(())
}

#[test]
fn test_help_old_placeholders_gone_ok() -> Result<(), Box<dyn Error>> {
    let text = help("--help")?;

    for old in [
        "<READ>",
        "<WRITE>",
        "<INTERFACE>",
        "<SNAPLEN>",
        "<CAPTURE_FILTER>",
    ] {
        assert!(!text.contains(old), "--help still shows {old}");
    }
    Ok(())
}

#[test]
fn test_short_help_is_a_summary_ok() -> Result<(), Box<dyn Error>> {
    let short = help("-h")?;
    let long = help("--help")?;

    assert!(short.lines().count() * 2 < long.lines().count());
    assert!(short.contains("Examples:"));
    assert!(short.contains("yeyo --help"));
    assert!(!short.contains("Keys (live view):"));
    Ok(())
}

#[test]
fn test_long_help_sections_ok() -> Result<(), Box<dyn Error>> {
    let text = help("--help")?;

    for section in [
        "Examples:",
        "Output:",
        "Display filter (-Y):",
        "Keys (live view):",
        "Keywords (live view):",
        "Permissions:",
    ] {
        assert!(text.contains(section), "--help is missing {section}");
    }
    Ok(())
}

#[test]
fn test_long_help_lists_every_filter_field_ok() -> Result<(), Box<dyn Error>> {
    let text = help("--help")?;
    let start = text
        .find("Display filter (-Y):")
        .ok_or("no filter section")?;
    let end = text.find("Keys (live view):").ok_or("no keys section")?;
    let mut words: Vec<String> = Vec::new();
    for word in text[start..end].split_whitespace() {
        // `tcp.flags.syn  .ack` is short for `tcp.flags.syn  tcp.flags.ack`.
        let prefix = words.last().and_then(|last| last.rsplit_once('.'));
        words.push(match prefix {
            Some((prefix, _)) if word.starts_with('.') => format!("{prefix}{word}"),
            _ => word.to_string(),
        });
    }

    for field in FILTER_FIELDS {
        assert!(
            words.iter().any(|word| word == field),
            "--help is missing field {field}"
        );
    }
    Ok(())
}

#[test]
fn test_help_examples_filters_parse_ok() -> Result<(), Box<dyn Error>> {
    let text = help("--help")?;

    for line in text.lines().filter(|line| line.contains("-Y '")) {
        let expr = line
            .split("-Y '")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .ok_or("unterminated example")?;
        assert!(
            yeyo::filter::Filter::parse(expr).is_ok(),
            "example filter doesn't parse: {expr}"
        );
    }
    Ok(())
}

#[test]
fn test_help_fits_80_columns_ok() -> Result<(), Box<dyn Error>> {
    for flag in ["-h", "--help"] {
        let text = help(flag)?;
        for line in text.lines() {
            let width = line.chars().count();
            assert!(width <= 80, "{flag} line is {width} wide: {line}");
        }
    }
    Ok(())
}

#[test]
fn test_keywords_invalid_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-k", "pin,,user"], "keyword 2 is empty")?;
    rejected(&["--keywords", "my pin"], "printable ASCII")
}

#[test]
fn test_keywords_conflict_with_list_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-D", "-k", "pin"], "--keywords")
}

#[test]
fn test_keywords_accepted_ok() -> Result<(), Box<dyn Error>> {
    accepted(&["-i", "yeyo-no-such-device", "-k", "pin, user"])
}

#[test]
fn test_keywords_file_accepted_ok() -> Result<(), Box<dyn Error>> {
    let path = common::temp_file("cli_keywords", b"# words\npin\notp\n")?;
    let path_arg = path.to_string_lossy().to_string();
    let result = accepted(&["-i", "yeyo-no-such-device", "-K", &path_arg, "-k", "pam"]);
    std::fs::remove_file(&path)?;
    result
}

#[test]
fn test_keywords_file_bad_line_exits_err() -> Result<(), Box<dyn Error>> {
    let path = common::temp_file("cli_keywords_bad", b"pin\nmy pin\n")?;
    let out = yeyo(&["-i", "yeyo-no-such-device", "-K", &path.to_string_lossy()])?;
    std::fs::remove_file(&path)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.starts_with("yeyo: invalid keywords: "),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("line 2 may only use printable ASCII"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("yeyo-no-such-device"),
        "opened the device first: {stderr}"
    );
    Ok(())
}

#[test]
fn test_keywords_file_missing_exits_err() -> Result<(), Box<dyn Error>> {
    let out = yeyo(&["-K", "/nonexistent/yeyo-words.txt"])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("cannot read /nonexistent/yeyo-words.txt"),
        "stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn test_keywords_file_conflicts_with_list_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-D", "-K", "words.txt"], "--keywords-file")
}

fn names_capture(name: &str) -> std::io::Result<std::path::PathBuf> {
    let query = common::dns_query("drive.google.com", 1);
    let dns = common::ipv4(
        17,
        [10, 0, 0, 1],
        [8, 8, 8, 8],
        &common::udp(40000, 53, &query),
    );
    let hello = common::client_hello(Some("late.example"), 1600);
    let (first, second) = hello.split_at(1400);
    let segment = |seq: u32, payload: &[u8]| {
        common::ipv4(
            6,
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            &common::tcp_seq(51000, 443, 0x18, seq, payload),
        )
    };
    let mut bytes = common::pcap_header(101);
    for packet in [dns, segment(7000, first), segment(7000 + 1400, second)] {
        bytes.extend(common::pcap_record(&packet, packet.len() as u32));
    }
    common::temp_file(name, &bytes)
}

#[test]
fn test_names_from_dns_and_split_hello_ok() -> Result<(), Box<dyn Error>> {
    let path = names_capture("cli-names")?;
    let path_text = path.to_str().ok_or("temp path not UTF-8")?;

    let all = yeyo(&["-r", path_text])?;
    let names = yeyo(&["-r", path_text, "-Y", "dns.qry.name || tls.sni"])?;
    let one = yeyo(&["-r", path_text, "-Y", "tls.sni == LATE.example"])?;
    std::fs::remove_file(&path)?;

    let all = stdout_lines(&all);
    assert_eq!(all.len(), 3, "lines: {all:?}");
    assert!(
        all[0].contains("UDP DNS query A drive.google.com len"),
        "{all:?}"
    );
    assert!(!all[1].contains("TLS"), "{all:?}");
    assert!(
        all[2].contains("TLS ClientHello late.example len"),
        "{all:?}"
    );
    let names = stdout_lines(&names);
    let last_words: Vec<&str> = names
        .iter()
        .filter_map(|line| line.split(' ').rev().nth(2))
        .collect();
    assert_eq!(last_words, ["drive.google.com", "late.example"]);
    assert_eq!(stdout_lines(&one).len(), 1);
    Ok(())
}
