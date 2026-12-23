use crate::common;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::error::Error;
use std::time::{Duration, UNIX_EPOCH};
use yeyo::capture::Frame;
use yeyo::filter::Filter;
use yeyo::packet::link::LinkType;
use yeyo::render::{Flow, View};

const CLIENT: ([u8; 4], u16) = ([10, 0, 0, 1], 51000);
const SERVER: ([u8; 4], u16) = ([10, 0, 0, 2], 80);
// The oldest packets are dropped past this many.
const KEPT: usize = 50_000;

fn udp(port: u16, payload: &[u8]) -> Vec<u8> {
    let udp = common::udp(port, 9999, payload);
    common::ipv4(17, CLIENT.0, SERVER.0, &udp)
}

/// A view of UDP packets from ports 1001, 1002, ...
fn numbered(count: u16) -> View {
    let mut view = View::new(LinkType::Raw);
    for n in 1..=count {
        view.frame(common::frame(&udp(1000 + n, format!("text{n}").as_bytes())));
    }
    view
}

fn rows_at(view: &View, width: u16, height: u16) -> Result<Vec<String>, Box<dyn Error>> {
    let mut terminal = Terminal::new(TestBackend::new(width, height))?;
    terminal.draw(|frame| view.draw(frame))?;
    let cells = &terminal.backend().buffer().content;
    Ok(cells
        .chunks(usize::from(width))
        .map(|row| row.iter().map(|cell| cell.symbol()).collect())
        .collect())
}

fn screen(view: &View) -> Result<String, Box<dyn Error>> {
    Ok(rows_at(view, 110, 30)?.join("\n"))
}

fn press(view: &mut View, keys: &[KeyCode]) -> Result<String, Box<dyn Error>> {
    screen(view)?;
    for &code in keys {
        assert_eq!(
            view.key(KeyEvent::new(code, KeyModifiers::NONE)),
            Flow::Continue,
            "{code:?}"
        );
        screen(view)?;
    }
    screen(view)
}

fn type_filter(view: &mut View, text: &str) -> Result<String, Box<dyn Error>> {
    press(view, &[KeyCode::Char('/')])?;
    view.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    let mut keys: Vec<KeyCode> = text.chars().map(KeyCode::Char).collect();
    keys.push(KeyCode::Enter);
    press(view, &keys)
}

fn port(n: u16) -> String {
    format!("10.0.0.1:{} >", 1000 + n)
}

#[test]
fn test_list_shows_newest_with_number_and_time_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    for n in 0..3u16 {
        view.frame(Frame {
            time: Some(UNIX_EPOCH + Duration::from_millis(1000 + u64::from(n))),
            ..common::frame(&udp(1000 + n, b"x"))
        });
    }

    let text = screen(&view)?;

    assert!(
        text.contains("    1   0.000000  10.0.0.1:1000 > 10.0.0.2:9999 UDP len 29"),
        "{text}"
    );
    assert!(text.contains("    3   0.002000  10.0.0.1:1002 >"));
    Ok(())
}

#[test]
fn test_list_narrow_leaves_time_out_ok() -> Result<(), Box<dyn Error>> {
    let rows = rows_at(&numbered(1), 80, 24)?;

    assert!(rows.iter().any(|row| row.starts_with("│ 10.0.0.1:1001 >")));
    Ok(())
}

#[test]
fn test_list_focus_gives_it_the_space_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(40);
    let shown = |rows: Vec<String>| rows.iter().filter(|row| row.contains("UDP len")).count();

    let before = shown(rows_at(&view, 80, 24)?);
    press(&mut view, &[KeyCode::Tab])?;
    let after = shown(rows_at(&view, 80, 24)?);

    assert!(before < 4, "{before} rows");
    assert_eq!(after, 9);
    Ok(())
}

#[test]
fn test_list_selection_stays_while_packets_arrive_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(40);
    press(&mut view, &[KeyCode::Tab, KeyCode::Up, KeyCode::Up])?;

    for n in 41..=80 {
        view.frame(common::frame(&udp(1000 + n, format!("text{n}").as_bytes())));
    }
    let held = screen(&view)?;
    let live = press(&mut view, &[KeyCode::End])?;

    assert!(held.contains("selected · End = live"));
    assert!(held.contains(&port(39)) && !held.contains(&port(80)));
    // The payload box shows the selected packet, not the newest.
    assert!(held.contains("│ text39 "));
    assert!(live.contains(&port(80)) && !live.contains("selected"));
    Ok(())
}

#[test]
fn test_list_moves_by_page_and_to_ends_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(100);

    let first = press(&mut view, &[KeyCode::Tab, KeyCode::Home])?;
    let above = press(&mut view, &[KeyCode::Up, KeyCode::PageUp])?;
    let paged = press(&mut view, &[KeyCode::PageDown])?;
    let past_end = press(&mut view, &[KeyCode::Up; 2])?;

    assert!(first.contains(&port(1)) && first.contains("│ text1 "));
    assert!(above.contains("│ text1 "));
    assert!(paged.contains(&port(16)), "{paged}");
    assert!(past_end.contains("selected"));
    for _ in 0..10 {
        press(&mut view, &[KeyCode::PageDown])?;
    }
    assert!(!screen(&view)?.contains("selected"));
    Ok(())
}

#[test]
fn test_list_esc_leaves_then_quits_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(3);

    let left = press(&mut view, &[KeyCode::Tab, KeyCode::Up, KeyCode::Esc])?;

    assert!(!left.contains("selected"));
    assert_eq!(
        view.key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
        Flow::Quit
    );
    Ok(())
}

#[test]
fn test_list_dropped_selection_is_reported_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(1);
    press(&mut view, &[KeyCode::Enter])?;

    for _ in 0..KEPT {
        view.frame(common::frame(&udp(2000, b"new")));
    }
    let detail = screen(&view)?;
    let list = press(&mut view, &[KeyCode::Esc])?;
    let next = press(&mut view, &[KeyCode::Down])?;

    assert!(detail.contains("no longer kept"), "{detail}");
    assert!(list.contains("selected packet no longer kept"));
    assert!(next.contains("selected · End = live"));
    assert!(next.contains("    2          ?"), "{next}");
    Ok(())
}

#[test]
fn test_detail_shows_headers_and_bytes_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Ethernet);
    let request = common::tcp_stream(CLIENT, SERVER, b"GET /a HTTP/1.1\r\nHost: a.com\r\n\r\n");
    let tagged = common::ethernet(0x8100, &common::vlan_tag(42, 0x0800, &request));
    view.frame(common::frame(&tagged));

    let text = press(&mut view, &[KeyCode::Enter])?;

    for part in [
        " packet 1 ",
        "Length    90 bytes",
        "Ethernet  11:22:33:44:55:66 > aa:bb:cc:dd:ee:ff, type 0x0800",
        "VLAN      id 42, priority 0",
        "IPv4      10.0.0.1 > 10.0.0.2, protocol 6, ttl 64",
        "TCP       51000 > 80 [PA], seq 5000",
        "HTTP      GET /a HTTP/1.1",
        "          Host: a.com",
        "Payload   32 bytes",
        "00000  aa bb cc dd ee ff 11 22  33 44 55 66 81 00 00 2a",
        "GET /a",
        "esc  close",
    ] {
        assert!(text.contains(part), "missing {part:?} in\n{text}");
    }
    Ok(())
}

#[test]
fn test_detail_names_joined_message_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    for part in [b"GET /split HT".as_slice(), b"TP/1.1\r\n\r\n"] {
        view.frame(common::frame(&common::tcp_stream(CLIENT, SERVER, part)));
    }

    let last = press(&mut view, &[KeyCode::Enter])?;
    let first = press(&mut view, &[KeyCode::Left])?;

    assert!(last.contains("HTTP      GET /split HTTP/1.1"));
    assert!(first.contains(" packet 1 ") && !first.contains("HTTP      "));
    Ok(())
}

#[test]
fn test_detail_steps_between_packets_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(3);

    let third = press(&mut view, &[KeyCode::Enter, KeyCode::Right])?;
    let first = press(&mut view, &[KeyCode::Left; 5])?;
    let second = press(&mut view, &[KeyCode::Right])?;

    assert!(third.contains(" packet 3 "));
    assert!(first.contains(" packet 1 "));
    assert!(second.contains(" packet 2 "));
    Ok(())
}

#[test]
fn test_detail_scrolls_to_last_byte_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    let mut payload = vec![b'.'; 5000];
    payload.extend_from_slice(b"THE-END");
    view.frame(common::frame(&udp(1, &payload)));

    let top = press(&mut view, &[KeyCode::Enter])?;
    let bottom = press(&mut view, &[KeyCode::End, KeyCode::Down])?;
    let back = press(&mut view, &[KeyCode::Home])?;

    assert!(top.contains("Length") && !top.contains("THE-END"));
    assert!(bottom.contains("THE-END") && !bottom.contains("Length"));
    assert!(back.contains("Length"));
    Ok(())
}

#[test]
fn test_detail_broken_and_cut_frames_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    view.frame(common::frame(&[0x45, 0, 0]));
    let whole = common::tcp_stream(CLIENT, SERVER, b"hello");
    view.frame(Frame {
        data: whole[..30].to_vec(),
        ..common::frame(&whole)
    });

    let cut = press(&mut view, &[KeyCode::Enter])?;
    let broken = press(&mut view, &[KeyCode::Left])?;

    assert!(cut.contains("Length    45 bytes, 30 captured"), "{cut}");
    assert!(cut.contains("Cut "));
    assert!(broken.contains("Broken    truncated IPv4 header"));
    assert!(broken.contains("00000  45 00 00"));
    Ok(())
}

#[test]
fn test_detail_hostile_header_values_cleaned_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    let request = "GET / HTTP/1.1\r\nX: \u{1b}[2Jboom\u{202e}\r\n\r\n";
    view.frame(common::frame(&common::tcp_stream(
        CLIENT,
        SERVER,
        request.as_bytes(),
    )));

    let text = press(&mut view, &[KeyCode::Enter])?;

    assert!(text.contains("X: .[2Jboom."));
    assert!(!text.contains(['\u{1b}', '\u{202e}']));
    Ok(())
}

#[test]
fn test_enter_without_packets_does_nothing_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);

    let text = press(&mut view, &[KeyCode::Enter, KeyCode::Tab, KeyCode::Up])?;

    assert!(text.contains("waiting for packets..."));
    Ok(())
}

#[test]
fn test_filter_reapplied_to_kept_packets_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(5);
    view.frame(common::frame(&common::tcp_stream(CLIENT, SERVER, b"hi")));

    let udp = type_filter(&mut view, "udp.srcport >= 1004")?;
    let udp_stream = view.stream();
    view.frame(common::frame(&common::tcp_stream(CLIENT, SERVER, b"!")));
    let still = screen(&view)?;
    let all = type_filter(&mut view, "")?;

    assert!(udp.contains("display udp.srcport >= 1004"));
    assert!(udp.contains("2 of 6 packets"), "{udp}");
    assert!(udp.contains(&port(4)) && !udp.contains(&port(3)));
    assert_eq!(udp_stream, "text4text5");
    assert!(still.contains("2 of 7 packets"));
    assert!(all.contains("display none") && all.contains("7 packets"));
    assert_eq!(view.stream(), "text1text2text3text4text5hi!");
    Ok(())
}

#[test]
fn test_filter_change_keeps_streams_in_order_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    let packets: Vec<Vec<u8>> = [b"one ".as_slice(), b"two ", b"three "]
        .iter()
        .map(|text| common::tcp_stream(CLIENT, SERVER, text))
        .collect();
    view.frame(common::frame(&packets[0]));
    view.frame(common::frame(&packets[2]));

    type_filter(&mut view, "tcp")?;
    let waiting = view.stream();
    view.frame(common::frame(&packets[1]));

    assert_eq!(waiting, "one ");
    assert_eq!(view.stream(), "one two three ");
    Ok(())
}

#[test]
fn test_filter_change_after_end_shows_waiting_text_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    view.frame(common::frame(&common::tcp_stream(CLIENT, SERVER, b"a")));
    common::tcp_stream(CLIENT, SERVER, b"lost");
    view.frame(common::frame(&common::tcp_stream(CLIENT, SERVER, b"b")));
    view.end();

    type_filter(&mut view, "tcp")?;

    assert_eq!(view.stream(), "a\n[4 bytes missing]\nb");
    Ok(())
}

#[test]
fn test_filter_mistake_keeps_old_filter_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(3).with_display_filter(Some(Filter::parse("udp")?));

    let wrong = type_filter(&mut view, "tcp.port = 80")?;
    let fixed = press(&mut view, &[KeyCode::Char('='), KeyCode::Enter])?;
    let wrong_again = type_filter(&mut view, "nope")?;
    let cancelled = press(&mut view, &[KeyCode::Esc])?;

    assert!(wrong.contains("column 10: expected '=='"), "{wrong}");
    // The cursor is put where the mistake is, so one key mends it.
    assert!(fixed.contains("display tcp.port == 80"), "{fixed}");
    assert!(wrong_again.contains("column 1: unknown field 'nope'"));
    assert!(cancelled.contains("display tcp.port == 80"));
    Ok(())
}

#[test]
fn test_filter_prompt_edits_text_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(1).with_display_filter(Some(Filter::parse("udp")?));

    // Quit and command keys are just letters here.
    let typed = press(
        &mut view,
        &[
            KeyCode::Char('/'),
            KeyCode::Char('q'),
            KeyCode::Char('f'),
            KeyCode::Backspace,
            KeyCode::Home,
            KeyCode::Delete,
            KeyCode::Char('U'),
            KeyCode::End,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::Char(' '),
        ],
    )?;

    assert!(typed.contains("display Udpq "), "{typed}");
    assert!(typed.contains("enter  apply"));
    assert_eq!(
        view.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        Flow::Quit
    );
    Ok(())
}

#[test]
fn test_filter_prompt_long_text_keeps_cursor_visible_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(1);
    let long = format!("http.host == \"{}END", "é".repeat(2000));
    let mut keys = vec![KeyCode::Char('/')];
    keys.extend(long.chars().map(KeyCode::Char));
    for code in keys {
        view.key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    // Typing stops at the longest filter allowed, so END never fits.
    let text = screen(&view)?;
    let start = press(&mut view, &[KeyCode::Home])?;

    assert!(text.contains("ééé") && !text.contains("http.host") && !text.contains("END"));
    assert!(start.contains("display http.host"));
    for (width, height) in [(1, 1), (8, 3), (12, 40), (200, 2)] {
        rows_at(&view, width, height)?;
    }
    Ok(())
}

#[test]
fn test_filter_change_while_following_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Raw);
    let other = ([10, 0, 0, 9], 4444);
    for (src, text) in [(CLIENT, "mine "), (other, "other "), (CLIENT, "again ")] {
        view.frame(common::frame(&common::tcp_stream(
            src,
            SERVER,
            text.as_bytes(),
        )));
    }
    press(&mut view, &[KeyCode::Char('f'), KeyCode::Enter])?;

    let filtered = type_filter(&mut view, "frame.len > 45")?;

    assert_eq!(view.stream(), "again ");
    assert!(filtered.contains("following TCP"));
    assert_eq!(filtered.matches("51000 > 10.0.0.2:80 TCP").count(), 1);
    Ok(())
}

#[test]
fn test_follow_lists_only_that_conversation_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(3);
    view.frame(common::frame(&common::tcp_stream(CLIENT, SERVER, b"x")));

    let followed = press(&mut view, &[KeyCode::Char('f'), KeyCode::Enter])?;
    let all = press(&mut view, &[KeyCode::Char('f')])?;

    assert!(!followed.contains("UDP len") && followed.contains("TCP [PA] len 41"));
    assert!(all.contains("UDP len"));
    Ok(())
}

#[test]
fn test_picker_starts_at_selected_packet_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(3);

    press(
        &mut view,
        &[
            KeyCode::Tab,
            KeyCode::Home,
            KeyCode::Char('f'),
            KeyCode::Enter,
        ],
    )?;

    assert_eq!(view.stream(), "text1");
    Ok(())
}

#[test]
fn test_paused_packets_are_not_listed_later_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(1);
    press(&mut view, &[KeyCode::Char(' ')])?;
    view.frame(common::frame(&udp(7777, b"hidden")));
    press(&mut view, &[KeyCode::Char(' ')])?;

    let text = type_filter(&mut view, "udp")?;

    assert!(!text.contains("7777"));
    assert!(text.contains("1 of 2 packets"));
    Ok(())
}

#[test]
fn test_browser_tiny_terminals_no_panic_ok() -> Result<(), Box<dyn Error>> {
    let mut view = numbered(30);
    for (width, height) in [(1, 1), (5, 2), (10, 5), (3, 40), (200, 2), (40, 12)] {
        for code in [
            KeyCode::Tab,
            KeyCode::Up,
            KeyCode::PageUp,
            KeyCode::PageDown,
            KeyCode::Home,
            KeyCode::Enter,
            KeyCode::End,
            KeyCode::PageUp,
            KeyCode::Left,
            KeyCode::Esc,
            KeyCode::Esc,
        ] {
            assert_eq!(
                view.key(KeyEvent::new(code, KeyModifiers::NONE)),
                Flow::Continue
            );
            rows_at(&view, width, height)?;
        }
    }
    Ok(())
}
