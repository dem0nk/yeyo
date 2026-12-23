use crate::common;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::style::{Color, Modifier};
use std::error::Error;
use yeyo::filter::Filter;
use yeyo::packet::link::LinkType;
use yeyo::render::{Flow, View};

fn raw_view() -> View {
    View::new(LinkType::Raw)
}

fn screen(view: &View, width: u16, height: u16) -> Result<String, Box<dyn Error>> {
    let mut terminal = Terminal::new(TestBackend::new(width, height))?;
    terminal.draw(|frame| view.draw(frame))?;
    let buffer = terminal.backend().buffer();
    Ok(buffer.content.iter().map(|cell| cell.symbol()).collect())
}

fn udp_packet(view: &mut View, src_port: u16) -> Result<(), Box<dyn Error>> {
    let udp = common::udp(src_port, 53, b"q");
    let ip = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &udp);
    view.frame(&common::frame(&ip));
    Ok(())
}

fn tcp_payload(view: &mut View, payload: &[u8]) -> Result<(), Box<dyn Error>> {
    send(view, CLIENT, SERVER, payload)
}

fn key(view: &mut View, code: KeyCode) -> Flow {
    view.key(press(code, KeyModifiers::NONE))
}

fn send(
    view: &mut View,
    src: ([u8; 4], u16),
    dst: ([u8; 4], u16),
    payload: &[u8],
) -> Result<(), Box<dyn Error>> {
    view.frame(&common::frame(&common::tcp_stream(src, dst, payload)));
    Ok(())
}

fn drawn(view: &View) -> Result<Buffer, Box<dyn Error>> {
    let mut terminal = Terminal::new(TestBackend::new(80, 20))?;
    terminal.draw(|frame| view.draw(frame))?;
    Ok(terminal.backend().buffer().clone())
}

fn last_color_of(buffer: &Buffer, needle: &str) -> Option<Color> {
    let cells = &buffer.content;
    let wanted: Vec<String> = needle.chars().map(String::from).collect();
    (0..cells.len().saturating_sub(wanted.len()))
        .rev()
        .find(|&i| {
            wanted
                .iter()
                .enumerate()
                .all(|(j, c)| cells[i + j].symbol() == c.as_str())
        })
        .map(|i| cells[i].fg)
}

const CLIENT: ([u8; 4], u16) = ([10, 0, 0, 1], 51000);
const SERVER: ([u8; 4], u16) = ([10, 0, 0, 2], 80);
const OTHER: ([u8; 4], u16) = ([10, 0, 0, 9], 4444);

fn follow(view: &mut View) {
    key(view, KeyCode::Char('f'));
    key(view, KeyCode::Enter);
}

fn press(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

#[test]
fn test_view_empty_shows_waiting_ok() -> Result<(), Box<dyn Error>> {
    let text = screen(&raw_view(), 80, 20)?;

    assert!(text.contains("waiting for packets..."));
    assert!(text.contains("0 packets | capturing"));
    Ok(())
}

#[test]
fn test_view_shows_boxes_ok() -> Result<(), Box<dyn Error>> {
    let text = screen(&raw_view(), 80, 20)?;

    for title in [" filter ", " packet ", " payload ", " stream ", " quit "] {
        assert!(text.contains(title), "missing {title:?}");
    }
    Ok(())
}

#[test]
fn test_view_latest_packet_replaces_previous_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    udp_packet(&mut view, 1111)?;
    udp_packet(&mut view, 2222)?;
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("10.0.0.1:2222 > 8.8.8.8:53 UDP len 29"));
    assert!(!text.contains("1111"));
    assert!(text.contains("2 packets"));
    Ok(())
}

#[test]
fn test_view_single_packet_count_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    udp_packet(&mut view, 1111)?;
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("1 packet |"));
    Ok(())
}

#[test]
fn test_view_bad_packet_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let broken = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 3]);

    view.frame(&common::frame(&broken));
    let text = screen(&view, 100, 20)?;

    assert!(text.contains("bad packet: truncated UDP header: needed 8 bytes, got 3, len 23"));
    assert!(text.contains("1 packet |"));
    Ok(())
}

#[test]
fn test_view_ended_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    view.end();
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("| ended"));
    Ok(())
}

#[test]
fn test_view_tiny_terminal_does_not_panic_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    udp_packet(&mut view, 1111)?;

    for (width, height) in [(1, 1), (5, 2), (20, 4), (80, 1)] {
        screen(&view, width, height)?;
    }
    Ok(())
}

#[test]
fn test_key_quit_ok() {
    let mut view = raw_view();

    assert_eq!(
        view.key(press(KeyCode::Char('q'), KeyModifiers::NONE)),
        Flow::Quit
    );
    assert_eq!(
        view.key(press(KeyCode::Esc, KeyModifiers::NONE)),
        Flow::Quit
    );
    assert_eq!(
        view.key(press(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        Flow::Quit
    );
}

#[test]
fn test_key_other_continues_ok() {
    let mut view = raw_view();

    assert_eq!(
        view.key(press(KeyCode::Char('c'), KeyModifiers::NONE)),
        Flow::Continue
    );
    assert_eq!(
        view.key(press(KeyCode::Char('x'), KeyModifiers::NONE)),
        Flow::Continue
    );
    assert_eq!(
        view.key(press(KeyCode::Enter, KeyModifiers::NONE)),
        Flow::Continue
    );
}

#[test]
fn test_key_release_ignored_ok() {
    let mut view = raw_view();
    let mut release = press(KeyCode::Char('q'), KeyModifiers::NONE);
    release.kind = KeyEventKind::Release;

    assert_eq!(view.key(release), Flow::Continue);
}

#[test]
fn test_view_payload_shown_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    tcp_payload(&mut view, b"GET /login HTTP/1.1\r\nHost: example.com\r\n")?;
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("GET /login HTTP/1.1"));
    assert!(text.contains("Host: example.com"));
    Ok(())
}

#[test]
fn test_view_payload_escape_never_reaches_screen_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    tcp_payload(&mut view, b"\x1b[2Jboom")?;
    let text = screen(&view, 80, 20)?;

    assert!(!text.contains('\x1b'));
    assert!(text.contains(".[2Jboom"));
    Ok(())
}

#[test]
fn test_view_stream_appends_in_order_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    tcp_payload(&mut view, b"user=")?;
    tcp_payload(&mut view, b"admin")?;
    udp_packet(&mut view, 1111)?;

    assert_eq!(view.stream(), "user=adminq");
    Ok(())
}

#[test]
fn test_view_stream_shows_newest_rows_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    for i in 0..50 {
        tcp_payload(&mut view, format!("line {i}\n").as_bytes())?;
    }
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("line 49"));
    assert!(!text.contains("line 0 "));
    Ok(())
}

#[test]
fn test_view_stream_bounded_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let chunk = "é".repeat(700);

    for _ in 0..100 {
        tcp_payload(&mut view, chunk.as_bytes())?;
    }
    tcp_payload(&mut view, b"END")?;

    assert!(
        view.stream().len() <= 64 * 1024,
        "len {}",
        view.stream().len()
    );
    assert!(view.stream().ends_with("END"));
    Ok(())
}

#[test]
fn test_key_clear_empties_stream_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    tcp_payload(&mut view, b"secret")?;

    let flow = key(&mut view, KeyCode::Char('c'));

    assert_eq!(flow, Flow::Continue);
    assert_eq!(view.stream(), "");
    Ok(())
}

#[test]
fn test_key_pause_freezes_view_but_counts_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    udp_packet(&mut view, 1111)?;

    key(&mut view, KeyCode::Char(' '));
    udp_packet(&mut view, 2222)?;
    tcp_payload(&mut view, b"hidden")?;
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("1111"));
    assert!(!text.contains("2222"));
    assert!(!view.stream().contains("hidden"));
    assert!(text.contains("3 packets | paused"));
    Ok(())
}

#[test]
fn test_key_pause_twice_resumes_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    key(&mut view, KeyCode::Char(' '));
    key(&mut view, KeyCode::Char(' '));
    udp_packet(&mut view, 2222)?;
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("2222"));
    assert!(text.contains("| capturing"));
    Ok(())
}

#[test]
fn test_view_bad_packet_clears_payload_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    tcp_payload(&mut view, b"old payload")?;
    let broken = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 3]);

    view.frame(&common::frame(&broken));
    let text = screen(&view, 100, 30)?;

    assert_eq!(text.matches("old payload").count(), 1);
    Ok(())
}

#[test]
fn test_lock_follows_conversation_both_directions_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"GET / ")?;

    follow(&mut view);
    send(&mut view, OTHER, SERVER, b"noise ")?;
    send(&mut view, SERVER, CLIENT, b"200 OK ")?;
    send(&mut view, CLIENT, OTHER, b"noise ")?;

    assert_eq!(view.stream(), "GET / 200 OK ");
    Ok(())
}

#[test]
fn test_lock_colours_client_and_server_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"REQUEST")?;
    follow(&mut view);

    send(&mut view, SERVER, CLIENT, b"RESPONSE")?;
    let buffer = drawn(&view)?;

    assert_eq!(last_color_of(&buffer, "REQUEST"), Some(Color::Indexed(180)));
    assert_eq!(
        last_color_of(&buffer, "RESPONSE"),
        Some(Color::Indexed(110))
    );
    Ok(())
}

#[test]
fn test_lock_shown_in_filter_bar_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;

    follow(&mut view);
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("following TCP 10.0.0.1:51000 <> 10.0.0.2:80"));
    Ok(())
}

#[test]
fn test_lock_ignores_other_traffic_on_screen_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    follow(&mut view);

    send(&mut view, OTHER, SERVER, b"noise")?;
    udp_packet(&mut view, 1111)?;
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("10.0.0.1:51000 > 10.0.0.2:80 TCP"));
    assert!(!text.contains("noise"));
    assert!(text.contains("3 packets"));
    Ok(())
}

#[test]
fn test_lock_same_ports_other_protocol_ignored_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"tcp ")?;
    follow(&mut view);

    let udp = common::udp(CLIENT.1, SERVER.1, b"udp");
    let ip = common::ipv4(17, CLIENT.0, SERVER.0, &udp);
    view.frame(&common::frame(&ip));

    assert_eq!(view.stream(), "tcp ");
    Ok(())
}

#[test]
fn test_lock_ignores_bad_packets_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    follow(&mut view);
    let broken = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 3]);

    view.frame(&common::frame(&broken));
    let text = screen(&view, 100, 20)?;

    assert!(!text.contains("bad packet"));
    assert!(text.contains("2 packets"));
    Ok(())
}

#[test]
fn test_lock_twice_unlocks_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"a")?;

    follow(&mut view);
    key(&mut view, KeyCode::Char('f'));
    send(&mut view, OTHER, SERVER, b"b")?;
    let text = screen(&view, 80, 20)?;

    assert_eq!(view.stream(), "ab");
    assert!(text.contains("none (f picks"));
    Ok(())
}

#[test]
fn test_lock_starts_stream_fresh_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, OTHER, SERVER, b"old ")?;
    send(&mut view, CLIENT, SERVER, b"new")?;

    follow(&mut view);

    assert_eq!(view.stream(), "new");
    Ok(())
}

#[test]
fn test_stream_bounded_many_small_chunks_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    for i in 0..20_000 {
        tcp_payload(&mut view, format!("{i:05} ").as_bytes())?;
    }

    assert!(view.stream().len() <= 64 * 1024);
    assert!(view.stream().ends_with("19999 "));
    Ok(())
}

#[test]
fn test_packet_row_coloured_by_protocol_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    udp_packet(&mut view, 1111)?;
    let udp = drawn(&view)?;
    send(&mut view, CLIENT, SERVER, b"x")?;
    let tcp = drawn(&view)?;

    assert_eq!(last_color_of(&udp, "UDP"), Some(Color::LightGreen));
    assert_eq!(last_color_of(&tcp, "TCP"), Some(Color::LightCyan));
    Ok(())
}

#[test]
fn test_packet_row_other_protocol_coloured_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let icmp = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(8, 0, [0, 1, 0, 1]),
    );

    view.frame(&common::frame(&icmp));
    let buffer = drawn(&view)?;

    assert_eq!(
        last_color_of(&buffer, "10.0.0.1"),
        Some(Color::LightMagenta)
    );
    Ok(())
}

#[test]
fn test_bad_packet_shown_red_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let broken = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 3]);

    view.frame(&common::frame(&broken));
    let buffer = drawn(&view)?;

    assert_eq!(last_color_of(&buffer, "bad packet"), Some(Color::Red));
    Ok(())
}

#[test]
fn test_footer_state_colours_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let capturing = drawn(&view)?;
    key(&mut view, KeyCode::Char(' '));
    let paused = drawn(&view)?;
    view.end();
    let ended = drawn(&view)?;

    assert_eq!(last_color_of(&capturing, "capturing"), Some(Color::Green));
    assert_eq!(last_color_of(&paused, "paused"), Some(Color::Yellow));
    assert_eq!(last_color_of(&ended, "ended"), Some(Color::Red));
    Ok(())
}

#[test]
fn test_footer_keys_stand_out_ok() -> Result<(), Box<dyn Error>> {
    let buffer = drawn(&raw_view())?;

    assert_eq!(last_color_of(&buffer, "space"), Some(Color::Black));
    assert_eq!(last_color_of(&buffer, "pause"), Some(Color::Gray));
    Ok(())
}

#[test]
fn test_lock_highlights_stream_border_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    let before = drawn(&view)?;

    follow(&mut view);
    let after = drawn(&view)?;

    assert_eq!(last_color_of(&before, "╰"), Some(Color::DarkGray));
    assert_eq!(last_color_of(&after, "╰"), Some(Color::Yellow));
    Ok(())
}

#[test]
fn test_filter_bar_shows_capture_filter_ok() -> Result<(), Box<dyn Error>> {
    let view = raw_view().with_capture_filter(Some("tcp port 80"));

    let text = screen(&view, 80, 20)?;

    assert!(text.contains("capture tcp port 80"));
    assert!(text.contains("none (f picks"));
    Ok(())
}

#[test]
fn test_filter_bar_without_capture_filter_ok() -> Result<(), Box<dyn Error>> {
    let text = screen(&raw_view().with_capture_filter(None), 80, 20)?;

    assert!(text.contains("capture all packets"));
    Ok(())
}

#[test]
fn test_filter_bar_keeps_capture_filter_while_following_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view().with_capture_filter(Some("tcp"));
    send(&mut view, CLIENT, SERVER, b"x")?;

    follow(&mut view);
    let text = screen(&view, 100, 20)?;

    assert!(text.contains("capture tcp"));
    assert!(text.contains("following TCP 10.0.0.1:51000 <> 10.0.0.2:80"));
    Ok(())
}

#[test]
fn test_filter_bar_hostile_capture_filter_sanitized_ok() -> Result<(), Box<dyn Error>> {
    let view = raw_view().with_capture_filter(Some("tcp\x1b[2J\nport 80"));

    let text = screen(&view, 80, 20)?;

    assert!(!text.contains('\x1b'));
    assert!(text.contains("capture tcp.[2J port 80"));
    Ok(())
}

#[test]
fn test_filter_bar_capture_filter_coloured_ok() -> Result<(), Box<dyn Error>> {
    let buffer = drawn(&raw_view().with_capture_filter(Some("udp")))?;

    assert_eq!(last_color_of(&buffer, "udp"), Some(Color::White));
    assert_eq!(last_color_of(&buffer, "capture"), Some(Color::Gray));
    Ok(())
}

#[test]
fn test_follow_shows_history_before_f_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"GET ")?;
    send(&mut view, OTHER, SERVER, b"noise ")?;
    send(&mut view, SERVER, CLIENT, b"200 ")?;

    follow(&mut view);

    assert_eq!(view.stream(), "GET 200 ");
    Ok(())
}

#[test]
fn test_live_stream_coloured_by_side_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    send(&mut view, CLIENT, SERVER, b"REQUEST")?;
    send(&mut view, SERVER, CLIENT, b"RESPONSE")?;
    let buffer = drawn(&view)?;

    assert_eq!(last_color_of(&buffer, "REQUEST"), Some(Color::Indexed(180)));
    assert_eq!(
        last_color_of(&buffer, "RESPONSE"),
        Some(Color::Indexed(110))
    );
    Ok(())
}

#[test]
fn test_clear_while_following_clears_only_that_conversation_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"a")?;
    send(&mut view, OTHER, SERVER, b"b")?;
    send(&mut view, CLIENT, SERVER, b"c")?;
    follow(&mut view);

    key(&mut view, KeyCode::Char('c'));
    let followed = view.stream();
    key(&mut view, KeyCode::Char('f'));

    assert_eq!(followed, "");
    assert_eq!(view.stream(), "abc");
    Ok(())
}

#[test]
fn test_clear_live_keeps_conversation_history_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"a")?;

    key(&mut view, KeyCode::Char('c'));
    let live = view.stream();
    follow(&mut view);

    assert_eq!(live, "");
    assert_eq!(view.stream(), "a");
    Ok(())
}

#[test]
fn test_follow_survives_conversation_flood_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    follow(&mut view);

    for port in 1..=300 {
        send(&mut view, (OTHER.0, port), SERVER, b"scan")?;
    }
    send(&mut view, SERVER, CLIENT, b"y")?;
    let text = screen(&view, 100, 20)?;

    assert_eq!(view.stream(), "xy");
    assert!(text.contains("following TCP 10.0.0.1:51000 <> 10.0.0.2:80"));
    Ok(())
}

#[test]
fn test_paused_records_nothing_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"a")?;

    key(&mut view, KeyCode::Char(' '));
    send(&mut view, CLIENT, SERVER, b"b")?;
    key(&mut view, KeyCode::Char(' '));
    follow(&mut view);

    assert_eq!(view.stream(), "a");
    Ok(())
}

fn text_of(view: &View) -> Result<String, Box<dyn Error>> {
    screen(view, 100, 30)
}

#[test]
fn test_picker_empty_shows_message_and_stays_open_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let icmp = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(8, 0, [0, 1, 0, 1]),
    );
    view.frame(&common::frame(&icmp));

    follow(&mut view);
    let text = text_of(&view)?;

    assert!(text.contains("no TCP/UDP conversations (ICMP/ARP can't be followed)"));
    assert!(text.contains("esc  close"));
    Ok(())
}

#[test]
fn test_picker_lists_newest_first_with_counts_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"a")?;
    send(&mut view, OTHER, SERVER, b"b")?;

    key(&mut view, KeyCode::Char('f'));
    let text = text_of(&view)?;

    let other = text
        .find("TCP 10.0.0.9:4444 <> 10.0.0.2:80")
        .ok_or("other row missing")?;
    let client = text
        .find("TCP 10.0.0.1:51000 <> 10.0.0.2:80")
        .ok_or("client row missing")?;
    assert!(other < client);
    assert!(text.contains("1 pkts  41 B"));
    Ok(())
}

#[test]
fn test_picker_preselects_conversation_on_screen_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, OTHER, SERVER, b"other ")?;
    send(&mut view, CLIENT, SERVER, b"mine ")?;
    send(&mut view, OTHER, SERVER, b"other ")?;
    send(&mut view, CLIENT, SERVER, b"mine ")?;

    follow(&mut view);

    assert_eq!(view.stream(), "mine mine ");
    Ok(())
}

#[test]
fn test_picker_starts_at_top_without_ports_on_screen_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"old ")?;
    send(&mut view, OTHER, SERVER, b"new ")?;
    let icmp = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(8, 0, [0, 1, 0, 1]),
    );
    view.frame(&common::frame(&icmp));

    follow(&mut view);

    assert_eq!(view.stream(), "new ");
    Ok(())
}

#[test]
fn test_picker_moves_and_follows_selected_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"client ")?;
    send(&mut view, OTHER, SERVER, b"other ")?;

    key(&mut view, KeyCode::Char('f'));
    key(&mut view, KeyCode::Down);
    key(&mut view, KeyCode::Enter);
    let text = text_of(&view)?;

    assert_eq!(view.stream(), "client ");
    assert!(text.contains("following TCP 10.0.0.1:51000 <> 10.0.0.2:80"));
    Ok(())
}

#[test]
fn test_picker_j_k_move_like_arrows_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"client ")?;
    send(&mut view, OTHER, SERVER, b"other ")?;

    key(&mut view, KeyCode::Char('f'));
    key(&mut view, KeyCode::Char('j'));
    key(&mut view, KeyCode::Char('k'));
    key(&mut view, KeyCode::Enter);

    assert_eq!(view.stream(), "other ");
    Ok(())
}

#[test]
fn test_picker_stops_at_both_ends_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"client ")?;
    send(&mut view, OTHER, SERVER, b"other ")?;

    key(&mut view, KeyCode::Char('f'));
    key(&mut view, KeyCode::Up);
    key(&mut view, KeyCode::Up);
    key(&mut view, KeyCode::Enter);
    let top = view.stream();
    key(&mut view, KeyCode::Char('f'));
    key(&mut view, KeyCode::Char('f'));
    for _ in 0..5 {
        key(&mut view, KeyCode::Down);
    }
    key(&mut view, KeyCode::Enter);

    assert_eq!(top, "other ");
    assert_eq!(view.stream(), "client ");
    Ok(())
}

#[test]
fn test_picker_esc_closes_without_quitting_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    key(&mut view, KeyCode::Char('f'));

    let flow = key(&mut view, KeyCode::Esc);
    let text = text_of(&view)?;

    assert_eq!(flow, Flow::Continue);
    assert!(!text.contains(" conversations "));
    assert!(text.contains("none (f picks"));
    Ok(())
}

#[test]
fn test_picker_f_closes_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;

    key(&mut view, KeyCode::Char('f'));
    key(&mut view, KeyCode::Char('f'));

    assert!(!text_of(&view)?.contains(" conversations "));
    Ok(())
}

#[test]
fn test_picker_q_and_ctrl_c_still_quit_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;

    key(&mut view, KeyCode::Char('f'));
    let q = key(&mut view, KeyCode::Char('q'));
    let ctrl_c = view.key(press(KeyCode::Char('c'), KeyModifiers::CONTROL));

    assert_eq!(q, Flow::Quit);
    assert_eq!(ctrl_c, Flow::Quit);
    Ok(())
}

#[test]
fn test_picker_snapshot_stable_while_packets_arrive_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"client ")?;
    send(&mut view, OTHER, SERVER, b"other ")?;
    key(&mut view, KeyCode::Char('f'));
    key(&mut view, KeyCode::Down);

    send(&mut view, CLIENT, SERVER, b"more ")?;
    send(&mut view, ([10, 0, 0, 7], 7777), SERVER, b"new ")?;
    key(&mut view, KeyCode::Enter);

    assert_eq!(view.stream(), "client more ");
    Ok(())
}

#[test]
fn test_picker_evicted_row_cannot_be_followed_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    key(&mut view, KeyCode::Char('f'));

    for port in 1..=200 {
        send(&mut view, (OTHER.0, port), SERVER, b"scan")?;
    }
    key(&mut view, KeyCode::Enter);
    let text = text_of(&view)?;

    assert!(text.contains("(gone)"));
    assert!(text.contains(" conversations "));
    assert!(!text.contains("following"));
    Ok(())
}

#[test]
fn test_picker_rows_coloured_and_selected_highlighted_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    send(&mut view, OTHER, SERVER, b"y")?;

    key(&mut view, KeyCode::Char('f'));
    let buffer = drawn(&view)?;

    assert_eq!(
        last_color_of(&buffer, "10.0.0.1:51000"),
        Some(Color::Indexed(180))
    );
    let marker = buffer
        .content
        .iter()
        .find(|cell| cell.symbol() == "▶")
        .ok_or("no selection marker")?;
    assert_eq!(marker.bg, Color::Cyan);
    assert_eq!(marker.fg, Color::Black);
    assert_eq!(last_color_of(&buffer, "10.0.0.9:4444"), Some(Color::Black));
    Ok(())
}

#[test]
fn test_picker_many_rows_keeps_selection_visible_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    for port in 1..=100 {
        send(&mut view, (OTHER.0, port), SERVER, b"x")?;
    }

    key(&mut view, KeyCode::Char('f'));
    for _ in 0..99 {
        key(&mut view, KeyCode::Down);
    }
    let text = text_of(&view)?;

    assert!(text.contains("▶ TCP 10.0.0.9:1 <> 10.0.0.2:80"));
    Ok(())
}

#[test]
fn test_picker_tiny_terminal_no_panic_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;
    key(&mut view, KeyCode::Char('f'));

    for (width, height) in [(1, 1), (10, 5), (3, 40), (200, 2)] {
        screen(&view, width, height)?;
    }
    Ok(())
}

#[test]
fn test_picker_footer_shows_picker_keys_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    key(&mut view, KeyCode::Char('f'));
    let text = text_of(&view)?;

    assert!(text.contains("enter  follow"));
    assert!(!text.contains("space  pause"));
    Ok(())
}

const LATER: ([u8; 4], u16) = ([10, 0, 0, 1], 51007);

fn follow_server(view: &mut View) {
    key(view, KeyCode::Char('f'));
    key(view, KeyCode::Char('s'));
}

#[test]
fn test_server_follow_merges_earlier_connections_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"GET1 ")?;
    send(&mut view, SERVER, CLIENT, b"OK1 ")?;
    send(&mut view, LATER, SERVER, b"GET2 ")?;
    send(&mut view, SERVER, LATER, b"OK2 ")?;

    follow_server(&mut view);

    assert_eq!(view.stream(), "GET1 OK1 GET2 OK2 ");
    Ok(())
}

#[test]
fn test_server_follow_includes_new_connections_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"GET1 ")?;
    follow_server(&mut view);

    send(&mut view, LATER, SERVER, b"GET2 ")?;
    send(&mut view, SERVER, LATER, b"OK2 ")?;
    let buffer = drawn(&view)?;

    assert_eq!(view.stream(), "GET1 GET2 OK2 ");
    assert_eq!(last_color_of(&buffer, "GET2"), Some(Color::Indexed(180)));
    assert_eq!(last_color_of(&buffer, "OK2"), Some(Color::Indexed(110)));
    Ok(())
}

#[test]
fn test_server_follow_excludes_other_port_and_client_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"mine ")?;
    follow_server(&mut view);

    send(&mut view, LATER, (SERVER.0, 443), b"tls ")?;
    send(&mut view, OTHER, SERVER, b"other ")?;
    let udp = common::udp(LATER.1, SERVER.1, b"udp ");
    view.frame(&common::frame(&common::ipv4(17, LATER.0, SERVER.0, &udp)));

    assert_eq!(view.stream(), "mine ");
    Ok(())
}

#[test]
fn test_server_follow_shown_in_filter_bar_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"x")?;

    follow_server(&mut view);
    let text = text_of(&view)?;

    assert!(text.contains("following server TCP 10.0.0.1 > 10.0.0.2:80"));
    Ok(())
}

#[test]
fn test_enter_still_follows_one_connection_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"GET1 ")?;
    follow(&mut view);

    send(&mut view, LATER, SERVER, b"GET2 ")?;

    assert_eq!(view.stream(), "GET1 ");
    Ok(())
}

#[test]
fn test_server_follow_clear_then_continues_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"old ")?;
    follow_server(&mut view);

    key(&mut view, KeyCode::Char('c'));
    send(&mut view, LATER, SERVER, b"new ")?;

    assert_eq!(view.stream(), "new ");
    Ok(())
}

#[test]
fn test_server_follow_history_capped_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let chunk = vec![b'x'; 1000];
    for port in 1..=100 {
        send(&mut view, ([10, 0, 0, 1], port), SERVER, &chunk)?;
    }

    follow_server(&mut view);

    assert_eq!(view.stream().len(), 64 * 1024);
    Ok(())
}

#[test]
fn test_picker_footer_shows_server_key_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    key(&mut view, KeyCode::Char('f'));

    assert!(text_of(&view)?.contains("s  server"));
    Ok(())
}

#[test]
fn test_server_follow_on_empty_picker_does_nothing_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    follow_server(&mut view);
    let text = text_of(&view)?;

    assert!(text.contains("no TCP/UDP conversations (ICMP/ARP can't be followed)"));
    assert!(!text.contains("following"));
    Ok(())
}

fn numbered(view: &mut View, from: usize, to: usize) -> Result<(), Box<dyn Error>> {
    let text: Vec<String> = (from..to).map(|n| format!("line {n:02}")).collect();
    tcp_payload(view, text.join("\n").as_bytes())
}

const SCROLL_WIDTH: u16 = 80;
const SCROLL_HEIGHT: u16 = 21;

fn scrolled_screen(view: &mut View, keys: &[KeyCode]) -> Result<String, Box<dyn Error>> {
    screen(view, SCROLL_WIDTH, SCROLL_HEIGHT)?;
    for &code in keys {
        key(view, code);
        screen(view, SCROLL_WIDTH, SCROLL_HEIGHT)?;
    }
    screen(view, SCROLL_WIDTH, SCROLL_HEIGHT)
}

#[test]
fn test_scroll_live_shows_newest_rows_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let text = scrolled_screen(&mut view, &[])?;

    assert!(text.contains("line 29"));
    assert!(text.contains("line 24"));
    assert!(!text.contains("line 23"));
    assert!(!text.contains("scrolled"));
    Ok(())
}

#[test]
fn test_scroll_up_shows_older_row_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let text = scrolled_screen(&mut view, &[KeyCode::Up])?;

    assert!(text.contains("line 23"));
    assert!(!text.contains("line 29"));
    assert!(text.contains("scrolled · End = live"));
    Ok(())
}

#[test]
fn test_scroll_k_j_like_arrows_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let up = scrolled_screen(&mut view, &[KeyCode::Char('k'), KeyCode::Char('k')])?;
    let down = scrolled_screen(&mut view, &[KeyCode::Char('j')])?;

    assert!(up.contains("line 22") && !up.contains("line 28"));
    assert!(down.contains("line 23") && !down.contains("line 29"));
    Ok(())
}

#[test]
fn test_scroll_end_returns_to_live_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let text = scrolled_screen(&mut view, &[KeyCode::PageUp, KeyCode::Up, KeyCode::End])?;

    assert!(text.contains("line 29"));
    assert!(!text.contains("scrolled"));
    Ok(())
}

#[test]
fn test_scroll_position_kept_when_new_data_arrives_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;
    scrolled_screen(&mut view, &[KeyCode::Up])?;

    tcp_payload(&mut view, b"\n")?;
    numbered(&mut view, 30, 40)?;
    let text = scrolled_screen(&mut view, &[])?;

    assert!(text.contains("line 23"));
    assert!(!text.contains("line 39"));
    assert!(text.contains("scrolled"));
    Ok(())
}

#[test]
fn test_scroll_live_follows_new_data_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;
    scrolled_screen(&mut view, &[])?;

    tcp_payload(&mut view, b"\n")?;
    numbered(&mut view, 30, 40)?;
    let text = scrolled_screen(&mut view, &[])?;

    assert!(text.contains("line 39"));
    Ok(())
}

#[test]
fn test_scroll_home_shows_oldest_and_up_clamps_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let text = scrolled_screen(&mut view, &[KeyCode::Home, KeyCode::Up, KeyCode::Up])?;
    let g = scrolled_screen(&mut view, &[KeyCode::End, KeyCode::Char('g')])?;

    assert!(text.contains("line 00"));
    assert!(!text.contains("line 06"));
    assert!(g.contains("line 00"));
    Ok(())
}

#[test]
fn test_scroll_down_past_bottom_goes_live_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let text = scrolled_screen(
        &mut view,
        &[KeyCode::Up, KeyCode::Up, KeyCode::Down, KeyCode::Down],
    )?;
    let more = scrolled_screen(&mut view, &[KeyCode::Down, KeyCode::Down])?;

    assert!(text.contains("line 29"));
    assert!(!text.contains("scrolled"));
    assert!(more.contains("line 29"));
    Ok(())
}

#[test]
fn test_scroll_page_up_and_down_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let up = scrolled_screen(&mut view, &[KeyCode::PageUp])?;
    let down = scrolled_screen(&mut view, &[KeyCode::PageDown])?;

    assert!(up.contains("line 18") && up.contains("line 23"));
    assert!(!up.contains("line 24"));
    assert!(down.contains("line 29"));
    assert!(!down.contains("scrolled"));
    Ok(())
}

#[test]
fn test_scroll_reset_by_clear_and_follow_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let cleared = scrolled_screen(&mut view, &[KeyCode::Up, KeyCode::Char('c')])?;
    numbered(&mut view, 0, 30)?;
    let followed = scrolled_screen(
        &mut view,
        &[KeyCode::Up, KeyCode::Char('f'), KeyCode::Enter],
    )?;
    let unfollowed = scrolled_screen(&mut view, &[KeyCode::Up, KeyCode::Char('f')])?;

    assert!(!cleared.contains("scrolled"));
    assert!(!followed.contains("scrolled"));
    assert!(followed.contains("line 29"));
    assert!(!unfollowed.contains("scrolled"));
    Ok(())
}

#[test]
fn test_scroll_picker_arrows_do_not_scroll_stream_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    let text = scrolled_screen(&mut view, &[KeyCode::Char('f'), KeyCode::Up, KeyCode::Esc])?;

    assert!(text.contains("line 29"));
    assert!(!text.contains("scrolled"));
    Ok(())
}

#[test]
fn test_scroll_short_or_empty_stream_stays_live_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    let empty = scrolled_screen(&mut view, &[KeyCode::Up, KeyCode::Home, KeyCode::PageUp])?;
    numbered(&mut view, 0, 3)?;
    let short = scrolled_screen(&mut view, &[KeyCode::Up, KeyCode::Home])?;

    assert!(!empty.contains("scrolled"));
    assert!(!short.contains("scrolled"));
    assert!(short.contains("line 00") && short.contains("line 02"));
    Ok(())
}

#[test]
fn test_scroll_tiny_terminal_no_panic_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    numbered(&mut view, 0, 30)?;

    for (width, height) in [(1, 1), (10, 5), (3, 40), (200, 2)] {
        screen(&view, width, height)?;
        for code in [
            KeyCode::PageUp,
            KeyCode::Up,
            KeyCode::Home,
            KeyCode::PageDown,
            KeyCode::End,
        ] {
            key(&mut view, code);
            screen(&view, width, height)?;
        }
    }
    Ok(())
}

#[test]
fn test_footer_status_visible_with_all_keys_ok() -> Result<(), Box<dyn Error>> {
    let text = screen(&raw_view(), 60, 20)?;

    assert!(text.contains("0 packets | capturing"));
    Ok(())
}

fn last_style_of(buffer: &Buffer, needle: &str) -> Option<(Color, Modifier)> {
    let cells = &buffer.content;
    let wanted: Vec<String> = needle.chars().map(String::from).collect();
    (0..=cells.len().saturating_sub(wanted.len()))
        .rev()
        .find(|&i| {
            wanted.iter().enumerate().all(|(j, c)| {
                cells
                    .get(i + j)
                    .is_some_and(|cell| cell.symbol() == c.as_str())
            })
        })
        .map(|i| (cells[i].fg, cells[i].modifier))
}

const SECRET_COLOR: Color = Color::Indexed(222);

#[test]
fn test_highlight_secret_drawn_in_secret_style_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(
        &mut view,
        CLIENT,
        SERVER,
        b"POST /login HTTP/1.1\r\nHost: a.com\r\n\r\nuser=bob&password=hunter2",
    )?;

    let buffer = drawn(&view)?;
    let (color, modifier) = last_style_of(&buffer, "hunter2").ok_or("secret not drawn")?;

    assert_eq!(color, SECRET_COLOR);
    assert!(modifier.contains(Modifier::BOLD | Modifier::UNDERLINED));
    Ok(())
}

#[test]
fn test_highlight_keyword_drawn_found_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view().with_keywords("pam,pin".parse()?);
    send(
        &mut view,
        CLIENT,
        SERVER,
        b"GET /pam HTTP/1.1\r\nHost: a.com\r\n\r\nzz=1&pin=4321",
    )?;

    let buffer = drawn(&view)?;
    let found = last_cell_style(&buffer, "pam").ok_or("keyword not drawn")?;
    let (color, modifier) = last_style_of(&buffer, "4321").ok_or("secret not drawn")?;

    assert_eq!(found, (Color::Black, Color::Indexed(228)));
    assert_eq!(color, SECRET_COLOR);
    assert!(modifier.contains(Modifier::UNDERLINED));
    Ok(())
}

fn last_cell_style(buffer: &Buffer, needle: &str) -> Option<(Color, Color)> {
    let cells = &buffer.content;
    let wanted: Vec<String> = needle.chars().map(String::from).collect();
    (0..=cells.len().saturating_sub(wanted.len()))
        .rev()
        .find(|&i| {
            wanted.iter().enumerate().all(|(j, c)| {
                cells
                    .get(i + j)
                    .is_some_and(|cell| cell.symbol() == c.as_str())
            })
        })
        .map(|i| (cells[i].fg, cells[i].bg))
}

fn rows(view: &View, width: u16) -> Result<Vec<String>, Box<dyn Error>> {
    let text = screen(view, width, 20)?;
    let chars: Vec<char> = text.chars().collect();
    Ok(chars
        .chunks(usize::from(width))
        .map(|row| row.iter().collect())
        .collect())
}

fn many(count: usize) -> Result<View, Box<dyn Error>> {
    let words: Vec<String> = (0..count).map(|i| format!("keyword{i}")).collect();
    Ok(raw_view().with_keywords(words.join(",").parse()?))
}

#[test]
fn test_keywords_box_beside_filter_ok() -> Result<(), Box<dyn Error>> {
    let view = raw_view().with_keywords("pam,boom".parse()?);
    let rows = rows(&view, 120)?;

    assert!(rows[0].contains(" filter ") && rows[0].contains(" keywords (9) "));
    assert!(rows[1].contains("capture") && rows[1].contains("pass  pwd  token"));
    assert!(rows[2].contains("follow none") && rows[2].contains("auth  pam  boom"));
    Ok(())
}

#[test]
fn test_keywords_box_all_fit_shows_hint_ok() -> Result<(), Box<dyn Error>> {
    let rows = rows(&raw_view(), 200)?;

    assert!(rows[0].contains(" keywords (7) "));
    assert!(rows[1].contains("pass  pwd  token  secret  apikey  api_key  auth"));
    assert!(rows[2].contains("w lists all"));
    Ok(())
}

#[test]
fn test_keywords_box_hidden_when_narrow_ok() -> Result<(), Box<dyn Error>> {
    let view = raw_view();

    assert!(!rows(&view, 99)?[0].contains("keywords"));
    assert!(rows(&view, 100)?[0].contains("keywords"));
    Ok(())
}

#[test]
fn test_keywords_box_grows_then_caps_ok() -> Result<(), Box<dyn Error>> {
    let width_of = |rows: &[String]| -> Option<usize> {
        let top = &rows[0];
        let start = top.find(" keywords (")?;
        let corner = top[..start].rfind('╭')?;
        Some(top[corner..].chars().count())
    };

    let small = width_of(&rows(&raw_view(), 200)?).ok_or("no box")?;
    let capped = width_of(&rows(&many(20)?, 200)?).ok_or("no box")?;
    assert!(small < capped, "{small} vs {capped}");
    assert_eq!(capped, 80);
    Ok(())
}

#[test]
fn test_keywords_box_shows_more_count_ok() -> Result<(), Box<dyn Error>> {
    let rows = rows(&many(20)?, 120)?;

    assert!(rows[0].contains(" keywords (27) "));
    assert!(rows[2].contains(" more · w"));
    assert!(!rows[2].contains("keyword19"));
    Ok(())
}

fn word_list_title(rows: &[String]) -> Option<String> {
    rows.iter().find_map(|row| {
        let start = row.find(" keywords ")?;
        let rest = &row[start + 1..];
        let end = rest.find(" of ")?;
        let total_end = rest[end + 4..].find(' ')?;
        Some(rest[..end + 4 + total_end].to_string())
    })
}

#[test]
fn test_word_list_opens_and_closes_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    assert!(word_list_title(&rows(&view, 100)?).is_none());

    key(&mut view, KeyCode::Char('w'));
    let open = rows(&view, 100)?;
    assert_eq!(word_list_title(&open).as_deref(), Some("keywords 1–7 of 7"));
    assert!(open.iter().any(|row| row.contains("▶ pass")));
    assert!(open[19].contains("close"));

    key(&mut view, KeyCode::Esc);
    assert!(word_list_title(&rows(&view, 100)?).is_none());
    key(&mut view, KeyCode::Char('w'));
    key(&mut view, KeyCode::Char('w'));
    assert!(word_list_title(&rows(&view, 100)?).is_none());
    Ok(())
}

#[test]
fn test_word_list_scrolls_thousands_ok() -> Result<(), Box<dyn Error>> {
    let mut view = many(5000)?;
    key(&mut view, KeyCode::Char('w'));
    let first = rows(&view, 100)?;
    let title = word_list_title(&first).ok_or("no list")?;
    assert!(title.starts_with("keywords 1–"), "{title}");
    assert!(title.ends_with(" of 5007"), "{title}");

    key(&mut view, KeyCode::End);
    let last = rows(&view, 100)?;
    assert!(last.iter().any(|row| row.contains("▶ keyword4999")));
    assert!(
        word_list_title(&last)
            .ok_or("no list")?
            .contains("–5007 of 5007")
    );

    key(&mut view, KeyCode::Home);
    key(&mut view, KeyCode::PageDown);
    key(&mut view, KeyCode::Char('j'));
    key(&mut view, KeyCode::Char('k'));
    key(&mut view, KeyCode::Down);
    let paged = rows(&view, 100)?;
    let marked = paged
        .iter()
        .find_map(|row| row.split("▶ ").nth(1))
        .ok_or("no selection")?;
    assert!(!marked.starts_with("pass"), "{marked}");
    Ok(())
}

#[test]
fn test_word_list_stops_at_ends_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    key(&mut view, KeyCode::Char('w'));
    key(&mut view, KeyCode::Up);
    key(&mut view, KeyCode::PageUp);
    assert!(rows(&view, 100)?.iter().any(|row| row.contains("▶ pass")));
    for _ in 0..20 {
        key(&mut view, KeyCode::Down);
    }
    key(&mut view, KeyCode::PageDown);
    assert!(rows(&view, 100)?.iter().any(|row| row.contains("▶ auth")));
    Ok(())
}

#[test]
fn test_word_list_q_quits_ok() {
    let mut view = raw_view();
    key(&mut view, KeyCode::Char('w'));
    assert_eq!(key(&mut view, KeyCode::Char('q')), Flow::Quit);
}

#[test]
fn test_word_list_keeps_following_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"hello")?;
    follow(&mut view);
    key(&mut view, KeyCode::Char('w'));
    key(&mut view, KeyCode::Esc);
    assert!(rows(&view, 100)?[2].contains("following"));
    Ok(())
}

#[test]
fn test_highlight_method_keeps_side_colour_and_adds_bold_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"DELETE /x HTTP/1.1\r\n\r\n")?;
    send(
        &mut view,
        SERVER,
        CLIENT,
        b"HTTP/1.1 204 No Content\r\n\r\n",
    )?;

    let buffer = drawn(&view)?;

    assert_eq!(
        last_style_of(&buffer, "DELETE"),
        Some((Color::Indexed(180), Modifier::BOLD))
    );
    assert_eq!(
        last_style_of(&buffer, "HTTP/1.1 204"),
        Some((Color::Indexed(110), Modifier::BOLD))
    );
    assert_eq!(
        last_style_of(&buffer, "No Content"),
        Some((Color::Indexed(110), Modifier::empty()))
    );
    Ok(())
}

#[test]
fn test_highlight_header_name_bold_value_plain_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(
        &mut view,
        CLIENT,
        SERVER,
        b"GET / HTTP/1.1\r\nAccept: text/html\r\n\r\n",
    )?;

    let buffer = drawn(&view)?;

    assert_eq!(
        last_style_of(&buffer, "Accept"),
        Some((Color::Indexed(180), Modifier::BOLD))
    );
    assert_eq!(
        last_style_of(&buffer, "text/html"),
        Some((Color::Indexed(180), Modifier::empty()))
    );
    Ok(())
}

#[test]
fn test_highlight_survives_row_wrap_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let mut payload = b"a=".to_vec();
    payload.extend(std::iter::repeat_n(b'x', 64));
    payload.extend_from_slice(b"&token=ABCDEFGHIJKLMNOP");
    send(&mut view, CLIENT, SERVER, &payload)?;

    let buffer = drawn(&view)?;
    let text = screen(&view, 80, 20)?;

    assert!(!text.contains("ABCDEFGHIJKLMNOP"), "secret should be cut");
    assert_eq!(
        last_style_of(&buffer, "MNOP").map(|style| style.0),
        Some(SECRET_COLOR)
    );
    assert_eq!(
        last_style_of(&buffer, "AB").map(|style| style.0),
        Some(SECRET_COLOR)
    );
    Ok(())
}

#[test]
fn test_highlight_payload_box_marks_too_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(
        &mut view,
        CLIENT,
        SERVER,
        b"PUT /x?apikey=s3cr3t HTTP/1.1\r\n\r\n",
    )?;
    key(&mut view, KeyCode::Char('c'));

    let buffer = drawn(&view)?;

    assert_eq!(
        last_style_of(&buffer, "s3cr3t").map(|style| style.0),
        Some(SECRET_COLOR)
    );
    assert_eq!(
        last_style_of(&buffer, "PUT"),
        Some((Color::Reset, Modifier::BOLD))
    );
    Ok(())
}

#[test]
fn test_filter_bar_shows_display_filter_ok() -> Result<(), Box<dyn Error>> {
    let view = raw_view()
        .with_capture_filter(Some("tcp port 80"))
        .with_display_filter(Some(Filter::parse("http.request.method == POST")?));

    let text = screen(&view, 80, 20)?;

    assert!(text.contains("capture tcp port 80"));
    assert!(text.contains("display http.request.method == POST"));
    assert!(text.contains("follow none (f picks a conversation)"));
    Ok(())
}

#[test]
fn test_filter_bar_without_display_filter_ok() -> Result<(), Box<dyn Error>> {
    let text = screen(&raw_view(), 80, 20)?;

    assert!(text.contains("display none"));
    Ok(())
}

#[test]
fn test_filter_bar_display_filter_sanitized_ok() -> Result<(), Box<dyn Error>> {
    let view =
        raw_view().with_display_filter(Some(Filter::parse("http.host == \"a\u{1b}[2J\nb\"")?));

    let text = screen(&view, 80, 20)?;

    assert!(text.contains("display http.host == \"a.[2J b\""));
    assert!(!text.contains('\u{1b}'));
    Ok(())
}

#[test]
fn test_filter_bar_follow_fits_with_both_filters_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view()
        .with_capture_filter(Some("tcp port 80"))
        .with_display_filter(Some(Filter::parse("tcp.port == 80")?));
    send(&mut view, CLIENT, SERVER, b"x")?;

    follow(&mut view);
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("display tcp.port == 80"));
    assert!(text.contains("following TCP 10.0.0.1:51000 <> 10.0.0.2:80"));
    Ok(())
}

#[test]
fn test_stream_side_change_starts_new_row_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(
        &mut view,
        CLIENT,
        SERVER,
        b"POST / HTTP/1.1\r\n\r\nuser=bob&password=hunter2",
    )?;
    send(
        &mut view,
        SERVER,
        CLIENT,
        b"HTTP/1.0 501 Unsupported\r\n\r\n",
    )?;

    let buffer = drawn(&view)?;
    let text = screen(&view, 80, 20)?;

    assert!(!text.contains("hunter2HTTP"));
    assert_eq!(
        last_style_of(&buffer, "HTTP/1.0 501"),
        Some((Color::Indexed(110), Modifier::BOLD))
    );
    assert_eq!(
        view.stream(),
        "POST / HTTP/1.1\n\nuser=bob&password=hunter2HTTP/1.0 501 Unsupported\n\n"
    );
    Ok(())
}

#[test]
fn test_stream_same_side_chunks_stay_joined_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"user=bob&pass")?;
    send(&mut view, CLIENT, SERVER, b"word=x")?;

    let text = screen(&view, 80, 20)?;

    assert!(text.contains("user=bob&password=x"));
    Ok(())
}

#[test]
fn test_stream_side_change_after_newline_adds_no_blank_row_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"ping\n")?;
    send(&mut view, SERVER, CLIENT, b"pong")?;

    let buffer = drawn(&view)?;
    let rows: Vec<String> = buffer
        .content
        .chunks(usize::from(buffer.area.width))
        .map(|row| row.iter().map(|cell| cell.symbol()).collect())
        .collect();
    let ping = rows
        .iter()
        .rposition(|row| row.contains("ping"))
        .ok_or("no ping")?;

    assert!(rows[ping + 1].contains("pong"), "rows: {rows:#?}");
    Ok(())
}

#[test]
fn test_latest_line_colour_for_arp_and_icmp_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Ethernet);
    let arp = common::ethernet(0x0806, &common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]));
    view.frame(&common::frame(&arp));
    let arp_colour = last_color_of(&drawn(&view)?, "ARP who-has");

    let icmp = common::ipv4(
        1,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        &common::icmp(8, 0, [0, 1, 0, 1]),
    );
    view.frame(&common::frame(&common::ethernet(0x0800, &icmp)));
    let icmp_colour = last_color_of(&drawn(&view)?, "ICMP echo request");

    assert_eq!(arp_colour, Some(Color::LightYellow));
    assert_eq!(icmp_colour, Some(Color::LightMagenta));
    Ok(())
}

#[test]
fn test_icmp_payload_shown_but_not_streamed_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let mut echo = common::icmp(8, 0, [0, 1, 0, 1]);
    echo.extend_from_slice(b"PINGDATA");
    let icmp = common::ipv4(1, [10, 0, 0, 1], [10, 0, 0, 2], &echo);

    view.frame(&common::frame(&icmp));
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("PINGDATA"));
    assert_eq!(view.stream(), "");
    Ok(())
}

#[test]
fn test_arp_and_other_protocols_not_streamed_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::new(LinkType::Ethernet);
    let arp = common::ethernet(0x0806, &common::arp(1, [10, 0, 0, 1], [10, 0, 0, 2]));
    let gre = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], b"GREDATA");
    let mut fragment = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], b"FRAGDATA");
    fragment[6..8].copy_from_slice(&0x0010u16.to_be_bytes());

    view.frame(&common::frame(&arp));
    view.frame(&common::frame(&common::ethernet(0x0800, &gre)));
    view.frame(&common::frame(&common::ethernet(0x0800, &fragment)));
    let tcp = common::tcp_stream(CLIENT, SERVER, b"tcp text");
    view.frame(&common::frame(&common::ethernet(0x0800, &tcp)));

    assert_eq!(view.stream(), "tcp text");
    Ok(())
}

#[test]
fn test_empty_picker_message_fits_80_columns_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();

    key(&mut view, KeyCode::Char('f'));
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("no TCP/UDP conversations (ICMP/ARP can't be followed)"));
    Ok(())
}

#[test]
fn test_view_summary_shows_server_name_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let hello = common::client_hello(Some("login.example"), 0);
    let tcp = common::tcp(51000, 443, 0x18, &hello);
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);

    view.frame(&common::frame(&ip));
    let text = screen(&view, 100, 20)?;

    assert!(
        text.contains(
            "10.0.0.1:51000 > 10.0.0.2:443 TCP [PA] TLS ClientHello login.example len 152"
        ),
        "{text}"
    );
    Ok(())
}

#[test]
fn test_stream_text_in_sequence_order_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    let first = common::tcp_stream(CLIENT, SERVER, b"one ");
    let second = common::tcp_stream(CLIENT, SERVER, b"two ");
    let third = common::tcp_stream(CLIENT, SERVER, b"three ");

    for packet in [&first, &third, &second, &third] {
        view.frame(&common::frame(packet));
    }
    follow(&mut view);

    assert_eq!(view.stream(), "one two three ");
    Ok(())
}

#[test]
fn test_stream_marks_missing_bytes_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"start")?;
    common::tcp_stream(CLIENT, SERVER, b"never captured");
    send(&mut view, CLIENT, SERVER, b"end")?;

    let waiting = view.stream();
    send(&mut view, SERVER, CLIENT, b"reply")?;

    assert_eq!(waiting, "start");
    assert_eq!(view.stream(), "start\n[14 bytes missing]\nendreply");
    Ok(())
}

#[test]
fn test_stream_waiting_text_shown_when_capture_ends_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view();
    send(&mut view, CLIENT, SERVER, b"start")?;
    common::tcp_stream(CLIENT, SERVER, b"lost");
    send(&mut view, CLIENT, SERVER, b"end")?;

    view.end();
    view.end();

    assert_eq!(view.stream(), "start\n[4 bytes missing]\nend");
    Ok(())
}

#[test]
fn test_stream_filter_on_split_request_shows_all_of_it_ok() -> Result<(), Box<dyn Error>> {
    let filter = Filter::parse("http.request.method == POST")?;
    let mut view = raw_view().with_display_filter(Some(filter));

    send(&mut view, OTHER, SERVER, b"noise")?;
    send(&mut view, CLIENT, SERVER, b"POST /login HTTP/1.1\r\nHo")?;
    send(&mut view, CLIENT, SERVER, b"st: a.com\r\n\r\nuser=bob")?;

    assert_eq!(
        view.stream(),
        "POST /login HTTP/1.1\nHost: a.com\n\nuser=bob"
    );
    Ok(())
}

#[test]
fn test_stream_filter_on_connection_shows_split_request_once_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view().with_display_filter(Some(Filter::parse("tcp.port == 80")?));

    send(&mut view, CLIENT, SERVER, b"GET / HTT")?;
    send(&mut view, CLIENT, SERVER, b"P/1.1\r\n\r\n")?;

    assert_eq!(view.stream(), "GET / HTTP/1.1\n\n");
    Ok(())
}

#[test]
fn test_filter_hides_other_and_broken_packets_ok() -> Result<(), Box<dyn Error>> {
    let mut view = raw_view().with_display_filter(Some(Filter::parse("udp")?));
    let broken = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &[0; 3]);

    send(&mut view, CLIENT, SERVER, b"tcp")?;
    view.frame(&common::frame(&broken));
    udp_packet(&mut view, 1111)?;

    assert_eq!(view.stream(), "q");
    assert!(screen(&view, 80, 20)?.contains("1 packet |"));
    Ok(())
}
