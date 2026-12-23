use super::clock::Clock;
use super::conversations::{Conversation, Conversations, Key, Target, protocol_name};
use super::detail::Detail;
use super::highlight::{Mark, marks};
use super::history::{Entry, History};
use super::keywords::Keywords;
use super::packets::Packets;
use super::picker::Picker;
use super::prompt::{Outcome, Prompt};
use super::stream::{Side, Stream};
use super::text::{printable, wrap_tagged};
use super::theme::{self, panel};
use super::wordlist::WordList;
use crate::capture::{Feed, Frame as CapturedFrame};
use crate::dissect::{Chunk, Dissected, Dissector, Message, Piece};
use crate::error::YeyoError;
use crate::filter::Filter;
use crate::packet::link::LinkType;
use crate::packet::{Endpoints, Packet};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::{DefaultTerminal, Frame};
use std::cell::Cell;
use std::io;
use std::sync::mpsc::TryRecvError;
use std::time::Duration;

const TICK: Duration = Duration::from_millis(100);
// Caps work between redraws so a flood can't freeze the screen or key handling.
const MAX_FRAMES_PER_TICK: usize = 10_000;
// Rows of each box, borders included.
const FILTER_HEIGHT: u16 = 4;
const PAYLOAD_HEIGHT: u16 = 5;
const FOOTER_HEIGHT: u16 = 1;
const MIN_BOX_HEIGHT: u16 = 3;
// The stream grows by this much before an unfocused packet list grows with it.
const STREAM_FIRST_ROWS: u16 = 6;
const KEYS: [(&str, &str); 9] = [
    ("q", "quit"),
    ("space", "pause"),
    ("/", "filter"),
    ("tab", "packets"),
    ("enter", "details"),
    ("c", "clear"),
    ("f", "follow"),
    ("w", "keywords"),
    ("↑↓", "scroll"),
];
const LIST_KEYS: [(&str, &str); 6] = [
    ("↑↓", "select"),
    ("enter", "details"),
    ("End", "live"),
    ("tab", "stream"),
    ("/", "filter"),
    ("esc", "back"),
];
const DETAIL_KEYS: [(&str, &str); 4] = [
    ("↑↓", "scroll"),
    ("←→", "packet"),
    ("esc", "close"),
    ("q", "quit"),
];
const PROMPT_KEYS: [(&str, &str); 3] = [("enter", "apply"), ("ctrl+u", "clear"), ("esc", "cancel")];
const WORD_LIST_KEYS: [(&str, &str); 4] = [
    ("↑↓", "move"),
    ("PgUp PgDn", "page"),
    ("Home End", "ends"),
    ("w", "close"),
];
// Below this width the filter bar keeps the whole row.
const MIN_WIDTH_FOR_KEYWORDS: u16 = 100;
const KEYWORDS_MIN_WIDTH: usize = 30;
const KEYWORDS_MAX_PERCENT: usize = 40;
// Two borders plus one column of padding on each side.
const PANEL_CHROME: usize = 4;
const LIST_HINT: &str = "w lists all";
const WORD_GAP: usize = 2;
const PICKER_KEYS: [(&str, &str); 4] = [
    ("↑↓", "move"),
    ("enter", "follow"),
    ("s", "server"),
    ("esc", "close"),
];

/// What the key handler wants the loop to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Keep running.
    Continue,
    /// Leave the view.
    Quit,
}

#[derive(Debug, Default)]
enum Mode {
    #[default]
    Live,
    Picking(Picker),
    Following(Following),
}

#[derive(Debug)]
struct Following {
    target: Target,
    stream: Stream,
}

/// State of the live view: packets, streams, conversations and scrolling.
#[derive(Debug, Default)]
pub struct View {
    capture_filter: Option<String>,
    display_filter: Option<Filter>,
    link_type: LinkType,
    dissector: Dissector,
    keywords: Keywords,
    clock: Clock,
    history: History,
    list: Packets,
    detail: Option<Detail>,
    prompt: Option<Prompt>,
    live: Stream,
    conversations: Conversations,
    mode: Mode,
    word_list: Option<WordList>,
    scroll_top: Option<usize>,
    // Set while drawing, which only borrows the view, and read by the scroll keys.
    page: Cell<usize>,
    max_top: Cell<usize>,
    /// Packets captured, and how many of them passed the display filter.
    seen: u64,
    matched: u64,
    ended: bool,
    paused: bool,
}

impl View {
    /// A view of frames with this link type.
    pub fn new(link_type: LinkType) -> Self {
        Self {
            link_type,
            ..Self::default()
        }
    }

    /// Shows this capture filter in the filter bar; it was already applied.
    pub fn with_capture_filter(mut self, expr: Option<&str>) -> Self {
        self.capture_filter = expr.map(one_line);
        self
    }

    /// Only shows packets that match this display filter.
    pub fn with_display_filter(mut self, filter: Option<Filter>) -> Self {
        self.display_filter = filter;
        self
    }

    /// Also highlights these keywords and shows them beside the filter bar.
    pub fn with_keywords(mut self, keywords: Keywords) -> Self {
        self.keywords = keywords;
        self
    }

    /// Reads one captured frame, and shows it if it passes the display filter.
    ///
    /// Every frame must be passed, in order, for TCP streams to be reassembled. While
    /// paused, frames are only counted. A frame that can't be parsed is shown as an
    /// error, or hidden when there is a filter.
    pub fn frame(&mut self, frame: CapturedFrame) {
        self.seen += 1;
        self.clock.note(frame.time);
        let parsed = super::parse(self.link_type, &frame);
        let dissected = match &parsed {
            Ok(packet) => self.dissector.dissect(packet),
            Err(_) => Dissected::default(),
        };
        let fits = self.fits(&parsed, &dissected.message);
        self.matched += u64::from(fits);
        if self.paused {
            return;
        }
        let mut key = None;
        if let Ok(packet) = &parsed {
            key = packet.endpoints().map(Key::new);
            if fits {
                self.record(packet, frame.len, &dissected.message, &dissected.chunks);
            }
        }
        let message = dissected.message;
        let id = self.history.push(Entry {
            number: self.seen,
            frame,
            message,
            key,
            fits,
        });
        if fits && self.is_followed(key) {
            self.list.push(id);
        }
        self.list.drop_before(self.history.first());
    }

    fn fits(&self, parsed: &Result<Packet<'_>, YeyoError>, message: &Message) -> bool {
        match (&self.display_filter, parsed) {
            (None, _) => true,
            (Some(filter), Ok(packet)) => filter.matches_app(packet, message.app(packet).as_ref()),
            // A packet that couldn't be parsed can't match a filter.
            (Some(_), Err(_)) => false,
        }
    }

    // Whether packets of this conversation are listed: all of them unless following.
    fn is_followed(&self, key: Option<Key>) -> bool {
        match &self.mode {
            Mode::Following(following) => key.is_some_and(|key| following.target.matches(&key)),
            Mode::Live | Mode::Picking(_) => true,
        }
    }

    /// Adds a packet that passed the filter to its conversation and the streams.
    fn record(&mut self, packet: &Packet<'_>, len: u32, message: &Message, chunks: &[Chunk<'_>]) {
        self.conversations.record(packet, len);
        // When only the finished message matches the filter, the packets that brought
        // its start didn't, so their text comes with this one.
        if let (Message::Joined { bytes, earlier }, Some(filter), Some(sender)) =
            (message, &self.display_filter, packet.endpoints())
            && !filter.matches_app(packet, None)
        {
            self.append(sender, printable(&bytes[..*earlier]));
        }
        for chunk in chunks {
            self.chunk(chunk);
        }
    }

    /// Replaces the display filter and shows the packets kept so far through it.
    fn refilter(&mut self, filter: Option<Filter>) {
        self.display_filter = filter;
        self.conversations = Conversations::default();
        self.live.clear();
        if let Mode::Following(following) = &mut self.mode {
            following.stream.clear();
        }
        self.scroll_top = None;
        self.matched = 0;

        let mut history = std::mem::take(&mut self.history);
        // The view's own dissector goes on with the capture; this one replays its past.
        let mut dissector = Dissector::new();
        for entry in history.iter_mut() {
            let parsed = super::parse(self.link_type, &entry.frame);
            entry.fits = self.fits(&parsed, &entry.message);
            let Ok(packet) = &parsed else {
                continue;
            };
            let chunks = dissector.dissect(packet).chunks;
            if entry.fits {
                self.record(packet, entry.frame.len, &entry.message, &chunks);
            }
        }
        if self.ended {
            for chunk in &dissector.finish() {
                self.chunk(chunk);
            }
        }
        self.matched += history.iter().filter(|(_, entry)| entry.fits).count() as u64;
        self.history = history;
        self.relist();
    }

    /// Rebuilds the packet list after the filter or what is followed changed.
    fn relist(&mut self) {
        let ids = self
            .history
            .iter()
            .filter(|(_, entry)| entry.fits && self.is_followed(entry.key))
            .map(|(id, _)| id)
            .collect();
        self.list.replace(ids);
    }

    fn current(&self) -> Option<&Entry> {
        self.list.current().and_then(|id| self.history.get(id))
    }

    fn chunk(&mut self, chunk: &Chunk<'_>) {
        let text = match &chunk.piece {
            Piece::Data(bytes) => printable(bytes),
            Piece::Gap(len) => format!("\n[{len} bytes missing]\n"),
        };
        self.append(chunk.sender, text);
    }

    // Adds text to the sender's conversation and to the streams it belongs in.
    fn append(&mut self, sender: Endpoints, text: String) {
        // Late text can belong to a conversation the table has already dropped.
        let side = self
            .conversations
            .append(sender, &text)
            .map(|(_, side)| side);
        if let Mode::Following(following) = &mut self.mode
            && following.target.matches(&Key::new(sender))
        {
            let side = following.target.side(&sender);
            following.stream.push(Some(side), text.clone());
        }
        self.live.push(side, text);
    }

    /// Text of the stream box as shown now: live or followed.
    pub fn stream(&self) -> String {
        self.shown_stream().text()
    }

    /// Marks the capture as ended and shows stream text that was waiting for more.
    pub fn end(&mut self) {
        if self.ended {
            return;
        }
        self.ended = true;
        let chunks = self.dissector.finish();
        if !self.paused {
            for chunk in &chunks {
                self.chunk(chunk);
            }
        }
    }

    /// Handles a key press.
    pub fn key(&mut self, key: KeyEvent) -> Flow {
        // Some terminals also report key releases and repeats.
        if key.kind != KeyEventKind::Press {
            return Flow::Continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Flow::Quit;
        }
        if let Some(prompt) = &mut self.prompt {
            match prompt.key(key) {
                Outcome::Editing => {}
                Outcome::Cancelled => self.prompt = None,
                Outcome::Applied(filter) => {
                    self.prompt = None;
                    self.refilter(filter);
                }
            }
            return Flow::Continue;
        }
        if self.detail.is_some() {
            return self.detail_key(key.code);
        }
        if let Some(list) = &mut self.word_list {
            let count = self.keywords.len();
            match key.code {
                KeyCode::Char('q') => return Flow::Quit,
                KeyCode::Up | KeyCode::Char('k') => list.up(1),
                KeyCode::Down | KeyCode::Char('j') => list.down(1, count),
                KeyCode::PageUp => list.up(list.page()),
                KeyCode::PageDown => list.down(list.page(), count),
                KeyCode::Home | KeyCode::Char('g') => list.first(),
                KeyCode::End | KeyCode::Char('G') => list.last(count),
                KeyCode::Esc | KeyCode::Char('w') => self.word_list = None,
                _ => {}
            }
            return Flow::Continue;
        }
        if let Mode::Picking(picker) = &mut self.mode {
            match key.code {
                KeyCode::Char('q') => return Flow::Quit,
                KeyCode::Up | KeyCode::Char('k') => picker.up(),
                KeyCode::Down | KeyCode::Char('j') => picker.down(),
                KeyCode::Enter => self.follow_selected(Target::connection),
                KeyCode::Char('s') => self.follow_selected(Target::server),
                KeyCode::Esc | KeyCode::Char('f') => self.mode = Mode::Live,
                _ => {}
            }
            return Flow::Continue;
        }
        match key.code {
            KeyCode::Esc if self.list.focused || self.list.selected().is_some() => {
                self.list.focused = false;
                self.list.go_live();
            }
            KeyCode::Char('q') | KeyCode::Esc => return Flow::Quit,
            KeyCode::Char('/') => self.prompt = Some(Prompt::open(self.display_filter.as_ref())),
            KeyCode::Tab => self.list.focused = !self.list.focused,
            KeyCode::Enter if self.list.hold().is_some() => {
                self.list.focused = true;
                self.detail = Some(Detail::default());
            }
            KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('w') => self.word_list = Some(WordList::default()),
            KeyCode::Char('c') => self.clear_stream(),
            KeyCode::Char('f') => self.toggle_follow(),
            code if self.list.focused => self.list_key(code),
            KeyCode::Up | KeyCode::Char('k') => self.scroll_up(1),
            KeyCode::Down | KeyCode::Char('j') => self.scroll_down(1),
            KeyCode::PageUp => self.scroll_up(self.page.get()),
            KeyCode::PageDown => self.scroll_down(self.page.get()),
            KeyCode::Home | KeyCode::Char('g') => self.scroll_up(usize::MAX),
            KeyCode::End | KeyCode::Char('G') => self.scroll_top = None,
            _ => {}
        }
        Flow::Continue
    }

    fn list_key(&mut self, code: KeyCode) {
        let page = self.list.page();
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.list.up(1),
            KeyCode::Down | KeyCode::Char('j') => self.list.down(1),
            KeyCode::PageUp => self.list.up(page),
            KeyCode::PageDown => self.list.down(page),
            KeyCode::Home | KeyCode::Char('g') => self.list.first(),
            KeyCode::End | KeyCode::Char('G') => self.list.go_live(),
            _ => {}
        }
    }

    fn detail_key(&mut self, code: KeyCode) -> Flow {
        let Some(detail) = &mut self.detail else {
            return Flow::Continue;
        };
        match code {
            KeyCode::Char('q') => return Flow::Quit,
            KeyCode::Esc | KeyCode::Enter => self.detail = None,
            KeyCode::Up | KeyCode::Char('k') => detail.up(1),
            KeyCode::Down | KeyCode::Char('j') => detail.down(1),
            KeyCode::PageUp => detail.up(detail.page()),
            KeyCode::PageDown => detail.down(detail.page()),
            KeyCode::Home | KeyCode::Char('g') => detail.up(usize::MAX),
            KeyCode::End | KeyCode::Char('G') => detail.down(usize::MAX),
            KeyCode::Left | KeyCode::Char('h') => {
                self.list.up(1);
                self.detail = Some(Detail::default());
            }
            KeyCode::Right | KeyCode::Char('l') => {
                self.list.next();
                self.detail = Some(Detail::default());
            }
            _ => {}
        }
        Flow::Continue
    }

    /// Draws the whole view into `frame`.
    pub fn draw(&self, frame: &mut Frame) {
        let [filter, packets, payload, stream, footer] = Layout::vertical([
            Constraint::Length(FILTER_HEIGHT),
            Constraint::Length(self.list_height(frame.area().height)),
            Constraint::Length(PAYLOAD_HEIGHT),
            Constraint::Min(MIN_BOX_HEIGHT),
            Constraint::Length(FOOTER_HEIGHT),
        ])
        .areas(frame.area());

        self.draw_filter(frame, filter);
        self.list
            .draw(frame, packets, &self.history, self.link_type, &self.clock);
        let block = panel("payload");
        let inner = block.inner(payload);
        let text = self.payload_text(inner);
        let rows = wrap_tagged(
            &marked(&[(None, &text)], &self.keywords),
            usize::from(inner.width),
        );
        let shown: Vec<Line> = rows
            .into_iter()
            .take(usize::from(inner.height))
            .map(styled_row)
            .collect();
        frame.render_widget(Paragraph::new(shown).block(block), payload);
        self.draw_stream(frame, stream);
        let status = self.status_line();
        let [keys, status_area] = Layout::horizontal([
            Constraint::Min(0),
            Constraint::Length(u16::try_from(status.width()).unwrap_or(u16::MAX)),
        ])
        .areas(footer);
        frame.render_widget(Paragraph::new(self.keys_line()), keys);
        frame.render_widget(Paragraph::new(status), status_area);
        if let Mode::Picking(picker) = &self.mode {
            picker.draw(frame, &self.conversations);
        }
        if let Some(list) = &self.word_list {
            list.draw(frame, &self.keywords);
        }
        if let Some(detail) = &self.detail {
            let [area, _] =
                Layout::vertical([Constraint::Min(0), Constraint::Length(FOOTER_HEIGHT)])
                    .areas(frame.area());
            detail.draw(frame, area, self.current(), self.link_type, &self.clock);
        }
    }

    // The list and the stream share the rows the other boxes leave; the focused one
    // gets more.
    fn list_height(&self, screen: u16) -> u16 {
        let fixed = FILTER_HEIGHT + PAYLOAD_HEIGHT + FOOTER_HEIGHT;
        let spare = screen.saturating_sub(fixed + 2 * MIN_BOX_HEIGHT);
        MIN_BOX_HEIGHT
            + if self.list.focused {
                spare
            } else {
                spare.saturating_sub(STREAM_FIRST_ROWS) / 2
            }
    }

    // The start of the current packet's payload, as much as could fit in `area`.
    fn payload_text(&self, area: Rect) -> String {
        let Some(entry) = self.current() else {
            return String::new();
        };
        let Ok(packet) = super::parse(self.link_type, &entry.frame) else {
            return String::new();
        };
        // One character takes at most four bytes.
        let most = usize::from(area.width) * usize::from(area.height) * 4;
        printable(&packet.payload[..packet.payload.len().min(most)])
    }

    fn draw_filter(&self, frame: &mut Frame, area: Rect) {
        if let Some(prompt) = &self.prompt {
            let block = panel("filter").border_style(theme::FOCUS);
            let inner = block.inner(area);
            let (lines, column) = prompt.lines(usize::from(inner.width));
            frame.render_widget(Paragraph::new(lines).block(block), area);
            if let Ok(column) = u16::try_from(column)
                && column < inner.width
                && inner.height > 0
            {
                frame.set_cursor_position((inner.x + column, inner.y));
            }
            return;
        }
        let filter = Paragraph::new(self.filter_lines()).block(panel("filter"));
        if area.width < MIN_WIDTH_FOR_KEYWORDS {
            frame.render_widget(filter, area);
            return;
        }
        let words: Vec<&str> = self.keywords.iter().collect();
        let most = usize::from(area.width) * KEYWORDS_MAX_PERCENT / 100;
        let width = (list_width(&words) + PANEL_CHROME).clamp(KEYWORDS_MIN_WIDTH, most);
        let [left, right] = Layout::horizontal([
            Constraint::Min(0),
            Constraint::Length(u16::try_from(width).unwrap_or(u16::MAX)),
        ])
        .areas(area);
        frame.render_widget(filter, left);

        let room = width.saturating_sub(PANEL_CHROME);
        let first = fitting(&words, room);
        let rest = &words[first..];
        let second = if rest.is_empty() {
            vec![Span::styled(LIST_HINT, theme::MUTED)]
        } else {
            fitted(rest, room, theme::FOUND)
        };
        let lines = vec![
            Line::from(spaced(&words[..first], theme::FOUND)),
            Line::from(second),
        ];
        let title = format!("keywords ({})", words.len());
        frame.render_widget(Paragraph::new(lines).block(panel(&title)), right);
    }

    fn keys_line(&self) -> Line<'static> {
        let mut spans = vec![Span::raw(" ")];
        let keys: &[(&str, &str)] = match self.mode {
            _ if self.prompt.is_some() => &PROMPT_KEYS,
            _ if self.detail.is_some() => &DETAIL_KEYS,
            _ if self.word_list.is_some() => &WORD_LIST_KEYS,
            Mode::Picking(_) => &PICKER_KEYS,
            _ if self.list.focused => &LIST_KEYS,
            _ => &KEYS,
        };
        for (key, label) in keys {
            spans.push(Span::styled(format!(" {key} "), theme::KEY));
            spans.push(Span::styled(format!(" {label}  "), theme::HINT));
        }
        Line::from(spans)
    }

    fn status_line(&self) -> Line<'static> {
        let count = match (self.seen, &self.display_filter) {
            (seen, Some(_)) => format!("{} of {seen} packets", self.matched),
            (1, None) => "1 packet".to_string(),
            (seen, None) => format!("{seen} packets"),
        };
        let (state, style) = if self.ended {
            ("ended", theme::ENDED)
        } else if self.paused {
            ("paused", theme::PAUSED)
        } else {
            ("capturing", theme::CAPTURING)
        };
        Line::from(vec![
            Span::styled(format!("{count} | "), theme::HINT),
            Span::styled(state, style),
            Span::raw(" "),
        ])
    }

    fn filter_lines(&self) -> Vec<Line<'static>> {
        let mut spans = vec![Span::styled("capture ", theme::HINT)];
        spans.push(match &self.capture_filter {
            Some(expr) => Span::styled(expr.clone(), theme::FILTER),
            None => Span::styled("all packets", theme::MUTED),
        });
        spans.push(Span::styled("  │  ", theme::BORDER));
        spans.push(Span::styled("display ", theme::HINT));
        spans.push(match &self.display_filter {
            Some(filter) => Span::styled(one_line(filter.text()), theme::FILTER),
            None => Span::styled("none", theme::MUTED),
        });
        vec![Line::from(spans), Line::from(self.follow_spans())]
    }

    fn follow_spans(&self) -> Vec<Span<'static>> {
        let Mode::Following(following) = &self.mode else {
            return vec![Span::styled(
                "follow none (f picks a conversation)",
                theme::MUTED,
            )];
        };
        match following.target {
            Target::Connection {
                key,
                client,
                server,
            } => vec![
                Span::styled("following ", theme::FOLLOW),
                Span::raw(format!("{} ", key.protocol_name())),
                Span::styled(client.to_string(), theme::CLIENT),
                Span::styled(" <> ", theme::MUTED),
                Span::styled(server.to_string(), theme::SERVER),
            ],
            Target::Server {
                protocol,
                client,
                server,
            } => vec![
                Span::styled("following server ", theme::FOLLOW),
                Span::raw(format!("{} ", protocol_name(protocol))),
                Span::styled(client.to_string(), theme::CLIENT),
                Span::styled(" > ", theme::MUTED),
                Span::styled(server.to_string(), theme::SERVER),
            ],
        }
    }

    fn draw_stream(&self, frame: &mut Frame, area: Rect) {
        let mut block = match self.mode {
            Mode::Following(_) => panel("stream").border_style(theme::FOLLOW),
            _ => panel("stream"),
        };
        if self.scroll_top.is_some() {
            block =
                block.title(Line::styled(" scrolled · End = live ", theme::FOLLOW).right_aligned());
        }
        let inner = block.inner(area);
        let height = usize::from(inner.height);
        let rows = wrap_tagged(
            &marked(&self.shown_stream().parts(), &self.keywords),
            usize::from(inner.width),
        );
        let max_top = rows.len().saturating_sub(height);
        self.page.set(height.max(1));
        self.max_top.set(max_top);
        // No scroll position means live: pin the newest rows to the bottom.
        let start = self.scroll_top.map_or(max_top, |top| top.min(max_top));
        let lines: Vec<Line> = rows
            .into_iter()
            .skip(start)
            .take(height)
            .map(styled_row)
            .collect();
        frame.render_widget(Paragraph::new(lines).block(block), area);
    }

    fn shown_stream(&self) -> &Stream {
        match &self.mode {
            Mode::Following(following) => &following.stream,
            _ => &self.live,
        }
    }

    fn scroll_up(&mut self, rows: usize) {
        let max_top = self.max_top.get();
        if max_top == 0 {
            return;
        }
        let top = self.scroll_top.unwrap_or(max_top).min(max_top);
        self.scroll_top = Some(top.saturating_sub(rows));
    }

    fn scroll_down(&mut self, rows: usize) {
        let Some(top) = self.scroll_top else {
            return;
        };
        let top = top.saturating_add(rows);
        self.scroll_top = (top < self.max_top.get()).then_some(top);
    }

    fn clear_stream(&mut self) {
        self.scroll_top = None;
        match &mut self.mode {
            Mode::Following(following) => following.stream.clear(),
            _ => self.live.clear(),
        }
    }

    fn toggle_follow(&mut self) {
        self.scroll_top = None;
        self.mode = match self.mode {
            Mode::Following(_) => Mode::Live,
            _ => {
                let key = self.current().and_then(|entry| entry.key);
                Mode::Picking(Picker::open(&self.conversations, key))
            }
        };
        self.relist();
    }

    fn follow_selected(&mut self, target: fn(Key, &Conversation) -> Target) {
        let Mode::Picking(picker) = &self.mode else {
            return;
        };
        let Some(key) = picker.selected() else {
            return;
        };
        let Some(conversation) = self.conversations.get(&key) else {
            return;
        };
        let target = target(key, conversation);
        // Copy the history now so eviction from the table can't change what is followed.
        let mut stream = Stream::default();
        for conversation in self.conversations.matching(&target) {
            for (side, text) in conversation.stream().parts() {
                stream.push(side, text.to_string());
            }
        }
        self.mode = Mode::Following(Following { target, stream });
        self.scroll_top = None;
        self.list.focused = false;
        self.list.go_live();
        self.relist();
    }
}

fn side_style(side: Option<Side>) -> Style {
    match side {
        Some(Side::Client) => theme::CLIENT,
        Some(Side::Server) => theme::SERVER,
        None => Style::new(),
    }
}

type Tag = (Option<Side>, Mark);

fn marked<'a>(parts: &[(Option<Side>, &'a str)], keywords: &Keywords) -> Vec<(Tag, &'a str)> {
    let mut out = Vec::new();
    let mut previous: Option<(Option<Side>, &str)> = None;
    for &(side, text) in parts {
        // Start the other side's text on a fresh row, without changing the stored stream.
        if let Some((last_side, last_text)) = previous
            && last_side != side
            && !last_text.ends_with('\n')
        {
            out.push(((last_side, Mark::Plain), "\n"));
        }
        out.extend(
            marks(text, keywords)
                .into_iter()
                .map(|(mark, piece)| ((side, mark), piece)),
        );
        previous = Some((side, text));
    }
    out
}

fn styled_row(row: Vec<(Tag, String)>) -> Line<'static> {
    let spans: Vec<Span> = row
        .into_iter()
        .map(|((side, mark), text)| Span::styled(text, mark_style(side, mark)))
        .collect();
    Line::from(spans)
}

fn mark_style(side: Option<Side>, mark: Mark) -> Style {
    match mark {
        Mark::Plain => side_style(side),
        Mark::Method | Mark::Header | Mark::Key => side_style(side).add_modifier(theme::KEYWORD),
        Mark::Secret => theme::SECRET,
        Mark::Found => theme::FOUND,
    }
}

fn list_width(words: &[&str]) -> usize {
    words
        .iter()
        .map(|word| word.len() + WORD_GAP)
        .sum::<usize>()
        .saturating_sub(WORD_GAP)
}

// How many words, from the first, fit in `room` columns.
fn fitting(words: &[&str], room: usize) -> usize {
    let mut used = 0;
    for (index, word) in words.iter().enumerate() {
        let gap = if index == 0 { 0 } else { WORD_GAP };
        if used + gap + word.len() > room {
            return index;
        }
        used += gap + word.len();
    }
    words.len()
}

fn spaced(words: &[&str], style: Style) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (index, word) in words.iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw(" ".repeat(WORD_GAP)));
        }
        spans.push(Span::styled((*word).to_string(), style));
    }
    spans
}

// The words that fit in `room` columns, then "+N more · w" for the rest.
fn fitted(words: &[&str], room: usize, style: Style) -> Vec<Span<'static>> {
    if list_width(words) <= room {
        return spaced(words, style);
    }
    let mut shown = fitting(words, room);
    while shown > 0
        && list_width(&words[..shown]) + WORD_GAP + more_label(words.len() - shown).chars().count()
            > room
    {
        shown -= 1;
    }
    let mut spans = spaced(&words[..shown], style);
    let gap = if shown == 0 { "" } else { "  " };
    let label = more_label(words.len() - shown);
    spans.push(Span::styled(format!("{gap}{label}"), theme::MUTED));
    spans
}

fn more_label(count: usize) -> String {
    format!("+{count} more · w")
}

// Filter text is user input; sanitize it like payloads and keep it to one row.
fn one_line(expr: &str) -> String {
    printable(expr.as_bytes()).replace('\n', " ")
}

/// Runs the live view until the user quits.
///
/// `capture_filter` is shown in the filter bar, only packets matching
/// `display_filter` are shown, and `keywords` are highlighted. The terminal is restored even if drawing fails.
///
/// # Errors
///
/// [`YeyoError::Output`] if the terminal can't be set up, drawn or read.
pub fn show_tui(
    feed: &Feed,
    link_type: LinkType,
    capture_filter: Option<&str>,
    display_filter: Option<Filter>,
    keywords: Keywords,
) -> Result<(), YeyoError> {
    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(e) => {
            ratatui::restore();
            return Err(output(e));
        }
    };
    let view = View::new(link_type)
        .with_capture_filter(capture_filter)
        .with_display_filter(display_filter)
        .with_keywords(keywords);
    let shown = run(&mut terminal, feed, view);
    // Restore the terminal even when the loop failed, then report the first error.
    let restored = ratatui::try_restore().map_err(output);
    shown?;
    restored
}

fn run(terminal: &mut DefaultTerminal, feed: &Feed, mut view: View) -> Result<(), YeyoError> {
    loop {
        let more = drain(feed, &mut view);
        terminal.draw(|frame| view.draw(frame)).map_err(output)?;
        // With packets still waiting, only check for keys.
        let mut wait = if more { Duration::ZERO } else { TICK };
        // Take every key that is ready, so typing and pasting don't wait for redraws.
        while event::poll(wait).map_err(output)? {
            if let Event::Key(key) = event::read().map_err(output)?
                && view.key(key) == Flow::Quit
            {
                return Ok(());
            }
            wait = Duration::ZERO;
        }
    }
}

/// Shows the frames that are ready, up to a cap; true if it stopped at the cap.
fn drain(feed: &Feed, view: &mut View) -> bool {
    for _ in 0..MAX_FRAMES_PER_TICK {
        match feed.try_recv() {
            Ok(frame) => view.frame(frame),
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => {
                view.end();
                return false;
            }
        }
    }
    true
}

fn output(e: io::Error) -> YeyoError {
    YeyoError::Output(e.to_string())
}
