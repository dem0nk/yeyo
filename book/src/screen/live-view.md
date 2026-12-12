# The live view

When stdout is a terminal, yeyo takes over the whole screen and shows
traffic as it arrives: the latest packet, its payload, and a running stream
of payload text, with keys to pause, clear, scroll and follow one
conversation. This chapter covers how that view is built: taking over the
terminal and giving it back, the loop that reads packets and keys, the
`View` that holds the state, and how it is drawn.

A full-screen terminal program looks like a lot of moving parts. The design
here keeps it to three: a loop that never waits for long, a `View` struct that
holds every piece of state, and a `draw` function that rebuilds the whole
screen from that state each time. If you understand why `draw` takes `&self`,
you understand the chapter.

All of it lives in `src/render/tui.rs`, with colours in `theme.rs`. It uses
**ratatui**, a crate for drawing terminal interfaces, together with
**crossterm**, which ratatui uses to talk to the terminal on Unix and
Windows alike.

## What it looks like

This is the view drawn into a 100 × 22 test terminal, after a client sent a
login form and the server replied:

```text
╭ filter ──────────────────────────────────────────────────╮╭ keywords (7) ────────────────────────╮
│ capture tcp port 80  │  display http                     ││ pass  pwd  token  secret  apikey     │
│ follow none (f picks a conversation)                     ││ api_key  auth                        │
╰──────────────────────────────────────────────────────────╯╰──────────────────────────────────────╯
╭ packet ──────────────────────────────────────────────────────────────────────────────────────────╮
│ 10.0.0.2:80 > 10.0.0.1:51000 TCP [PA] len 84                                                     │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ payload ─────────────────────────────────────────────────────────────────────────────────────────╮
│ HTTP/1.1 302 Found                                                                               │
│ Set-Cookie: sid=9f2c                                                                             │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ stream ──────────────────────────────────────────────────────────────────────────────────────────╮
│ Host: shop.test                                                                                  │
│                                                                                                  │
│ user=bob&password=hunter2                                                                        │
│ HTTP/1.1 302 Found                                                                               │
│ Set-Cookie: sid=9f2c                                                                             │
│                                                                                                  │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  q  quit   space  pause   c  clear   f  follow   w  keywords   ↑↓  scroll    2 packets | capturing
```

From top to bottom:

| Box        | Shows                                                                            |
|------------|----------------------------------------------------------------------------------|
| filter     | the capture filter (`-f`), the display filter (`-Y`), and what is being followed |
| keywords   | the words being highlighted (chapter 24); only on terminals 100 columns or wider |
| packet     | the summary line of the latest packet (chapter 22)                               |
| payload    | the latest packet's payload                                                      |
| stream     | payload text of TCP and UDP packets, oldest at the top, newest at the bottom     |
| footer     | the keys, the packet count, and whether the capture is running, paused or ended  |

A real terminal also shows colours: the client's text in one colour, the
server's in another, and keywords and secrets marked. This text copy has
lost them; chapter 24 covers them.

## Taking over the terminal

A terminal normally works line by line: what you type appears as you type
it, nothing reaches the program until you press Enter, and Ctrl+C (the
Control key with C) stops the program. A full-screen program needs the
opposite. `show_tui` sets that up, runs the view, and puts everything back:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L601-L631"><code>src/render/tui.rs</code></a></p>

```rust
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
    display_filter: Option<&Filter>,
    keywords: Keywords,
) -> Result<(), YeyoError> {
    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(e) => {
            ratatui::restore();
            return Err(output(e));
        }
    };
    let view = View::new(capture_filter)
        .with_display_filter(display_filter.map(Filter::text))
        .with_keywords(keywords);
    let shown = run(&mut terminal, feed, link_type, display_filter, view);
    // Restore the terminal even when the loop failed, then report the first error.
    let restored = ratatui::try_restore().map_err(output);
    shown?;
    restored
}
```

`ratatui::try_init` does three things, in this order:

1. **Installs a panic hook.** If any code panics while the view is up,
   ratatui's hook restores the terminal before Rust prints the panic message.
   Without it, the message would be printed into a screen still in raw mode
   and then lost when the shell redraws.
2. **Enables raw mode.** Keys reach the program one at a time, as they're
   pressed, without being shown, and Ctrl+C arrives as an ordinary key
   instead of stopping the program.
3. **Enters the alternate screen.** Terminals keep a second screen buffer
   for full-screen programs. Drawing there leaves the user's scrollback
   untouched, and leaving it brings back exactly what was on screen before
   yeyo started. `less` and `vim` work the same way.

It then returns a `DefaultTerminal`, ratatui's handle for drawing to stdout.

### Giving it back, in every case

The terminal must be restored whatever happens. A program that exits with
the terminal still in raw mode leaves the shell unusable: typing shows
nothing and Enter does nothing until the user runs `reset`. So `show_tui`
handles each way of ending:

```text
try_init fails part-way      restore() what was done ─▶ Err(Output)
  (raw mode on, but the alternate screen couldn't be entered)

run returns Ok               try_restore ─▶ shown? is Ok ─▶ return restored
run returns Err (draw/read)  try_restore ─▶ shown? returns the draw error
code panics inside run       panic hook ─▶ restore() ─▶ panic message
```

The order of the last three lines in the function matters. `run`'s result
goes into `shown` **without** `?`, so a draw error doesn't return before the
terminal is restored. `try_restore` then runs unconditionally. Only after
that does `shown?` return the loop's error, if there was one. If the loop
succeeded and only restoring failed, `restored` is returned. If both
failed, the loop's error wins, because it happened first and probably
caused the second.

`try_init` failing after partly succeeding is why the `Err` arm calls
`restore()` (the version that prints its own error and returns nothing):
raw mode may already be on even though the function failed.

`output` turns any `io::Error` into yeyo's error:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L686-L688"><code>src/render/tui.rs</code></a></p>

```rust
fn output(e: io::Error) -> YeyoError {
    YeyoError::Output(e.to_string())
}
```

## The loop

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L27-L29"><code>src/render/tui.rs</code></a></p>

```rust
const TICK: Duration = Duration::from_millis(100);
// Caps work between redraws so a flood can't freeze the screen or key handling.
const MAX_FRAMES_PER_TICK: usize = 10_000;
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L633-L684"><code>src/render/tui.rs</code></a></p>

```rust
fn run(
    terminal: &mut DefaultTerminal,
    feed: &Feed,
    link_type: LinkType,
    filter: Option<&Filter>,
    mut view: View,
) -> Result<(), YeyoError> {
    let mut dissector = Dissector::new();
    loop {
        drain(feed, link_type, filter, &mut dissector, &mut view);
        terminal.draw(|frame| view.draw(frame)).map_err(output)?;
        if event::poll(TICK).map_err(output)?
            && let Event::Key(key) = event::read().map_err(output)?
            && view.key(key) == Flow::Quit
        {
            return Ok(());
        }
    }
}

fn drain(
    feed: &Feed,
    link_type: LinkType,
    filter: Option<&Filter>,
    dissector: &mut Dissector,
    view: &mut View,
) {
    for _ in 0..MAX_FRAMES_PER_TICK {
        match feed.try_recv() {
            Ok(frame) => {
                let parsed = super::parse(link_type, &frame);
                // Every packet goes through the dissector, shown or not, so hellos
                // split across segments are joined.
                let app = parsed
                    .as_ref()
                    .ok()
                    .and_then(|packet| dissector.dissect(packet));
                match (parsed, filter) {
                    (Ok(packet), Some(filter)) if !filter.matches_app(&packet, app.as_ref()) => {}
                    (Ok(packet), _) => view.packet(frame.len, &packet, app.as_ref()),
                    (Err(_), Some(_)) => {}
                    (Err(e), None) => view.bad(frame.len, &e),
                }
            }
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                view.end();
                return;
            }
        }
    }
}
```

Start with the problem the loop solves. The program has two sources of
input: packets from the capture thread, and keys from the user. Neither may
block the other. A loop that waited for the
next packet would ignore `q` on a quiet network; a loop that waited for the
next key would never show new packets. So each pass does three steps and
none of them waits for long:

```text
          ┌──────────────────────────────────────────────────────────┐
          ▼                                                          │
 1. drain   take every frame that's ready, up to 10,000 (never waits)│
          │                                                          │
 2. draw    redraw the whole view from its state                     │
          │                                                          │
 3. poll    wait up to 100 ms for an input event                     │
          │   none in time ──────────────────────────────────────────┤
          │   an event: read it; a key? hand it to view.key()        │
          │      Flow::Continue ─────────────────────────────────────┘
          │      Flow::Quit
          ▼
       return Ok(())
```

**Step 1, `drain`**, uses `Feed::try_recv` (chapter 5), which returns at
once. It takes frames until the channel is empty (`Empty`) or the capture
has ended (`Disconnected`). The four-way `match` is the same as in
`print_lines` (chapter 21), with `view.packet` and `view.bad` in place of
writing lines. On `Disconnected`, `view.end()` sets a flag so the footer
shows `ended`. The loop keeps running so the user can still scroll and read
before pressing `q`; `try_recv` keeps returning `Disconnected`, which costs
nothing.

Before the `match`, every packet that parsed goes through `dissector`, the
one `Dissector` (chapter 17) that `run` creates and keeps for the whole
capture. It must see every packet, shown or not, because a ClientHello split
across segments is only recognised on the packet that completes it. What it
finds, `app`, goes to the filter through `matches_app` and to `view.packet`,
which adds a DNS or TLS name to the packet line.

**Why at most 10,000 frames.** The channel holds at most 4096 frames, but
the capture thread refills it while `drain` empties it. On a busy network,
an uncapped `drain` could keep finding frames and never return, and the
screen would freeze with the keyboard ignored. The cap guarantees a redraw
and a key check at least every 10,000 frames. Frames left in the channel
wait for the next pass.

**Step 2, `draw`.** `terminal.draw` takes a closure that receives a `Frame`,
ratatui's drawing surface for one screen update. The view draws everything,
every time. ratatui keeps the previous screen in memory, compares it with the
new one cell by cell, and sends the terminal only the cells that changed. So
"redraw everything" costs little on the wire, and the drawing code never has
to work out what changed.

**Step 3, `poll`.** `event::poll(TICK)` waits up to 100 ms for any input
event and returns `true` if one is ready. The `if` uses a **let chain**
(chapter 7): the three conditions joined with `&&` run in order, and each
runs only if the one before succeeded:

1. an event is ready;
2. it's a key event (`let Event::Key(key) = …`), not a mouse event or a
   window resize;
3. the view says to quit.

A resize event fails the second condition. Nothing needs to happen, because
the next pass redraws at the new size: `frame.area()` always returns the
current size.

The 100 ms tick sets the redraw rate on an idle network: ten times a second,
fast enough that new packets look instant and slow enough to cost almost
nothing. When the user holds down a key, `poll` returns early and the loop
runs faster, so scrolling stays responsive.

`?` appears on every terminal call. A terminal that can't be drawn to or
read from (the window was closed, say) is a real error, and `show_tui`
restores what it can and returns it.

## The state: `View`

The view keeps everything it shows in one struct:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L59-L102"><code>src/render/tui.rs</code></a></p>

```rust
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

/// State of the live view: latest packet, streams, conversations and scrolling.
#[derive(Debug, Default)]
pub struct View {
    capture_filter: Option<String>,
    display_filter: Option<String>,
    keywords: Keywords,
    latest: Option<Line<'static>>,
    latest_key: Option<Key>,
    payload: String,
    live: Stream,
    conversations: Conversations,
    mode: Mode,
    word_list: Option<WordList>,
    scroll_top: Option<usize>,
    // Set while drawing, which only borrows the view, and read by the scroll keys.
    page: Cell<usize>,
    max_top: Cell<usize>,
    packets: u64,
    ended: bool,
    paused: bool,
}
```

| Field                       | Holds                                                              |
|-----------------------------|--------------------------------------------------------------------|
| `capture_filter`, `display_filter` | the filter texts for the filter bar                         |
| `keywords`                  | the words to highlight (chapter 24)                                |
| `latest`                    | the latest packet's summary, already styled                        |
| `latest_key`                | which conversation the latest packet belongs to, if any            |
| `payload`                   | the latest packet's payload, made printable                        |
| `live`                      | the stream box's text while not following                          |
| `conversations`             | every recent TCP and UDP conversation (chapter 25)                 |
| `mode`                      | live, choosing a conversation, or following one                    |
| `word_list`                 | the keyword list pop-up, when open                                 |
| `scroll_top`                | `None` when the stream box shows the newest text, else the first row shown |
| `page`, `max_top`           | numbers the last draw worked out, for the scroll keys              |
| `packets`, `ended`, `paused`| the footer's count and state                                       |

### One enum for the mode

The view is in exactly one of three modes, and `Mode` says which:

```text
         f                     enter / s
 Live ───────▶ Picking(Picker) ──────────▶ Following(Following)
  ▲              │                              │
  │   esc / f    │                              │
  ◀──────────────┘                              │
  ◀─────────────────────────────────────────────┘
                         f
```

Each variant carries the data that exists only in that mode. The picker's
list of conversations exists only while picking; the followed target and its
stream exist only while following. Writing it as three separate fields
(`picker: Option<Picker>`, `following: Option<Following>`, …) would allow
states that make no sense, such as picking and following at once, and every
method would have to check for them. With an enum, those states can't be
written down. Chapter 25 covers picking and following.

`#[derive(Default)]` on an enum needs to know which variant is the default;
`#[default]` on `Live` says so. That is what lets `View` derive `Default`:
every field has a default (`None`, `0`, `false`, empty, `Live`), and
`View::default()` is a view with nothing in it yet.

`Flow` is the key handler's answer to the loop: continue or quit. It's a
two-variant enum instead of a `bool`, so `view.key(key) == Flow::Quit` reads
as what it means, where `== true` would not say whether `true` meant "quit"
or "keep going".

### Building a view

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L104-L123"><code>src/render/tui.rs</code></a></p>

```rust
impl View {
    /// A view that shows this capture filter in the filter bar.
    pub fn new(capture_filter: Option<&str>) -> Self {
        Self {
            capture_filter: capture_filter.map(one_line),
            ..Self::default()
        }
    }

    /// Also shows this display filter in the filter bar.
    pub fn with_display_filter(mut self, expr: Option<&str>) -> Self {
        self.display_filter = expr.map(one_line);
        self
    }

    /// Also highlights these keywords and shows them beside the filter bar.
    pub fn with_keywords(mut self, keywords: Keywords) -> Self {
        self.keywords = keywords;
        self
    }
```

`..Self::default()` is **struct update syntax**: set the fields listed, and
take every other field from `Self::default()`.

The two `with_` methods are **builder methods**. Each takes `self` by value,
changes one field, and returns it, so calls chain:
`View::new(…).with_display_filter(…).with_keywords(…)`, as `show_tui` does.
A test that needs none of them writes `View::default()`. The alternative, one
constructor with every option as a parameter, would make each test spell out
options it doesn't care about.

Both filter texts go through `one_line`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L596-L599"><code>src/render/tui.rs</code></a></p>

```rust
// Filter text is user input; sanitize it like payloads and keep it to one row.
fn one_line(expr: &str) -> String {
    printable(expr.as_bytes()).replace('\n', " ")
}
```

The filter texts come from the command line, and a script could pass
anything there, including escape sequences or line breaks. `printable`
(chapter 22) hides the control characters; `replace` turns line breaks into
spaces so a filter can't push the filter bar's second row off the box.

### Packets into state

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L125-L187"><code>src/render/tui.rs</code></a></p>

```rust
    /// Shows a packet and records it into its conversation; ignored while paused.
    ///
    /// `app` is what was dissected from the packet; a DNS or TLS name is added to
    /// its summary line.
    pub fn packet(&mut self, len: u32, packet: &Packet<'_>, app: Option<&App<'_>>) {
        self.packets += 1;
        if self.paused {
            return;
        }
        let payload = printable(packet.payload);
        let recorded = self.conversations.record(packet, len, &payload);
        let key = recorded.map(|(key, _)| key);
        // Only TCP/UDP belong in the stream; ping or ARP bytes would bury the conversation text.
        if let Some((_, side)) = recorded {
            self.live.push(Some(side), payload.clone());
        }
        if let Mode::Following(following) = &mut self.mode {
            let (Some(key), Some(endpoints)) = (key, packet.endpoints()) else {
                return;
            };
            if !following.target.matches(&key) {
                return;
            }
            let side = following.target.side(&endpoints);
            following.stream.push(Some(side), payload.clone());
        }
        let style = match packet.transport {
            Some(Transport::Tcp(_)) => theme::TCP,
            Some(Transport::Udp(_)) => theme::UDP,
            _ if packet.arp().is_some() => theme::ARP,
            _ => theme::OTHER,
        };
        self.latest = Some(Line::from(vec![
            Span::styled(summary(packet, app), style),
            Span::styled(format!(" len {len}"), theme::MUTED),
        ]));
        self.latest_key = key;
        self.payload = payload;
    }

    /// Shows a frame that couldn't be parsed; ignored while paused or following.
    pub fn bad(&mut self, len: u32, err: &YeyoError) {
        self.packets += 1;
        if self.paused || matches!(self.mode, Mode::Following(_)) {
            return;
        }
        self.latest = Some(Line::from(vec![
            Span::styled(format!("bad packet: {err}"), theme::BAD),
            Span::styled(format!(", len {len}"), theme::MUTED),
        ]));
        self.latest_key = None;
        self.payload.clear();
    }

    /// Text of the stream box as shown now: live or followed.
    pub fn stream(&self) -> String {
        self.shown_stream().text()
    }

    /// Marks the capture as ended.
    pub fn end(&mut self) {
        self.ended = true;
    }
```

`packet` takes a packet that already passed the display filter and updates
the state in this order:

```text
packets += 1                         always, even when paused
paused? ──yes──▶ stop                the screen stays as it was
payload = printable(packet.payload)  made safe once, used three times
conversations.record(…)              TCP/UDP only; gives (Key, Side) or None
live stream ◀── payload              only if it was recorded
following?
   not this conversation ──▶ stop    the packet/payload boxes keep showing
                                     the followed conversation
   this one ──▶ followed stream ◀── payload
latest, latest_key, payload ◀── this packet
```

- **Pause** freezes what's on screen, but the count keeps going, so the
  footer shows that traffic is still arriving. Paused packets aren't
  recorded anywhere: pausing means "stop changing the screen", and
  recording them into the stream would change it when the user resumed.
- **Only TCP and UDP reach the stream.** `record` returns `None` for any
  packet without ports (ICMP, ARP, …). A `ping` running in the background
  would otherwise fill the stream with its payload bytes between the lines
  of an HTTP conversation. Those packets still show in the packet and
  payload boxes.
- **While following**, packets of other conversations don't replace the
  latest packet either, so all four boxes stay on the followed conversation.
  The `let … else` (chapter 8) leaves early if the packet has no ports.
- **The packet line's colour** shows the protocol: one colour each for TCP,
  UDP and ARP, and a fourth for the rest. The guard
  `_ if packet.arp().is_some()` is needed because ARP isn't a `Transport`:
  it's stored as the network layer, `Network::Arp` (chapter 13).
- **The packet line's text** is `summary(packet, app)` (chapter 22), the same
  summary the plain lines print, so a DNS or TLS name appears in both.

`Line` and `Span` are ratatui's styled text: a `Span` is a piece of text with
one `Style`, and a `Line` is a row made of spans. `Line<'static>` owns its
text, so the line can be stored in the view after the packet's bytes are
gone.

`bad` shows a frame that couldn't be parsed in red, unless the view is
paused or following. A bad frame has no ports, so it can't belong to the
followed conversation.

## Keys

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L189-L240"><code>src/render/tui.rs</code></a></p>

```rust
    /// Handles a key press.
    pub fn key(&mut self, key: KeyEvent) -> Flow {
        // Some terminals also report key releases and repeats.
        if key.kind != KeyEventKind::Press {
            return Flow::Continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Flow::Quit;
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
            KeyCode::Char('q') | KeyCode::Esc => return Flow::Quit,
            KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('w') => self.word_list = Some(WordList::default()),
            KeyCode::Char('c') => self.clear_stream(),
            KeyCode::Char('f') => self.toggle_follow(),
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
```

A `KeyEvent` from crossterm has a `code` (which key), `modifiers` (Shift,
Ctrl, Alt) and a `kind` (press, repeat, release). The handler checks, in
order:

| Step | Check                     | Why it comes here                                                     |
|------|---------------------------|-----------------------------------------------------------------------|
| 1    | not a press               | Windows consoles, and terminals with enhanced keyboard reporting, send a release for every key; acting on both would toggle pause twice per press |
| 2    | Ctrl+C                    | raw mode turned it into a key; it must quit from anywhere, as users expect |
| 3    | the keyword list is open  | it's drawn on top, so it gets the keys first                           |
| 4    | the picker is open        | the same, for the conversation list                                    |
| 5    | the main view             | everything else                                                       |

Each pop-up handles its own keys and returns, so a key never reaches two
handlers. In the picker, ↑ moves the selection and must not also scroll the
stream behind it. `q` quits from everywhere; Esc closes a pop-up when one is
open and quits otherwise.

Every movement key has a second key from the `vim` and `less` tradition: `k`
and `j` for up and down, `g` and `G` for the first and last line. PgUp and
PgDn (Page Up and Page Down) move by one screen.

`if let Some(list) = &mut self.word_list` borrows the list mutably to move
its selection. One arm sets `self.word_list = None`, which assigns to the
field `list` borrows from. The compiler accepts it because `list` is not used
again after that point in that arm: a borrow lasts until its last use, not
to the end of the block.

## Drawing

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L242-L286"><code>src/render/tui.rs</code></a></p>

```rust
    /// Draws the whole view into `frame`.
    pub fn draw(&self, frame: &mut Frame) {
        let [filter, packet, payload, stream, footer] = Layout::vertical([
            Constraint::Length(4),
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .areas(frame.area());

        self.draw_filter(frame, filter);
        let latest = match &self.latest {
            Some(line) => line.clone(),
            None => Line::styled("waiting for packets...", theme::MUTED),
        };
        frame.render_widget(Paragraph::new(latest).block(panel("packet")), packet);
        let block = panel("payload");
        let inner = block.inner(payload);
        let rows = wrap_tagged(
            &marked(&[(None, &self.payload)], &self.keywords),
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
    }
```

### Drawing is a function of the state

`draw` takes `&self`, not `&mut self`. It reads the state and produces the
screen. Nothing on the screen exists anywhere except in `View`'s fields, and
each call draws all of it again. ratatui calls this **immediate-mode**
rendering. Two consequences make the view much easier to get right:

- **No stale screen.** There's no code path that updates the state and
  forgets to update the screen, because the screen is rebuilt from the state
  on every pass.
- **Testable without a terminal.** A test can create a `View`, feed it
  packets and keys, and draw it into ratatui's `TestBackend`, an in-memory
  terminal, then read back the characters and colours (see Tests below).

### Layout

`Layout::vertical` splits an area into rows from a list of **constraints**,
and `.areas(…)` returns them as an array, which the `let [filter, packet,
…] =` pattern unpacks. The array's length is part of its type, so a pattern
with the wrong number of names doesn't compile.

```text
Constraint::Length(4)  filter     2 rows of text + 2 border rows
Constraint::Length(3)  packet     1 row  + borders
Constraint::Length(5)  payload    3 rows + borders
Constraint::Min(3)     stream     everything left, at least 3 rows
Constraint::Length(1)  footer     1 row, no border
```

On a 22-row terminal the stream gets 22 − 4 − 3 − 5 − 1 = 9 rows, 7 of them
inside its border. On a terminal smaller than the constraints, ratatui
shrinks the areas, possibly to nothing, rather than failing; a test below
draws into a 1 × 1 terminal to check that nothing panics.

The footer is split again, horizontally. The status text ("2 packets |
capturing") gets exactly its own width, measured with `status.width()`, and
the keys take the rest (`Min(0)`). On a narrow terminal the keys are cut
off before the status is. `u16::try_from(…).unwrap_or(u16::MAX)` converts the
`usize` width to ratatui's `u16` without an `as` cast that could wrap; no
status line is 65,536 columns wide, but the conversion costs nothing to get
right.

Each box is a `Paragraph` (rows of text) inside a `Block` (the border and
title). `block.inner(area)` gives the area left inside the border, which is
how wide the text can be: the payload is wrapped to `inner.width` with
`wrap_tagged` (chapter 22) and cut to `inner.height` rows. The payload box
only has room for the start of a payload; the stream box is where long
payloads are read.

The pop-ups are drawn last, so they appear on top.

### Theme

Every colour is a named constant in `theme.rs`. Some of them:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/theme.rs#L17-L30"><code>src/render/theme.rs</code></a></p>

```rust
pub(super) const TCP: Style = Style::new().fg(Color::LightCyan);
pub(super) const UDP: Style = Style::new().fg(Color::LightGreen);
pub(super) const ARP: Style = Style::new().fg(Color::LightYellow);
pub(super) const OTHER: Style = Style::new().fg(Color::LightMagenta);
pub(super) const BAD: Style = Style::new().fg(Color::Red).add_modifier(Modifier::BOLD);

pub(super) const SELECTED: Style = Style::new()
    .fg(Color::Black)
    .bg(Color::Cyan)
    .add_modifier(Modifier::BOLD);

// Muted 256-colour tones, easy on the eyes over long reads.
pub(super) const CLIENT: Style = Style::new().fg(Color::Indexed(180));
pub(super) const SERVER: Style = Style::new().fg(Color::Indexed(110));
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/theme.rs#L45-L51"><code>src/render/theme.rs</code></a></p>

```rust
pub(super) fn panel(title: &str) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(BORDER)
        .padding(Padding::horizontal(1))
        .title(Span::styled(format!(" {title} "), TITLE))
}
```

A `Style` sets a foreground colour (`fg`, the text), a background colour
(`bg`) and modifiers such as bold. These can be `const` because ratatui's
`Style::new`, `fg`, `bg` and `add_modifier` are `const fn`s: functions the
compiler can run at compile time. Each style is then a fixed value built
into the program, not computed on every draw.

`Color::LightCyan` and the like are the 16 basic terminal colours, which
each user's terminal theme can redefine. `Color::Indexed(180)` picks from the
256-colour palette most terminals support; the client and server colours use
it because they cover most of the stream box and the basic colours are too
bright for long reading.

`panel` gives every box the same look: rounded corners, a grey border, the
title in bold cyan with a space each side, and one column of padding inside.
Changing it changes every box.

### The filter bar and the keywords box

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L288-L318"><code>src/render/tui.rs</code></a></p>

```rust
    fn draw_filter(&self, frame: &mut Frame, area: Rect) {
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
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L44-L51"><code>src/render/tui.rs</code></a></p>

```rust
// Below this width the filter bar keeps the whole row.
const MIN_WIDTH_FOR_KEYWORDS: u16 = 100;
const KEYWORDS_MIN_WIDTH: usize = 30;
const KEYWORDS_MAX_PERCENT: usize = 40;
// Two borders plus one column of padding on each side.
const PANEL_CHROME: usize = 4;
const LIST_HINT: &str = "w lists all";
const WORD_GAP: usize = 2;
```

The keywords box sits beside the filter bar on terminals at least 100
columns wide. Below that, the filter text needs the room. Its width is the
width the words need, kept between 30 columns and 40% of the row
(`clamp(min, max)`). It shows two rows of keywords; with too many to fit,
the second row ends in "+N more · w", pointing at the `w` key that opens
the full list.

The helpers that measure and fit the words:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L541-L594"><code>src/render/tui.rs</code></a></p>

```rust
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
```

`word.len()` counts bytes, and here that equals columns: chapter 24 shows
that keywords may only contain printable ASCII (American Standard Code for
Information Interchange) characters, each one byte and one column wide. The
"+N more" label contains `·`, which is two bytes, so it is measured with
`chars().count()`.

Trace for the screen at the top of this chapter: 100 columns, the seven
built-in keywords.

```text
words           pass pwd token secret apikey api_key auth   (lengths 4 3 5 6 6 7 4)
list_width      35 letters + 6 gaps × 2                      = 47
width           (47 + 4).clamp(30, 100 × 40 / 100 = 40)      = 40
room            40 − 4                                       = 36

fitting(words, 36), row 1:
  pass       0 + 0 + 4  =  4
  pwd        4 + 2 + 3  =  9
  token      9 + 2 + 5  = 16
  secret    16 + 2 + 6  = 24
  apikey    24 + 2 + 6  = 32
  api_key   32 + 2 + 7  = 41 > 36  ─▶ first = 5

row 2: rest = [api_key, auth], list_width = 13 ≤ 36 ─▶ spaced, no "+N more"
```

That's the screen: five words on the first row, two on the second.

`fitted` handles the case where the rest doesn't fit. It first fits as many
words as possible, then gives words back one at a time until the label fits
after them too. With 1000 keywords and 36 columns, the row might end up
`k5  k6  k7  k8  +992 more · w`.

### The footer

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L320-L351"><code>src/render/tui.rs</code></a></p>

```rust
    fn keys_line(&self) -> Line<'static> {
        let mut spans = vec![Span::raw(" ")];
        let keys: &[(&str, &str)] = match self.mode {
            _ if self.word_list.is_some() => &WORD_LIST_KEYS,
            Mode::Picking(_) => &PICKER_KEYS,
            _ => &KEYS,
        };
        for (key, label) in keys {
            spans.push(Span::styled(format!(" {key} "), theme::KEY));
            spans.push(Span::styled(format!(" {label}  "), theme::HINT));
        }
        Line::from(spans)
    }

    fn status_line(&self) -> Line<'static> {
        let count = match self.packets {
            1 => "1 packet".to_string(),
            n => format!("{n} packets"),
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
```

The footer always lists the keys that work *now*: the main keys, the
picker's, or the keyword list's. The key lists are constants at the top of
the file, such as `KEYS`, so the footer and the handler sit near each other
in one file. `match self.mode` with a first arm `_ if self.word_list.is_some()`
checks the pop-up before the mode, the same order `key` uses.

The status counts packets with the right grammar ("1 packet", "2 packets")
and shows the state, with `ended` winning over `paused`: once the capture has
ended, whether the view is paused no longer matters.

## Scrolling the stream

The stream box normally shows the newest text, pinned to the bottom. The
arrow keys scroll back through older text; End returns to the newest. The
whole design rests on one small idea, which is worth spotting before the
code: "live" isn't a row number, it's the *absence* of one.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/tui.rs#L401-L452"><code>src/render/tui.rs</code></a></p>

```rust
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
```

### The model

The stream text is wrapped into rows, and the box shows `height` of them,
starting at row `start`:

```text
rows of wrapped text            the box (height 6)
 0  line 00
 1  line 01
 …
23  line 23     ◀── start after one ↑ (scroll_top = Some(23))
24  line 24     ◀── start when live   (scroll_top = None)
 …
29  line 29         max_top = rows − height = 30 − 6 = 24
```

`scroll_top` is an `Option<usize>`:

- **`None` means live.** The box always shows the last `height` rows, so
  new text appears at the bottom as it arrives. `map_or(max_top, …)` uses
  `max_top` when there's no position.
- **`Some(top)` means scrolled.** The box shows rows from `top`, and stays
  there while new text arrives below. A title on the right of the border
  says `scrolled · End = live`, so the user knows newer text exists.

Storing "live" as `None`, not as a row number, is what keeps the box pinned
to the bottom as text grows. A stored row number would stay where it was
while new rows were added below it.

| Key          | Effect                                                                  |
|--------------|-------------------------------------------------------------------------|
| ↑ / k        | `scroll_up(1)`: from live, start one row above `max_top`                 |
| ↓ / j        | `scroll_down(1)`: reaching `max_top` sets `None`, back to live            |
| PgUp / PgDn  | the same by `page` rows, one boxful                                     |
| Home / g     | `scroll_up(usize::MAX)`: `saturating_sub` stops at row 0                 |
| End / G      | `scroll_top = None`                                                     |

`scroll_up` does nothing when all the text fits (`max_top == 0`): there is
nothing above to scroll to, and setting `Some(0)` would only put up a
misleading "scrolled" title. `scroll_down` does nothing while live.
`(top < max_top).then_some(top)` gives `Some(top)` while still above the
bottom and `None` once there: scrolling down to the end returns to live.

`top.min(max_top)` appears in both `draw_stream` and `scroll_up`. The stream
can **shrink** (`c` clears it) or the window can grow, which lowers
`max_top` below a stored `scroll_top`. Clamping where it's read keeps the
box full instead of showing empty rows past the end.

### `Cell`: drawing that records something

Here is the one place the "draw takes `&self`" design pinches. The scroll
keys need two numbers that only drawing knows: `max_top`, which
depends on the box's height and width after wrapping, and `page`, the box's
height. Drawing takes `&self`, so it can't assign to fields in the usual
way.

**`Cell<T>`** from `std::cell` solves this. A `Cell` holds a value that can
be replaced through a shared reference: `self.page.set(…)` works with only
`&self`. This is called **interior mutability**. Rust allows it for `Cell`
because `Cell` never hands out a reference to the value inside. `get`
returns a copy (so `T` must be `Copy` to call it), and `set` replaces the
whole value. With no reference to the inside, nothing can observe the value
changing underneath it, which is the problem the borrowing rules exist to
prevent.

`Cell` isn't safe to share between threads (it doesn't implement `Sync`),
and the compiler enforces that. That's fine here: the view lives on the main
thread.

The alternative would be `draw(&mut self)`, but drawing happens inside the
closure passed to `terminal.draw`, and keeping drawing read-only makes it
clear that drawing never changes what the view shows. The comment on the
fields says exactly what the `Cell`s are for, so the exception stays
visible.

## Tests

`tests/render/tui.rs` is the largest test file in yeyo, about 1800 lines.
It drives a `View` the way the loop does, without a terminal:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/tests/render/tui.rs#L15-L40"><code>tests/render/tui.rs</code></a></p>

```rust
fn screen(view: &View, width: u16, height: u16) -> Result<String, Box<dyn Error>> {
    let mut terminal = Terminal::new(TestBackend::new(width, height))?;
    terminal.draw(|frame| view.draw(frame))?;
    let buffer = terminal.backend().buffer();
    Ok(buffer.content.iter().map(|cell| cell.symbol()).collect())
}

fn udp_packet(view: &mut View, src_port: u16) -> Result<(), Box<dyn Error>> {
    let udp = common::udp(src_port, 53, b"q");
    let ip = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &udp);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    view.packet(64, &packet, None);
    Ok(())
}

fn tcp_payload(view: &mut View, payload: &[u8]) -> Result<(), Box<dyn Error>> {
    let tcp = common::tcp(51000, 80, 0x18, payload);
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    view.packet(64, &packet, None);
    Ok(())
}

fn key(view: &mut View, code: KeyCode) -> Flow {
    view.key(press(code, KeyModifiers::NONE))
}
```

`screen` draws the view into a `TestBackend` of a chosen size and joins
every cell's symbol into one `String`. Rows aren't separated, so `contains`
finds text within a row. Other helpers read a cell's colours from the
buffer, for the tests that check styling.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/tests/render/tui.rs#L160-L238"><code>tests/render/tui.rs</code></a></p>

```rust
#[test]
fn test_view_tiny_terminal_does_not_panic_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::default();
    udp_packet(&mut view, 1111)?;

    for (width, height) in [(1, 1), (5, 2), (20, 4), (80, 1)] {
        screen(&view, width, height)?;
    }
    Ok(())
}

#[test]
fn test_key_quit_ok() {
    let mut view = View::default();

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
    let mut view = View::default();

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
    let mut view = View::default();
    let mut release = press(KeyCode::Char('q'), KeyModifiers::NONE);
    release.kind = KeyEventKind::Release;

    assert_eq!(view.key(release), Flow::Continue);
}

#[test]
fn test_view_payload_shown_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::default();

    tcp_payload(&mut view, b"GET /login HTTP/1.1\r\nHost: example.com\r\n")?;
    let text = screen(&view, 80, 20)?;

    assert!(text.contains("GET /login HTTP/1.1"));
    assert!(text.contains("Host: example.com"));
    Ok(())
}

#[test]
fn test_view_payload_escape_never_reaches_screen_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::default();

    tcp_payload(&mut view, b"\x1b[2Jboom")?;
    let text = screen(&view, 80, 20)?;

    assert!(!text.contains('\x1b'));
    assert!(text.contains(".[2Jboom"));
    Ok(())
}
```

- **Tiny terminals.** 1 × 1 and 80 × 1 are sizes where the layout gives
  some boxes zero rows. The test passes if drawing returns without
  panicking; every `saturating_sub` and `max(1)` in the drawing code is
  there for cases like these.
- **`c` with and without Ctrl.** Ctrl+C quits, plain `c` clears and
  continues. The same key code, told apart by `modifiers`.
- **A release of `q` doesn't quit.** That's step 1 of the handler.
- **The escape test** is chapter 22's `printable` test again, one level up:
  it checks the bytes are made safe on the path into the view, not only
  inside the helper.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/tests/render/tui.rs#L297-L312"><code>tests/render/tui.rs</code></a></p>

```rust
#[test]
fn test_key_pause_freezes_view_but_counts_ok() -> Result<(), Box<dyn Error>> {
    let mut view = View::default();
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
```

All three parts of pausing in one test: the screen keeps the first packet,
the stream doesn't take the paused text, and the count includes all three.

The scrolling tests write 30 numbered lines as one payload and draw into an
80 × 21 terminal, which leaves the stream box 6 rows inside its border:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/tests/render/tui.rs#L1107-L1149"><code>tests/render/tui.rs</code></a></p>

```rust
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
    let mut view = View::default();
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
    let mut view = View::default();
    numbered(&mut view, 0, 30)?;

    let text = scrolled_screen(&mut view, &[KeyCode::Up])?;

    assert!(text.contains("line 23"));
    assert!(!text.contains("line 29"));
    assert!(text.contains("scrolled · End = live"));
    Ok(())
}
```

These are the numbers from the scrolling diagram: 21 − 4 − 3 − 5 − 1 = 8
rows for the stream box, 6 inside the border, 30 rows of text, so
`max_top = 24`. Live shows rows 24 to 29; one ↑ shows 23 to 28.

`scrolled_screen` draws once **before** each key. That's what the real loop
does, and the scroll keys depend on it: `max_top` and `page` are only known
after a draw. A test that pressed ↑ on a view that was never drawn would see
`max_top == 0` and scroll nothing, which is correct for a view nobody has
seen, but not what this test is checking.

The rest of the file covers each key in each mode, the colours of every kind
of row, the keywords box at several widths, the pop-ups, following, and
hostile filter text in the filter bar.

## What to take away

It was a long chapter, but it comes down to three parts and a few rules:

- **The loop** never waits for long: drain at most 10,000 frames, draw,
  poll for a key for up to 100 ms.
- **`View`** holds every piece of state. The mode is one enum, so nonsense
  states can't be written down.
- **`draw(&self)`** rebuilds the whole screen from the state each time;
  ratatui sends only what changed. That makes the view testable in memory.
- The terminal is restored on every path: errors are held without `?` until
  after `try_restore`.
- Scrolling stores "live" as `None`, so the box stays pinned to new text.
- `Cell` is the one, documented exception that lets drawing record two
  numbers for the scroll keys.

## Try it

1. In `show_tui`, why is `run`'s result stored in `shown` without `?`, and
   which error is returned if both the loop and the restore fail?
2. The network floods yeyo with packets. Without `MAX_FRAMES_PER_TICK`, what
   would the user see when they press `q`?
3. Why does `key` return early unless `key.kind` is `Press`?
4. The picker is open and the user presses ↑. Does the stream behind it
   scroll?
5. The stream has 30 wrapped rows and the box is 6 rows high. The view is
   live. The user presses ↑ once, then ↓ once. What is `scroll_top` after each?
6. What would go wrong if `draw` took `&mut self` and updated parts of the
   state as it drew?

<details>
<summary>Answers</summary>

1. With `?`, a draw error would return before the terminal is restored,
   leaving the shell in raw mode. If both fail, the loop's error is
   returned: it happened first and probably caused the other.
2. Nothing: `drain` could keep finding frames and never return, so the screen
   would freeze and the key would never be read.
3. Some terminals, and Windows consoles, also send a release for every key.
   Acting on both would, for example, toggle pause twice per press.
4. No. Each pop-up handles its own keys and returns, so the key never
   reaches the main view.
5. `max_top` is 24. ↑: `Some(23)`. ↓: 23 + 1 = 24, which isn't below 24, so
   `None`: back to live.
6. The screen would depend on how many times it had been drawn, not only on
   the state. Drawing from `&self` keeps the screen a pure function of the
   state, which is what makes it testable with `TestBackend`.

</details>

<div class="next">

Next: [Highlighting and keywords](highlighting.md), how the colours inside the
payload and stream boxes are chosen.

</div>
