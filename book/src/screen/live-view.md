# The live view

When stdout is a terminal, yeyo takes over the whole screen and shows
traffic as it arrives: a list of packets, the payload of one of them, and a
running stream of payload text. Keys pause it, scroll it, open one packet down
to its bytes, change the display filter and follow one conversation. This
chapter covers how that view is built: taking over the terminal and giving it
back, the loop that reads packets and keys, the `View` that holds the state,
the packets it keeps, and how it is drawn.

A full-screen terminal program looks like a lot of moving parts. The design
here keeps it to three: a loop that never waits for long, a `View` struct that
holds every piece of state, and a `draw` function that rebuilds the whole
screen from that state each time. If you understand why `draw` takes `&self`,
you understand the chapter.

The centre of it is `src/render/tui.rs`. Each part with a job of its own has a
file: `history.rs` (the packets kept), `packets.rs` (the list), `prompt.rs`
(typing a filter), `detail.rs` (one packet in full) and `theme.rs` (colours).
They use **ratatui**, a crate for drawing terminal interfaces, together with
**crossterm**, which ratatui uses to talk to the terminal on Unix and Windows
alike.

## What it looks like

This is the view drawn into a 100 × 24 test terminal, after a client sent a
login form and the server replied:

```text
╭ filter ──────────────────────────────────────────────────╮╭ keywords (7) ────────────────────────╮
│ capture tcp port 80  │  display http                     ││ pass  pwd  token  secret  apikey     │
│ follow none (f picks a conversation)                     ││ api_key  auth                        │
╰──────────────────────────────────────────────────────────╯╰──────────────────────────────────────╯
╭ packets ─────────────────────────────────────────────────────────────────────────────────────────╮
│     1   0.000000  10.0.0.1:51000 > 10.0.0.2:80 TCP [PA] len 106                                  │
│     2   0.012406  10.0.0.2:80 > 10.0.0.1:51000 TCP [PA] len 84                                   │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ payload ─────────────────────────────────────────────────────────────────────────────────────────╮
│ HTTP/1.1 302 Found                                                                               │
│ Set-Cookie: sid=9f2c                                                                             │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
╭ stream ──────────────────────────────────────────────────────────────────────────────────────────╮
│ POST /login HTTP/1.1                                                                             │
│ Host: shop.test                                                                                  │
│                                                                                                  │
│ user=bob&password=hunter2                                                                        │
│ HTTP/1.1 302 Found                                                                               │
│ Set-Cookie: sid=9f2c                                                                             │
│                                                                                                  │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  q  quit   space  pause   /  filter   tab  packets   enter  details   c 2 of 2 packets | capturing
```

From top to bottom:

| Box        | Shows                                                                            |
|------------|----------------------------------------------------------------------------------|
| filter     | the capture filter (`-f`), the display filter (`-Y`), and what is being followed |
| keywords   | the words being highlighted (chapter 24); only on terminals 100 columns or wider |
| packets    | one summary line per packet (chapter 22), newest at the bottom                   |
| payload    | the payload of the selected packet, or of the newest                             |
| stream     | text of the TCP and UDP traffic, oldest at the top, newest at the bottom         |
| footer     | the keys, the packet count, and whether the capture is running, paused or ended  |

At 100 columns the footer has room for only some of the keys. A real terminal
also shows colours: the client's text in one colour, the server's in another,
and keywords and secrets marked. This text copy has lost them; chapter 24
covers them.

`Tab` moves to the packet list, the arrow keys select a packet, and `Enter`
opens it. This is packet 1, headers first and then every byte:

```text
╭ packet 1 ────────────────────────────────────────────────────────────────────────────────────────╮
│ Time      0.000000 s                                                                             │
│ Length    106 bytes                                                                              │
│ IPv4      10.0.0.1 > 10.0.0.2, protocol 6, ttl 64, length 106, id 0x0000                         │
│ TCP       51000 > 80 [PA], seq 5000, ack 5000, window 65535, checksum 0x0000, header 20 bytes    │
│ HTTP      POST /login HTTP/1.1                                                                   │
│           Host: shop.test                                                                        │
│ Payload   66 bytes                                                                               │
│                                                                                                  │
│ 00000  45 00 00 6a 00 00 00 00  40 06 00 00 0a 00 00 01  E..j....@.......                        │
│ 00010  0a 00 00 02 c7 38 00 50  00 00 13 88 00 00 13 88  .....8.P........                        │
│ 00020  50 18 ff ff 00 00 00 00  50 4f 53 54 20 2f 6c 6f  P.......POST /lo                        │
│ 00030  67 69 6e 20 48 54 54 50  2f 31 2e 31 0d 0a 48 6f  gin HTTP/1.1..Ho                        │
│ 00040  73 74 3a 20 73 68 6f 70  2e 74 65 73 74 0d 0a 0d  st: shop.test...                        │
│ 00050  0a 75 73 65 72 3d 62 6f  62 26 70 61 73 73 77 6f  .user=bob&passwo                        │
│ 00060  72 64 3d 68 75 6e 74 65  72 32                    rd=hunter2                              │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
  ↑↓  scroll   ←→  packet   esc  close   q  quit                         2 of 2 packets | capturing
```

## Taking over the terminal

A terminal normally works line by line: what you type appears as you type
it, nothing reaches the program until you press Enter, and Ctrl+C (the
Control key with C) stops the program. A full-screen program needs the
opposite. `show_tui` sets that up, runs the view, and puts everything back:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L861-L892"><code>src/render/tui.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L927-L929"><code>src/render/tui.rs</code></a></p>

```rust
fn output(e: io::Error) -> YeyoError {
    YeyoError::Output(e.to_string())
}
```

## The loop

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L31-L33"><code>src/render/tui.rs</code></a></p>

```rust
const TICK: Duration = Duration::from_millis(100);
// Caps work between redraws so a flood can't freeze the screen or key handling.
const MAX_FRAMES_PER_TICK: usize = 10_000;
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L894-L925"><code>src/render/tui.rs</code></a></p>

```rust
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
          │   events: read each one that's ready;                    │
          │   a key? hand it to view.key()                           │
          │      Flow::Continue, and no more ready ──────────────────┘
          │      Flow::Quit
          ▼
       return Ok(())
```

**Step 1, `drain`**, uses `Feed::try_recv` (chapter 5), which returns at
once. It gives each frame to `view.frame` until the channel is empty (`Empty`)
or the capture has ended (`Disconnected`). On `Disconnected`, `view.end()` sets
a flag so the footer shows `ended`. The loop keeps running so the user can
still scroll and read before pressing `q`; `try_recv` keeps returning
`Disconnected`, and `end` does nothing the second time.

**Why at most 10,000 frames.** The channel holds at most 4096 frames, but
the capture thread refills it while `drain` empties it. On a busy network, or
with a large savefile, an uncapped `drain` could keep finding frames and never
return, and the screen would freeze with the keyboard ignored. The cap
guarantees a redraw and a key check at least every 10,000 frames. `drain`
returns `true` when it stopped at the cap, so the loop knows packets are still
waiting.

**Step 2, `draw`.** `terminal.draw` takes a closure that receives a `Frame`,
ratatui's drawing surface for one screen update. The view draws everything,
every time. ratatui keeps the previous screen in memory, compares it with the
new one cell by cell, and sends the terminal only the cells that changed. So
"redraw everything" costs little on the wire, and the drawing code never has
to work out what changed.

**Step 3, `poll`.** `event::poll(wait)` waits up to `wait` for an input event
and returns `true` if one is ready. Normally that is 100 ms. With more packets
already waiting it is zero: check for keys and go straight back to `drain`.

It's a `while`, not an `if`, because keys can arrive in bunches. Pasting a
40-character filter sends 40 key events. Taking one per pass would redraw the
screen 40 times. After the first event `wait` becomes zero, so the loop takes
everything that's ready and stops as soon as nothing is.

The `if` inside uses a **let chain** (chapter 7): the second condition runs
only if the first succeeded. First, it's a key event (`let Event::Key(key) =
…`), not a mouse event or a window resize; second, the view says to quit. A
resize needs no code, because the next pass redraws at the new size:
`frame.area()` always returns the current one.

The 100 ms tick sets the redraw rate on an idle network: ten times a second,
fast enough that new packets look instant and slow enough to cost almost
nothing. When the user holds down a key, `poll` returns early and the loop
runs faster, so scrolling stays responsive.

`?` appears on every terminal call. A terminal that can't be drawn to or
read from (the window was closed, say) is a real error, and `show_tui`
restores what it can and returns it.

## The state: `View`

The view keeps everything it shows in one struct:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L88-L137"><code>src/render/tui.rs</code></a></p>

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
```

| Field                       | Holds                                                              |
|-----------------------------|--------------------------------------------------------------------|
| `capture_filter`            | the capture filter's text, for the filter bar                      |
| `display_filter`            | the display filter in use; the user can replace it                 |
| `link_type`, `dissector`    | what is needed to parse frames and reassemble streams (chapter 17) |
| `keywords`                  | the words to highlight (chapter 24)                                |
| `clock`                     | the time of the first packet (chapter 22)                          |
| `history`                   | the packets kept                                                   |
| `list`                      | which of them are listed, and which is selected                    |
| `detail`, `prompt`          | the full view of one packet, and the filter being typed, when open |
| `live`                      | the stream box's text while not following                          |
| `conversations`             | every recent TCP and UDP conversation (chapter 25)                 |
| `mode`                      | live, choosing a conversation, or following one                    |
| `word_list`                 | the keyword list pop-up, when open                                 |
| `scroll_top`                | `None` when the stream box shows the newest text, else the first row shown |
| `page`, `max_top`           | numbers the last draw worked out, for the scroll keys              |
| `seen`, `matched`           | how many packets arrived, and how many passed the display filter   |
| `ended`, `paused`           | the footer's state                                                 |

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L139-L164"><code>src/render/tui.rs</code></a></p>

```rust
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
```

`..Self::default()` is **struct update syntax**: set the fields listed, and
take every other field from `Self::default()`.

The three `with_` methods are **builder methods**. Each takes `self` by value,
changes one field, and returns it, so calls chain:
`View::new(…).with_display_filter(…).with_keywords(…)`, as `show_tui` does.
The link type is a parameter of `new` because every view needs one: without
it, no frame can be parsed. The alternative, one
constructor with every option as a parameter, would make each test spell out
options it doesn't care about.

Both filter texts go through `one_line` before they are shown:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L856-L859"><code>src/render/tui.rs</code></a></p>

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

### A frame arrives

A captured frame has to be parsed, checked against the filter, counted, stored,
and added to its conversation. `frame` does that in one place, for every frame:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L166-L203"><code>src/render/tui.rs</code></a></p>

```rust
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
```

In order:

```text
seen += 1, clock.note              always, even when paused
parse, dissect                     always: the dissector must see every packet
fits?                              does it pass the display filter?
matched += 1                       if it does
paused? ──yes──▶ stop              the screen stays as it was
record                             if it fits: conversation and stream text
history.push                       every frame, whether it fits or not
list.push                          if it fits, and is part of what's followed
```

- **The dissector sees everything**, shown or not, paused or not. It puts TCP
  streams in order (chapter 17), and a packet withheld from it would look like
  missing data.
- **Pause** freezes what's on screen, but the counts keep going, so the footer
  shows that traffic is still arriving. Paused packets aren't kept, so they
  don't appear later either.
- **Packets that don't fit are kept too.** They're not listed, but the user can
  change the filter, and then they may fit.
- `u64::from(fits)` is 1 for `true` and 0 for `false`.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L205-L212"><code>src/render/tui.rs</code></a></p>

```rust
    fn fits(&self, parsed: &Result<Packet<'_>, YeyoError>, message: &Message) -> bool {
        match (&self.display_filter, parsed) {
            (None, _) => true,
            (Some(filter), Ok(packet)) => filter.matches_app(packet, message.app(packet).as_ref()),
            // A packet that couldn't be parsed can't match a filter.
            (Some(_), Err(_)) => false,
        }
    }
```

These are the rules of `print_lines` (chapter 21), as one value: no filter shows
everything, a filter decides for a packet that parsed, and a frame that couldn't
be parsed can't match one.

### Text for the streams

A packet that fits is counted in its conversation. Then come the **chunks** the
dissector released with it: pieces of the stream, in order. One packet can
release none (it arrived early) or several (it filled a gap):

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L222-L236"><code>src/render/tui.rs</code></a></p>

```rust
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
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L288-L310"><code>src/render/tui.rs</code></a></p>

```rust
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
```

`chunk` makes the bytes safe with `printable`, or writes a marker such as
`[8 bytes missing]` for a gap. `append` puts the text in up to three places:
the sender's conversation, the followed stream if it belongs there, and the
live stream.

Chunks exist only for TCP and UDP. A `ping` running in the background would
otherwise fill the stream with its bytes between the lines of an HTTP
conversation. Such packets still appear in the list.

The first `if` in `record` handles a case that is easy to miss; skip it on a
first reading if you like. With the filter `http`, a request split over two
packets matches only on the second one, where it is complete. The first packet
didn't fit, so its text was never added, and the stream would show half a
request. `Message::Joined` carries the whole message, and `earlier` says how
many of its bytes came before this packet, so they are added now. If the packet
fits even without the message, as with `tcp.port == 80`, the earlier packets
did too, and their text is already there.

When the capture ends, no more data can fill a gap. `end` asks the dissector for
whatever it was still holding, and shows it:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L317-L329"><code>src/render/tui.rs</code></a></p>

```rust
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
```

## Packets kept for browsing

To scroll back, open an old packet or apply a new filter, the view needs the
packets themselves. Keeping all of them would use more memory every minute, so
`History` keeps the newest, up to two limits:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/history.rs#L6-L8"><code>src/render/history.rs</code></a></p>

```rust
/// Packets kept for browsing; past either limit the oldest are dropped.
pub(super) const MAX_PACKETS: usize = 50_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/history.rs#L10-L60"><code>src/render/history.rs</code></a></p>

```rust
/// One packet as captured, with what was learned from the stream it's part of.
#[derive(Debug)]
pub(super) struct Entry {
    /// Position in the capture, counting from 1.
    pub(super) number: u64,
    pub(super) frame: Frame,
    pub(super) message: Message,
    /// The conversation it belongs to, for TCP and UDP.
    pub(super) key: Option<Key>,
    /// Whether it passes the display filter.
    pub(super) fits: bool,
}

/// The latest packets, each under an id that stays the same while older ones are dropped.
#[derive(Debug, Default)]
pub(super) struct History {
    entries: VecDeque<Entry>,
    first: u64,
    bytes: usize,
}

impl History {
    /// Adds a packet and returns its id.
    pub(super) fn push(&mut self, entry: Entry) -> u64 {
        self.bytes += entry.size();
        self.entries.push_back(entry);
        while self.entries.len() > MAX_PACKETS || self.bytes > MAX_BYTES {
            let Some(oldest) = self.entries.pop_front() else {
                break;
            };
            self.bytes -= oldest.size();
            self.first += 1;
        }
        self.first + self.entries.len() as u64 - 1
    }

    /// Id of the oldest packet kept.
    pub(super) fn first(&self) -> u64 {
        self.first
    }

    /// The packet with this id, if it is still kept.
    pub(super) fn get(&self, id: u64) -> Option<&Entry> {
        let index = usize::try_from(id.checked_sub(self.first)?).ok()?;
        self.entries.get(index)
    }

    /// Every packet with its id, oldest first.
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &Entry)> {
        (self.first..).zip(&self.entries)
    }
```

Two limits, because packets vary in size. A flood of tiny packets reaches 50,000
first; large ones reach 64 MiB first.

**Why keep raw frames and not parsed packets?** A `Packet<'_>` borrows from the
frame's bytes. A struct holding both a frame and a packet that points into it
can't be written in safe Rust: moving the struct would leave the packet pointing
at the old place. So an entry keeps the frame, which is small, and parses it
again when it's shown. Only the rows on screen need that, a few dozen at
most. The `message` is kept because parsing can't recover it: it may
have come from several packets.

**Ids that don't move.** The list and the selection need a way to name a packet.
An index into the queue won't do: when the oldest entry is dropped, every index
shifts by one. So each packet gets an **id**, counted from 0, and `first` is the
id of the oldest one still here. The index is the difference:

```text
first = 0     ids  0 1 2 3 4        id 3 ─▶ index 3
drop two
first = 2     ids      2 3 4        id 3 ─▶ index 1     the same packet
                                    id 1 ─▶ checked_sub gives None: gone
```

### The list: live or stopped

`Packets` holds the ids that are listed and one `Option`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/packets.rs#L18-L28"><code>src/render/packets.rs</code></a></p>

```rust
/// The list of shown packets: live at the newest, or stopped at a selected one.
#[derive(Debug, Default)]
pub(super) struct Packets {
    /// Ids of the packets shown, oldest first.
    ids: VecDeque<u64>,
    selected: Option<u64>,
    pub(super) focused: bool,
    // Set while drawing, which only borrows the list, and read by the keys.
    top: Cell<u64>,
    page: Cell<usize>,
}
```

`selected` is `None` while the list is **live**, pinned to the newest packet, and
`Some(id)` once the user stops at one. New packets then arrive below without
moving it:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/packets.rs#L55-L64"><code>src/render/packets.rs</code></a></p>

```rust
    /// The selected packet, or the newest while live.
    pub(super) fn current(&self) -> Option<u64> {
        self.selected.or_else(|| self.ids.back().copied())
    }

    /// Stops the list at the current packet.
    pub(super) fn hold(&mut self) -> Option<u64> {
        self.selected = self.current();
        self.selected
    }
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/packets.rs#L75-L93"><code>src/render/packets.rs</code></a></p>

```rust
    pub(super) fn up(&mut self, rows: usize) {
        let index = match self.selected {
            // The first step up stops the list where it is.
            None => self.ids.len().saturating_sub(rows),
            Some(id) => self.index_of(id).saturating_sub(rows),
        };
        self.selected = self.ids.get(index).copied();
    }

    /// Moves down; past the newest packet the list is live again.
    pub(super) fn down(&mut self, rows: usize) {
        if let Some(id) = self.selected {
            let at = self.index_of(id);
            // A dropped packet's place is taken by the oldest one kept.
            let gone = self.ids.get(at) != Some(&id);
            let index = at.saturating_add(if gone { rows - 1 } else { rows });
            self.selected = self.ids.get(index).copied();
        }
    }
```

From live, one ↑ selects the newest packet, which stops the list where it is; the
next ↑ moves. Going down past the newest makes it live again, because `get` past
the end returns `None`, which is exactly the value that means "live".

A selected packet can be dropped from the history while the user reads it. The
list then says `selected packet no longer kept` instead of quietly jumping to
another one. `index_of` finds where it used to be with `partition_point`, a
binary search: the ids are always in order.

### Changing the filter

`/` opens a prompt in place of the filter bar. A mistake is reported under the
text, and the cursor moves to it:

```text
╭ filter ──────────────────────────────────────────────────────────────────────────────────────────╮
│ display tcp.prt == 80                                                                            │
│ column 1: unknown field 'tcp.prt'                                                                │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/prompt.rs#L80-L97"><code>src/render/prompt.rs</code></a></p>

```rust
    fn apply(&mut self) -> Outcome {
        let text: String = self.text.iter().collect();
        if text.trim().is_empty() {
            return Outcome::Applied(None);
        }
        match Filter::parse(&text) {
            Ok(filter) => Outcome::Applied(Some(filter)),
            Err(YeyoError::DisplayFilter { column, reason, .. }) => {
                self.cursor = (column - 1).min(self.text.len());
                self.error = Some(format!("column {column}: {reason}"));
                Outcome::Editing
            }
            Err(e) => {
                self.error = Some(e.to_string());
                Outcome::Editing
            }
        }
    }
```

`apply` runs when the user presses Enter. It uses the same `Filter::parse` as
`-Y`, so the language and the messages are the same. Its answer is an `Outcome`,
and `Applied` can only be built with a filter that parsed. While the text is
wrong, the answer is `Editing`: the prompt stays open, and the old filter stays
in use. An empty text means no filter. The prompt also stops accepting
characters at `MAX_LEN`, the longest filter the parser takes (chapter 19).

A new filter applies to the packets already captured as well:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L238-L282"><code>src/render/tui.rs</code></a></p>

```rust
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
```

The conversations and streams are emptied and built again from the history, one
packet at a time, as if it had just been captured. Two details:

- **`std::mem::take(&mut self.history)`** moves the history out of the view for
  the length of the loop. The loop changes entries while calling `self.fits` and
  `self.record`, which need `self` too, and the compiler won't allow both at
  once. With the history in a local variable there is no conflict. It goes back
  at the end.
- **A second `Dissector`.** The view's own is in the middle of the capture,
  holding half-finished streams. Replaying old packets through it would confuse
  it, so the replay gets a new one, dropped afterwards.

## Keys

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L331-L407"><code>src/render/tui.rs</code></a></p>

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
```

A `KeyEvent` from crossterm has a `code` (which key), `modifiers` (Shift,
Ctrl, Alt) and a `kind` (press, repeat, release). The handler checks, in
order:

| Step | Check                     | Why it comes here                                                     |
|------|---------------------------|-----------------------------------------------------------------------|
| 1    | not a press               | Windows consoles, and terminals with enhanced keyboard reporting, send a release for every key; acting on both would toggle pause twice per press |
| 2    | Ctrl+C                    | raw mode turned it into a key; it must quit from anywhere, as users expect |
| 3    | the filter prompt is open | every letter is text there: `q` must type a q, not quit                |
| 4    | a packet is open          | it covers the screen, so it gets the keys                              |
| 5    | the keyword list is open  | it's drawn on top, so it gets the keys first                           |
| 6    | the picker is open        | the same, for the conversation list                                    |
| 7    | the main view             | everything else                                                       |

Each part handles its own keys and returns, so a key never reaches two
handlers. In the picker, ↑ moves the selection and must not also scroll the
stream behind it. `q` quits from everywhere except the prompt. Esc goes back one
step: it closes what is open, then leaves the packet list, and only then quits.

In the main view, the movement keys go to the packet list or to the stream,
depending on which has the focus. The arm `code if self.list.focused` comes
before the scrolling arms, so it catches them all while the list has it. Keys
that mean the same in both, such as pause, are matched above it.

Every movement key has a second key from the `vim` and `less` tradition: `k`
and `j` for up and down, `g` and `G` for the first and last line. PgUp and
PgDn (Page Up and Page Down) move by one screen.

`if let Some(list) = &mut self.word_list` borrows the list mutably to move
its selection. One arm sets `self.word_list = None`, which assigns to the
field `list` borrows from. The compiler accepts it because `list` is not used
again after that point in that arm: a borrow lasts until its last use, not
to the end of the block.

## Drawing

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L448-L496"><code>src/render/tui.rs</code></a></p>

```rust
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
Length(FILTER_HEIGHT)   filter     4: 2 rows of text + 2 border rows
Length(list_height)     packets    3 or more, worked out below
Length(PAYLOAD_HEIGHT)  payload    5: 3 rows + borders
Min(MIN_BOX_HEIGHT)     stream     everything left, at least 3 rows
Length(FOOTER_HEIGHT)   footer     1 row, no border
```

The list and the stream share what the other boxes leave:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L498-L509"><code>src/render/tui.rs</code></a></p>

```rust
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
```

Both always get 3 rows. The rest is **spare**. If the user is in the list, the
list takes all of it. Otherwise the stream takes the first 6 spare rows, and they
split what remains. On a 24-row terminal, 24 − 10 − 6 = 8 rows are spare:

```text
                 packets           stream
list focused     3 + 8       = 11  3       (9 rows of packets inside the border)
otherwise        3 + (8−6)/2 = 4   10      (2 and 8 rows inside)
```

The second line is the screen at the top of the chapter. On a terminal smaller
than the constraints, ratatui shrinks the areas, possibly to nothing, rather
than failing; a test below draws into a 1 × 1 terminal to check that nothing
panics.

The footer is split again, horizontally. The status text ("2 of 2
packets | capturing") gets exactly its own width, measured with `status.width()`, and
the keys take the rest (`Min(0)`). On a narrow terminal the keys are cut
off before the status is. `u16::try_from(…).unwrap_or(u16::MAX)` converts the
`usize` width to ratatui's `u16` without an `as` cast that could wrap; no
status line is 65,536 columns wide, but the conversion costs nothing to get
right.

Each box is a `Paragraph` (rows of text) inside a `Block` (the border and
title). `block.inner(area)` gives the area left inside the border, which is
how wide the text can be: the payload is wrapped to `inner.width` with
`wrap_tagged` (chapter 22) and cut to `inner.height` rows. The payload box
only has room for the start of a payload, so `payload_text` converts no more
bytes than could fit; the stream box is where long payloads are read.

The pop-ups are drawn last, so they appear on top. An open packet covers
everything but the footer. Like the list, `Detail` builds only the rows on
screen, so a 256 KiB packet doesn't mean building 16,384 rows of hex.

### Theme

Every colour is a named constant in `theme.rs`. Some of them:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/theme.rs#L17-L30"><code>src/render/theme.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/theme.rs#L47-L53"><code>src/render/theme.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L524-L567"><code>src/render/tui.rs</code></a></p>

```rust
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
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L73-L80"><code>src/render/tui.rs</code></a></p>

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

While a filter is being typed, the prompt takes the whole row, and
`set_cursor_position` shows the terminal's own cursor in it.

The keywords box sits beside the filter bar on terminals at least 100
columns wide. Below that, the filter text needs the room. Its width is the
width the words need, kept between 30 columns and 40% of the row
(`clamp(min, max)`). It shows two rows of keywords; with too many to fit,
the second row ends in "+N more · w", pointing at the `w` key that opens
the full list.

The helpers that measure and fit the words:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L801-L854"><code>src/render/tui.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L569-L604"><code>src/render/tui.rs</code></a></p>

```rust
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
```

The footer always lists the keys that work *now*: the main keys, or those of
the prompt, the open packet, the keyword list, the picker or the packet list. The
key lists are constants at the top of the file, such as `KEYS`, so the footer and
the handler sit near each other. The arms are checked in the order `key` uses.

The status counts packets with the right grammar ("1 packet", "2 packets"), or
"3 of 40 packets" with a display filter, so an empty list doesn't look like an
idle network. Then comes the state, with `ended` winning over `paused`: once the
capture has ended, whether the view is paused no longer matters.

## Scrolling the stream

The stream box normally shows the newest text, pinned to the bottom. The
arrow keys scroll back through older text; End returns to the newest. The
whole design rests on one small idea, which is worth spotting before the
code: "live" isn't a row number, it's the *absence* of one.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L654-L705"><code>src/render/tui.rs</code></a></p>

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
clear that drawing never changes what the view shows. The packet list and the
open packet use `Cell`s for the same purpose. The comment on the fields says
exactly what they are for, so the exception stays visible.

## Tests

`tests/render/tui.rs` is the largest test file in yeyo, about 1900 lines.
It drives a `View` the way the loop does, without a terminal:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/tui.rs#L13-L47"><code>tests/render/tui.rs</code></a></p>

```rust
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
    view.frame(common::frame(&ip));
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
    view.frame(common::frame(&common::tcp_stream(src, dst, payload)));
    Ok(())
}
```

`common::frame` wraps bytes in a `Frame`, as if they had been captured, and
`common::tcp_stream` gives each packet the next sequence number, so the
dissector sees a real stream. `screen` draws the view into a `TestBackend` of a chosen size and joins
every cell's symbol into one `String`. Rows aren't separated, so `contains`
finds text within a row. Other helpers read a cell's colours from the
buffer, for the tests that check styling.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/tui.rs#L150-L228"><code>tests/render/tui.rs</code></a></p>

```rust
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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/tui.rs#L287-L302"><code>tests/render/tui.rs</code></a></p>

```rust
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
```

All three parts of pausing in one test: the screen keeps the first packet,
the stream doesn't take the paused text, and the count includes all three.

The scrolling tests write 30 numbered lines as one payload and draw into an
80 × 21 terminal, which leaves the stream box 6 rows inside its border:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/tui.rs#L1081-L1123"><code>tests/render/tui.rs</code></a></p>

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
```

These are the numbers from the scrolling diagram: 21 − 4 − 3 − 5 − 1 = 8
rows for the stream box, 6 inside the border, 30 rows of text, so
`max_top = 24`. Live shows rows 24 to 29; one ↑ shows 23 to 28.

`scrolled_screen` draws once **before** each key. That's what the real loop
does, and the scroll keys depend on it: `max_top` and `page` are only known
after a draw. A test that pressed ↑ on a view that was never drawn would see
`max_top == 0` and scroll nothing, which is correct for a view nobody has
seen, but not what this test is checking.

The list, the open packet and the prompt have a file of their own,
`tests/render/browser.rs`. Two of its tests:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/browser.rs#L113-L130"><code>tests/render/browser.rs</code></a></p>

```rust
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
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/browser.rs#L360-L375"><code>tests/render/browser.rs</code></a></p>

```rust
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
```

`numbered(40)` makes a view of 40 UDP packets from ports 1001 to 1040, and
`press` sends keys, drawing before each one. The first test selects packet 39
and lets 40 more arrive: the list and the payload box stay where the user
stopped, until End. The second leaves out one `=`. The mistake is shown, the
cursor is at it, and typing the missing `=` mends the filter. Then it types
another wrong one and presses Esc: the last filter that parsed is still in use.

The rest of `tui.rs` covers each key in each mode, the colours of every kind
of row, the keywords box at several widths, the pop-ups, following, and
hostile filter text in the filter bar.

## What to take away

It was a long chapter, but it comes down to three parts and a few rules:

- **The loop** never waits for long: drain at most 10,000 frames, draw, wait
  up to 100 ms for keys and take all that are ready.
- **`View`** holds every piece of state. The mode is one enum, so nonsense
  states can't be written down.
- **`draw(&self)`** rebuilds the whole screen from the state each time;
  ratatui sends only what changed. That makes the view testable in memory.
- The terminal is restored on every path: errors are held without `?` until
  after `try_restore`.
- The view keeps the newest 50,000 packets, up to 64 MiB, as raw frames under
  ids that never change. That's what makes browsing and re-filtering possible.
- A filter that doesn't parse never replaces one that does.
- Scrolling stores "live" as `None`, in the stream and in the packet list, so
  both stay pinned to what's new.
- `Cell` is the documented exception that lets drawing record a few numbers
  for the scroll keys.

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
6. The history holds ids 100 to 599. What does `get(99)` return, and which
   index does `get(350)` use?
7. The user is typing a filter and presses `q`. What happens, and why does the
   prompt come before every `q` arm?
8. What would go wrong if `draw` took `&mut self` and updated parts of the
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
6. `None`: `99.checked_sub(100)` fails, so the packet is gone. `get(350)` uses
   index 250.
7. A `q` is added to the text. If another handler saw the key first, typing
   `http.request` would quit yeyo.
8. The screen would depend on how many times it had been drawn, not only on
   the state. Drawing from `&self` keeps the screen a pure function of the
   state, which is what makes it testable with `TestBackend`.

</details>

<div class="next">

Next: [Highlighting and keywords](highlighting.md), how the colours inside the
payload and stream boxes are chosen.

</div>
