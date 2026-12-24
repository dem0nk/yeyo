# Plain lines and pipes

The last stage of the pipeline, `render`, turns packets into something a
person can read. yeyo has two renderers:

- a **live view**, a full-screen TUI (terminal user interface) that redraws
  ten times a second and reacts to keys (chapters 23 to 24);
- **plain lines**, one line per packet, for when the output goes into a file or
  another program. A line is either text a person can skim or, with `--json`,
  an object a program can read.

This chapter covers how yeyo chooses between them, the plain-line renderer in
both its forms, the one-line summary of a packet that both renderers share, and the text
helpers that make captured bytes safe to show on a terminal.

Printing a line of text sounds like the easy part, and mostly it is. The
interesting cases are at the edges: a reader that goes away mid-stream,
clocks that run backwards in a file, and payload bytes that would take over
your terminal if printed as they are. Each gets a few lines of code, and
each is the difference between a demo and a tool.

## Choosing a renderer

Chapter 4 showed the end of `run` in `main.rs`. The choice is one
`if`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/main.rs#L276-L292"><code>src/main.rs</code></a></p>

```rust
    let feed = cap.spawn();
    let shown = if io::stdout().is_terminal() && !args.json {
        render::show_tui(
            &feed,
            link_type,
            args.capture_filter.as_deref(),
            display_filter,
            keywords,
        )
    } else {
        let format = if args.json {
            Format::Json
        } else {
            Format::Text
        };
        render::print_lines(&feed, link_type, display_filter.as_ref(), format)
    };
```

`is_terminal` comes from the `IsTerminal` trait (chapter 3 showed the `use`
line). It asks the operating system whether a file descriptor is connected to
a terminal device. On Unix it calls `isatty`; on Windows it asks the console
for its mode. The answer decides the output:

| Command                          | stdout is…          | Renderer      |
|----------------------------------|---------------------|---------------|
| `sudo yeyo`                      | the terminal        | live view     |
| `sudo yeyo > capture.txt`        | a file              | plain lines   |
| `sudo yeyo \| grep 443`          | a pipe              | plain lines   |
| `yeyo -r x.pcap \| head -5`      | a pipe              | plain lines   |
| `yeyo -r x.pcap --json`          | anything            | JSON lines    |

A full-screen view in a file would be useless: it's made of cursor movements
and colour codes, not lines. And a program reading yeyo's output with `grep`
wants one packet per line, with nothing else. Checking stdout means both cases work
without the user asking. JSON is the exception: nothing about a pipe says
whether a person or a program is at the other end, so that one needs a flag,
`--json`, and the flag wins even on a terminal.

### Two functions, no trait

`show_tui` and `print_lines` take different arguments and do different
things. The live view needs the capture filter text, to show it in its filter
bar, and the keywords, to highlight them. The plain lines need neither, and
take a `Format` instead. The live view also takes the display filter by value,
not by reference, because the user can replace it while it runs (chapter 23). A
shared trait, such as `trait Renderer { fn run(...) }`, would force both into
one signature, and one side would ignore half of it. Since `main` is the only
caller, and calls each in exactly one place, a plain `if` is simpler and
hides nothing.

What the two do share is lower down: the `parse` helper that chapter 7
showed (`src/render/mod.rs`), the one-line `summary` of a packet, and
`printable`. Those are ordinary functions both call.

## `Lines`: one line per packet

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/lines.rs#L13-L61"><code>src/render/lines.rs</code></a></p>

```rust
/// Writes one summary line per packet, timed in seconds since the first timed packet.
pub struct Lines<W> {
    out: W,
    clock: Clock,
}

impl<W: Write> Lines<W> {
    /// Writes lines to `out`.
    pub fn new(out: W) -> Self {
        Lines {
            out,
            clock: Clock::default(),
        }
    }

    /// Writes one packet's line: time, summary and wire length.
    ///
    /// `app` is what was dissected from the packet; a DNS or TLS name is added to
    /// the summary.
    ///
    /// # Errors
    ///
    /// Any write error from `out`.
    pub fn packet(
        &mut self,
        time: Option<SystemTime>,
        len: u32,
        packet: &Packet<'_>,
        app: Option<&App<'_>>,
    ) -> io::Result<()> {
        let time = self.elapsed(time);
        writeln!(self.out, "{time} {} len {len}", summary(packet, app))
    }

    /// Writes a line for a frame that couldn't be parsed.
    ///
    /// # Errors
    ///
    /// Any write error from `out`.
    pub fn bad(&mut self, time: Option<SystemTime>, len: u32, err: &YeyoError) -> io::Result<()> {
        let time = self.elapsed(time);
        writeln!(self.out, "{time} bad packet: {err}, len {len}")
    }

    fn elapsed(&mut self, time: Option<SystemTime>) -> String {
        self.clock.note(time);
        self.clock.since_start(time)
    }
}
```

### A struct generic over where it writes

`Lines<W>` has a **type parameter** `W`: the type of `out` is chosen by
whoever creates the `Lines`. The `impl<W: Write>` line says the methods exist
for any `W` that implements the `std::io::Write` trait, the trait for "a
place bytes can be written". Chapter 5 introduced generics; here is why this
one exists. There are two kinds of caller:

```text
print_lines (the program)              tests
──────────────────────────             ─────────────────────────────
Lines::new(io::stdout().lock())        let mut out = Vec::new();
   W = StdoutLock<'static>             Lines::new(&mut out)
                                          W = &mut Vec<u8>
       │                                       │
       ▼                                       ▼
 bytes go to the terminal,             bytes collect in memory;
 a file or a pipe                      the test turns them into a
                                       String and compares
```

`Vec<u8>` implements `Write` by appending, and the standard library
implements `Write` for `&mut W` whenever `W` does, so `&mut Vec<u8>` works.
The compiler produces one copy of the methods for each `W` actually used. The
test never touches the real stdout, and the program pays nothing for the
test's flexibility.

**`writeln!`** is `println!` with a destination: it formats into any
`Write`, adds `\n`, and returns an `io::Result<()>`. `println!` panics if
stdout can't be written; `writeln!` returns the error, which the caller has
to handle. That difference is the whole reason `print_lines` can stop
quietly when a pipe closes (below).

### Time since the first packet

`elapsed` prints how long after the first packet each packet arrived, in
seconds with six decimal places. The live view's packet list shows the same
times, so the work is done by a small type both use, `Clock`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/clock.rs#L3-L30"><code>src/render/clock.rs</code></a></p>

```rust
/// Shows capture times as seconds since the first timed packet.
#[derive(Debug, Default)]
pub(super) struct Clock {
    start: Option<SystemTime>,
}

impl Clock {
    /// Starts the clock at the first packet that has a time.
    pub(super) fn note(&mut self, time: Option<SystemTime>) {
        self.start = self.start.or(time);
    }

    /// The time since the start, e.g. `0.000213`, or `?` if it isn't known.
    pub(super) fn since_start(&self, time: Option<SystemTime>) -> String {
        let (Some(start), Some(time)) = (self.start, time) else {
            return "?".to_string();
        };
        match time.duration_since(start) {
            Ok(ahead) => seconds(ahead),
            // Savefiles can hold out-of-order timestamps.
            Err(behind) => format!("-{}", seconds(behind.duration())),
        }
    }
}

fn seconds(d: Duration) -> String {
    format!("{}.{:06}", d.as_secs(), d.subsec_micros())
}
```

`{:06}` pads with zeros to six digits, so 1.5 s and 2 µs (microseconds)
come out as `1.500000` and `0.000002`. A `Duration` that is 1,500,001 µs long
has `as_secs() == 1` and `subsec_micros() == 500001`, printed
`1.500001`.

`elapsed` calls `note`, which may start the clock, then `since_start`, which
reads it. Three details handle the cases a simpler version would get
wrong:

1. **No timestamp.** `Frame::time` is an `Option<SystemTime>` (chapter 5): a
   timestamp libpcap gives that can't be represented becomes `None`. That
   frame prints `?`, and it is **not** used as the start time. The `let … else`
   needs both a start and a time; with either missing it returns `?`.
2. **The first timed packet sets the start.** `self.start.or(time)` gives
   `self.start` if it holds a value, and `time` otherwise. So the first `Some`
   that arrives is kept, every later one is ignored, and a `None` before it
   leaves the clock unstarted. `Option<SystemTime>` is `Copy`, so `or` can take
   both by value.
3. **Time going backwards.** In a savefile, packets aren't always in time
   order: two capture threads writing to one file, or a file merged from two
   captures, can hold a packet stamped earlier than the one before it.
   `duration_since` returns `Err(SystemTimeError)` when `time` is earlier than
   `start`. `SystemTimeError::duration()` gives how much earlier, and yeyo
   prints it with a minus sign. Unwrapping there would crash on a valid file.

Trace for four packets, the first at 5 s past some reference:

```text
call                       start before   duration_since         printed
─────────────────────────  ─────────────  ─────────────────────  ──────────
packet(Some(5.000000 s))   None           start := 5 s; Ok(0)    0.000000
packet(Some(6.500001 s))   5 s            Ok(1.500001 s)         1.500001
packet(Some(4.999999 s))   5 s            Err(0.000001 s)        -0.000001
packet(None)               5 s            (not called)           ?
```

The `bad` method writes the same time, then the error's `Display` text, so
a frame that couldn't be parsed still shows up, in order, with its size.

## `print_lines`

Chapter 21 quoted the loop of `print_lines` and its `match` on whether the
packet parsed and whether there is a filter. Two things remain: where the
output goes, and the end of the loop.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/lines.rs#L63-L75"><code>src/render/lines.rs</code></a></p>

```rust
/// How [`print_lines`] writes packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// A summary for people; see [`Lines`].
    Text,
    /// An object for programs; see [`Json`].
    Json,
}

enum Writer<W> {
    Text(Lines<W>),
    Json(Json<W>),
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/lines.rs#L91-L95"><code>src/render/lines.rs</code></a></p>

```rust
    let out = io::stdout().lock();
    let mut writer = match format {
        Format::Text => Writer::Text(Lines::new(out)),
        Format::Json => Writer::Json(Json::new(out)),
    };
```

`Format` is what the caller asks for; `Writer` is the same choice with the
state each kind needs. `main` picks a `Format`, and `print_lines` turns it into
a `Writer` once. After that, each packet goes through a `match` on the writer:
`Lines` writes text and `Json`, below, writes an object. An enum fits because
there are exactly two kinds and both are known here; a third would be a compile
error at every `match` until it was handled.

**`io::stdout().lock()`** takes the lock on stdout once, for the whole
capture. Rust's stdout is shared by all threads, so every `println!` normally
takes and releases a lock. Holding it avoids doing that tens of thousands of
times a second. The lock also gives a `StdoutLock`, which implements `Write`,
and that's the `W` for this `Writer`.

Rust's stdout is **line-buffered**: bytes are kept in memory until a `\n` is
written, then passed to the operating system in one call. That's the right
choice here even when stdout is a pipe: `sudo yeyo | grep 443` shows each
matching packet as soon as it's captured, rather than in blocks of several
kilobytes.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/lines.rs#L129-L134"><code>src/render/lines.rs</code></a></p>

```rust
        match written {
            Ok(()) => {}
            // The reader went away (`yeyo | head`); stop quietly.
            Err(e) if e.kind() == ErrorKind::BrokenPipe => break,
            Err(e) => return Err(YeyoError::Output(e.to_string())),
        }
```

### A closed pipe is a normal ending

`yeyo -r big.pcap | head -5` prints five lines. `head` then exits, and the
read end of the pipe closes. yeyo's next write into the pipe fails. What
happens next depends on the language:

- A C program gets the **SIGPIPE** signal ("broken pipe"), whose default
  action kills the process silently.
- A Rust program ignores SIGPIPE: the runtime sets it to "ignore" before
  `main` starts. The write returns an `io::Error` whose `kind()` is
  `ErrorKind::BrokenPipe` instead.

yeyo treats that error as the reader saying "enough": it `break`s out of the
loop and returns `Ok(())`. `main` then runs `feed.finish()` as usual, which
stops the capture thread, flushes a `-w` savefile, and prints the statistics
to stderr. Had the error been returned like any other, the user would see
`yeyo: cannot write output: Broken pipe (os error 32)` after every
`| head`, which is a correct message about
something that isn't a problem.

Any other write error (a full disk, say) is a real failure. It becomes
`YeyoError::Output` with the operating system's message, and `main` prints it
and exits with code 1. `YeyoError::Output` stores a `String`, not the
`io::Error`, because `YeyoError` derives `PartialEq` so tests can compare
errors with `assert_eq!`, and `io::Error` doesn't implement it.

## The summary line

Both renderers describe a packet in one line. The plain-line renderer prints
it with a time; the live view shows it as a row of its packet list. The text comes
from `summary`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/summary.rs#L19-L80"><code>src/render/summary.rs</code></a></p>

```rust
pub(super) fn summary(packet: &Packet<'_>, app: Option<&App<'_>>) -> String {
    let mut text = layers(packet);
    match app {
        Some(App::Dns(dns)) => {
            text.push(' ');
            text.push_str(&dns_text(dns));
        }
        Some(App::Tls(hello)) => {
            text.push_str(" TLS ClientHello");
            if let Some(sni) = &hello.sni {
                text.push(' ');
                text.push_str(sni);
            }
        }
        Some(App::Http(_)) | None => {}
    }
    if packet.cut {
        format!("{text} [cut]")
    } else {
        text
    }
}

fn layers(packet: &Packet<'_>) -> String {
    if let Some(arp) = packet.arp() {
        return arp_line(arp);
    }
    let ip = match packet.ip() {
        Some(ip) => ip,
        None => {
            return match &packet.link {
                Link::Ethernet(eth) => format!("ethertype 0x{:04x}", eth.ethertype),
                Link::Cooked(cooked) => match cooked.ethertype() {
                    Some(ethertype) => format!("ethertype 0x{ethertype:04x}"),
                    None => "non-IP".to_string(),
                },
                Link::Loopback | Link::Raw => "non-IP".to_string(),
            };
        }
    };
    let (src, dst) = (ip.src(), ip.dst());
    match &packet.transport {
        Some(Transport::Tcp(tcp)) => format!(
            "{} > {} TCP [{}]",
            SocketAddr::new(src, tcp.src_port),
            SocketAddr::new(dst, tcp.dst_port),
            flags(tcp.flags)
        ),
        Some(Transport::Udp(udp)) => format!(
            "{} > {} UDP",
            SocketAddr::new(src, udp.src_port),
            SocketAddr::new(dst, udp.dst_port)
        ),
        Some(Transport::Icmp(icmp)) => format!("{src} > {dst} ICMP {}", icmp_text(icmp)),
        Some(Transport::Icmpv6(icmp)) => format!("{src} > {dst} ICMPv6 {}", icmp_text(icmp)),
        Some(Transport::Other(protocol)) => format!("{src} > {dst} proto {protocol}"),
        None if ip.is_later_fragment() => {
            format!("{src} > {dst} fragment proto {}", ip.protocol())
        }
        None => format!("{src} > {dst} proto {}", ip.protocol()),
    }
}
```

`pub(super)` makes `summary` visible to the rest of `render` but not outside
it. It isn't part of yeyo's library interface, so it can change without a
new version.

`summary` builds the line in two steps. `layers` describes the packet's
headers. Then, if the dissector found a DNS message or a TLS ClientHello in
it (`app`, chapter 17), a description is appended: the DNS questions, and
for a response its answers, or `TLS ClientHello` and the server name. An
HTTP message adds nothing here; the live view shows it in the payload box, and
JSON output, below, writes out its fields.
`Lines::packet` writes ` len N` after the summary, so on a DNS query or a
ClientHello line the name is the third field from the end, where a script
can find it.

`layers` walks the packet from the outside in and stops at the first layer
it can describe:

```text
ARP?  ── yes ─▶ "ARP who-has 10.0.0.1 tell 10.0.0.9"
  │ no
IP?   ── no ──▶ Ethernet, cooked: "ethertype 0x88cc"   (e.g. LLDP)
  │ yes         no ethertype: "non-IP"
  ▼
transport:
  TCP      ─▶ "10.0.0.1:51000 > 10.0.0.2:80 TCP [S]"
  UDP      ─▶ "[::1]:5353 > [2001:db8::1]:53 UDP"
  ICMP     ─▶ "10.0.0.1 > 8.8.8.8 ICMP echo request id 1 seq 7"
  ICMPv6   ─▶ same shape, "ICMPv6"
  Other(n) ─▶ "… proto 47"
  None, later fragment ─▶ "… fragment proto 6"
  None     ─▶ "… proto 6"   (the transport header was cut off)
```

Each line in that diagram comes from one `match` arm, and the arms follow
the types from Part III: `Transport` is an enum with one variant per
protocol, and `None` means "no transport header was parsed". The last two
arms separate the two reasons for `None`. A later IPv4 fragment (chapter 10)
has no transport header *by design*, while a packet cut by the snapshot
length lost its header. The guard `if ip.is_later_fragment()` picks the
first.

**`SocketAddr::new(ip, port)`** builds a socket address, and its `Display`
implementation writes it the standard way: `10.0.0.1:51000` for IPv4 and
`[2001:db8::1]:53` for IPv6. The brackets are required for IPv6, because the
address itself contains colons; without them, `2001:db8::1:53` could be read
as an address ending in `:1:53`. Using `SocketAddr` means yeyo gets that rule
for free.

When `parse_partial` kept a packet that was cut short, `packet.cut` is true
and `summary` adds ` [cut]`, so the user knows the line describes less than
the whole packet.

### TCP flags as letters

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/summary.rs#L8-L17"><code>src/render/summary.rs</code></a></p>

```rust
const FLAG_LETTERS: [(TcpFlags, char); 8] = [
    (TcpFlags::FIN, 'F'),
    (TcpFlags::SYN, 'S'),
    (TcpFlags::RST, 'R'),
    (TcpFlags::PSH, 'P'),
    (TcpFlags::ACK, 'A'),
    (TcpFlags::URG, 'U'),
    (TcpFlags::ECE, 'E'),
    (TcpFlags::CWR, 'W'),
];
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/summary.rs#L145-L156"><code>src/render/summary.rs</code></a></p>

```rust
pub(super) fn flags(flags: TcpFlags) -> String {
    let letters: String = FLAG_LETTERS
        .iter()
        .filter(|(flag, _)| flags.contains(*flag))
        .map(|(_, letter)| letter)
        .collect();
    if letters.is_empty() {
        "none".to_string()
    } else {
        letters
    }
}
```

The table lists the flags in the order of their bits, from the lowest (FIN,
`0x01`) to the highest (CWR, `0x80`), so the letters always come out in the
same order. `flags` keeps the table entries whose flag is set, takes their
letters, and **`collect`s** them into a `String`: `String` implements
`FromIterator<&char>`, so an iterator of characters can be gathered straight
into text.

A SYN+ACK packet has flag byte `0x12`:

```text
FLAG_LETTERS   FIN  SYN  RST  PSH  ACK  URG  ECE  CWR
bit            0x01 0x02 0x04 0x08 0x10 0x20 0x40 0x80
0x12 has it?   no   yes  no   no   yes  no   no   no
kept letters        S                   A
result         "SA"
```

CWR gets `W` because `C` would suggest "connection" and `E` is already taken
by ECE. A packet with no flags at all (legal on the wire, and used by some
scanners) prints `none`, so the brackets are never empty.

### ICMP, ARP and MAC addresses

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/summary.rs#L116-L143"><code>src/render/summary.rs</code></a></p>

```rust
pub(super) fn icmp_text(icmp: &Icmp) -> String {
    let mut text = match icmp.name() {
        Some(name) => name.to_string(),
        None => format!("type {}", icmp.kind),
    };
    if let Some(echo) = icmp.echo {
        text.push_str(&format!(" id {} seq {}", echo.id, echo.seq));
    }
    text
}

fn arp_line(arp: &Arp) -> String {
    match arp.operation {
        Operation::Request => format!("ARP who-has {} tell {}", arp.target_ip, arp.sender_ip),
        Operation::Reply => format!("ARP {} is-at {}", arp.sender_ip, mac(&arp.sender_mac)),
        Operation::Other(code) => {
            format!("ARP operation {code} {} > {}", arp.sender_ip, arp.target_ip)
        }
    }
}

pub(super) fn mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
```

- **`icmp_text`** uses the name chapter 13 gave each known ICMP type
  (`echo request`, `destination unreachable`, …) and falls back to the
  number for the rest. Echo messages also carry an identifier and a sequence
  number, which is how `ping` matches replies to requests, so they're shown.
- **`arp_line`** uses the wording of tcpdump, which people reading network
  traffic already know: a request asks "who has this address? tell me", a
  reply says "this address is at this MAC address".
- **`mac`** takes a slice, because a Linux cooked header (chapter 9) can hold
  an address of another length. It formats each byte as two lowercase hex digits (`{byte:02x}`) and
  joins them with colons: `[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]` becomes
  `00:1a:2b:3c:4d:5e`. `collect::<Vec<_>>()` gathers the six strings first,
  because `join` is a method on slices of strings, not on iterators. The
  `_` lets the compiler fill in `String`.

## JSON, for programs

A summary line is easy to read and awkward to take apart. To list every host
and status code from a capture, a script would have to split text at spaces and
guess which piece is which. **JSON** (JavaScript Object Notation) names every
value instead, and nearly every language can read it. With `--json`, yeyo writes
one object per packet, each on its own line. This is a ClientHello (split over
several lines here to fit the page):

```text
{"number":6,"time":1700000000.063623,"len":126,"captured":126,
 "src":"192.168.1.20","src_port":52144,"dst":"93.184.215.14","dst_port":443,
 "protocol":"TCP","ip_protocol":6,
 "tcp":{"flags":["PSH","ACK"],"seq":1001,"ack":9001,"window":65535},
 "payload_len":72,"tls":{"sni":"example.com"}}
```

One object per line, rather than one long array, matters for a live capture. An
array isn't valid JSON until its closing `]`, which never comes while packets
keep arriving. A line is complete as soon as it's written, so a tool such as
`jq` can act on each packet at once.

`time` is in seconds since 1970, not since the first packet. A program can
subtract; it can't recover a date that was never written.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/json.rs#L30-L41"><code>src/render/json.rs</code></a></p>

```rust
/// What the capture says about a packet, whatever its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// Position in the capture, counting from 1.
    pub number: u64,
    /// Capture time, if known.
    pub time: Option<SystemTime>,
    /// Length on the wire.
    pub len: u32,
    /// Bytes captured.
    pub captured: usize,
}
```

`Meta` holds what is known about a packet even if none of its bytes make sense.
Every object starts with those fields. A frame that can't be parsed gets them
too, followed by an `error` field with the message, so a script never loses
count.

### Building an object

yeyo writes its JSON by hand. The objects are small and only written, never
read, so a type of a few short methods does it without another dependency:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/json.rs#L251-L296"><code>src/render/json.rs</code></a></p>

```rust
/// A JSON object being written, one field at a time.
struct Object {
    text: String,
}

impl Object {
    fn new() -> Self {
        Object {
            text: "{".to_string(),
        }
    }

    fn finish(mut self) -> String {
        self.text.push('}');
        self.text
    }

    /// Adds a value whose text is already JSON, such as a number.
    fn raw(&mut self, key: &str, value: impl Display) {
        if self.text.len() > 1 {
            self.text.push(',');
        }
        self.text.push_str(&format!("\"{key}\":{value}"));
    }

    fn text(&mut self, key: &str, value: &str) {
        self.raw(key, quote(value));
    }

    fn optional(&mut self, key: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.text(key, value);
        }
    }

    fn array(&mut self, key: &str, values: impl Iterator<Item = String>) {
        let values: Vec<String> = values.collect();
        self.raw(key, format!("[{}]", values.join(",")));
    }

    fn object(&mut self, key: &str, fill: impl FnOnce(&mut Object)) {
        let mut inner = Object::new();
        fill(&mut inner);
        self.raw(key, inner.finish());
    }
}
```

Everything goes through `raw`, which adds a comma if the object already holds a
field, then the key and the value. The check is `len() > 1` because the text
starts as `{`. Trace of two fields:

```text
call                       text
─────────────────────────  ──────────────────────────────
Object::new()              {
raw("number", 6)           {"number":6
text("src", "10.0.0.1")    {"number":6,"src":"10.0.0.1"
finish()                   {"number":6,"src":"10.0.0.1"}
```

**`impl Display`** as a parameter type accepts any value that can be printed:
numbers, `true`, or text that is already JSON. That last one is how nesting
works. `object` makes an inner `Object`, passes it to the closure `fill`, and
adds the finished text as a raw value. **`FnOnce(&mut Object)`** means a closure
that will be called at most once, which is the least a caller can promise.

`finish` takes `mut self`, by value, so a finished object can't be added to: the
compiler rejects any use of it afterwards.

### Quoting hostile text

A header value can contain a `"`. Written as it is, it would end the string
early, and the rest of the value would be read as JSON. An attacker could add
fields of their own. So every piece of text goes through `quote`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/json.rs#L298-L315"><code>src/render/json.rs</code></a></p>

```rust
/// A JSON string; characters that could affect a terminal are escaped too.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            // Line separators end a line in some readers, which would split the object.
            c if is_hidden(c) || matches!(c, '\u{2028}' | '\u{2029}') => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
```

JSON needs `"`, `\` and the control characters escaped. `quote` escapes
everything `is_hidden` hides (see `printable` below) for the reason given there:
JSON is often printed to a terminal. Nothing is lost, because `\u001b` says
exactly which character was there; `printable` turns it into a dot. The two
Unicode line separators, U+2028 and U+2029, are escaped as well, since some
programs split lines at them and would cut the object in half.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/json.rs#L137-L148"><code>tests/render/json.rs</code></a></p>

```rust
#[test]
fn test_json_hostile_text_escaped_ok() -> Result<(), Box<dyn Error>> {
    let request = "GET / HTTP/1.1\r\nX: \\\u{1b}[2J\t\u{9b}\u{202e}\u{2028}é\r\n\r\n";

    let got = object(LinkType::Raw, &over_tcp(request.as_bytes()))?;

    assert!(
        got.contains(r#""value":"\\\u001b[2J\u0009\u009b\u202e\u2028é""#),
        "{got}"
    );
    Ok(())
}
```

The header value holds a backslash, a "clear screen" sequence, a tab, a C1
control, a direction override, a line separator and an `é`. Only the `é` comes
through as itself. **`r#"…"#`** is a **raw string**: backslashes and quotes
inside it are plain characters, which keeps expected JSON readable.

## Safe text: `printable`

The payload of a packet is whatever its sender put there. Shown on a terminal
as-is, it can do more than look wrong. Terminals obey **escape sequences**:
byte sequences starting with byte 27 (ESC, escape) that move the cursor,
clear the screen, change colours, or set the window title. Some terminals
have had bugs where a crafted sequence could do worse. Anyone who can send a
packet past your machine could put those bytes in a payload, and a sniffer
that prints payloads would run them on your terminal.

So every payload goes through `printable` before it's shown. The module's
documentation says so at the top:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/mod.rs#L1-L5"><code>src/render/mod.rs</code></a></p>

```rust
//! Showing packets: a live full-screen view when stdout is a terminal
//! ([`show_tui`]), one line of text or JSON per packet otherwise ([`print_lines`]).
//!
//! Payload text goes through [`printable`] first, so captured bytes can't control
//! the terminal.
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/text.rs#L3-L25"><code>src/render/text.rs</code></a></p>

```rust
const TAB: &str = "    ";
const HIDDEN: char = '.';

/// Turns untrusted bytes into text that is safe to print to a terminal.
///
/// Invalid UTF-8, control characters and bidirectional overrides become `.`,
/// tabs become four spaces and CRLF becomes LF.
pub fn printable(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => out.push('\n'),
            // CRLF becomes a plain line break; a lone CR could move the cursor and is hidden.
            '\r' if chars.peek() == Some(&'\n') => {}
            '\t' => out.push_str(TAB),
            c if is_hidden(c) => out.push(HIDDEN),
            c => out.push(c),
        }
    }
    out
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/text.rs#L85-L94"><code>src/render/text.rs</code></a></p>

```rust
// Control and bidi-override characters let payloads rewrite the terminal or disguise
// text (CVE-2021-42574), so they are shown as dots.
pub(super) fn is_hidden(c: char) -> bool {
    c.is_control()
        || c == char::REPLACEMENT_CHARACTER
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}
```

It works in two passes.

**First, bytes to text.** `String::from_utf8_lossy` decodes the bytes as
UTF-8 and replaces every invalid sequence with U+FFFD, the replacement
character `�`. It returns a `Cow<str>` (chapter 16): borrowed when the bytes
were already valid, owned when something had to be replaced.

**Second, character by character**, with one character of lookahead
(`peekable`, as in the lexer of chapter 19):

| Character                      | Becomes        | Why                                                        |
|--------------------------------|----------------|------------------------------------------------------------|
| `\n` (LF)                      | `\n`           | a line break is what it looks like                         |
| `\r` (CR) followed by `\n`     | nothing        | CRLF is HTTP's line ending; keep only the LF               |
| `\r` alone                     | `.`            | it moves the cursor to the start of the line, so later text could overwrite earlier text |
| `\t`                           | four spaces    | a tab's width depends on the column; spaces have a known width for wrapping |
| any other control character    | `.`            | ESC, backspace, BEL (bell) and the rest                    |
| U+FFFD                         | `.`            | it marks bytes that weren't valid UTF-8                    |
| bidirectional controls         | `.`            | see below                                                  |
| everything else                | itself         | letters in any script, emoji, symbols                      |

`char::is_control` is true for the **C0** controls (U+0000 to U+001F),
DEL (delete, U+007F) and the **C1** controls (U+0080 to U+009F). C1 matters because
U+009B is a one-character form of the sequence introducer that ESC `[`
starts, and some terminals accept it.

The `\r` arm has a guard, `if chars.peek() == Some(&'\n')`. `peek` looks at
the next character without consuming it. If the guard fails, the `\r` falls
through to the `is_hidden` arm and becomes `.`.

**Bidirectional controls** ("bidi" in the code comment) are characters such as U+202E (right-to-left
override) that tell the terminal to display the following text in the
opposite direction. They change the *order* text appears in without changing
the text. The vulnerability CVE-2021-42574 ("Trojan Source"; CVE stands for
Common Vulnerabilities and Exposures, the public list of security flaws)
used them to make source code look different from what the compiler sees.
In a sniffer the risk is the same: `user\u{202E}gpj.exe` displays as
`userexe.jpg`. The `matches!` macro lists every such character Unicode
defines: the Arabic letter mark (U+061C), the left-to-right and right-to-left
marks (U+200E, U+200F), the embeddings and overrides (U+202A to U+202E), and
the isolates (U+2066 to U+2069). `'\u{202A}'..='\u{202E}'` is a range
pattern: it matches any `char` from the first to the last, inclusive.

Trace on the bytes of an attack, `\x1b]0;pwned\x07hi`. The sequence ESC `]`
`0;` … BEL (bell, byte 7) sets the terminal window's title on most terminals:

```text
input char   arm                     out so far
───────────  ──────────────────────  ──────────────
ESC (0x1b)   is_hidden (control)     .
]            other                   .]
0 ; p w n…   other                   .]0;pwned
BEL (0x07)   is_hidden (control)     .]0;pwned.
h i          other                   .]0;pwned.hi
```

If you take one thing from this chapter, take this: never print bytes you
didn't write without passing them through something like `printable`. The
output contains no ESC byte, so the terminal sees ordinary text. The
user still sees roughly what was sent, with dots where the controls were,
which is more useful than dropping them: an unexpected run of dots is itself
a sign of something unusual.

`String::with_capacity(text.len())` reserves room for the output up front.
The output is usually the same length as the input; reserving avoids the
string growing and copying itself as characters are added.

## Sizes for people: `human_bytes`

The conversation picker (chapter 25) shows how much each conversation
carried:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/text.rs#L27-L41"><code>src/render/text.rs</code></a></p>

```rust
/// Formats a byte count for people, e.g. `512 B` or `1.5 KiB`.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    // 1023.95 would print as "1024.0"; move to the next unit instead.
    while value >= 1023.95 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}
```

The units are binary: KiB (kibibyte) is 1024 bytes, and each next unit is
1024 times the previous one, through MiB, GiB (gibibyte), TiB (tebibyte), PiB
(pebibyte) and EiB (exbibyte). Six units are enough, because the largest
`u64`, 2⁶⁴ − 1, is just under 16 EiB.

The loop divides by 1024 until the value is small enough to read. The
threshold is 1023.95, not 1024, because of rounding. `{value:.1}` rounds to
one decimal place, and any value from 1023.95 up to 1024 rounds to `1024.0`.
`1024.0 KiB` is correct but odd; `1.0 MiB` is what a person expects. Moving
up one unit at 1023.95 instead gives that.

```text
bytes           value after loop     printed
──────────────  ───────────────────  ──────────
1023            (returns early)      1023 B
1536            1.5      KiB         1.5 KiB
1048575         1023.999 KiB → ÷1024 1.0 MiB
u64::MAX        15.99999… EiB        16.0 EiB
```

`unit < UNITS.len() - 1` stops at EiB, so `UNITS[unit]` can't go past the
end of the array.

`bytes as f64` converts to a floating-point number. For counts above 2⁵³
that conversion loses precision, but only in digits that `.1` doesn't show.

## Wrapping text to a width

The live view draws text into boxes a fixed number of columns wide. Text
longer than the box has to continue on the next row. Wrapping `hello world`
into a box 4 columns wide gives `hell`, `o wo`, `rld`: fill a row until the
next character won't fit, then start a new one. That's all `wrap` and
`wrap_tagged` do; the code is longer only because it keeps colours attached
and measures width the way a terminal does:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/text.rs#L43-L83"><code>src/render/text.rs</code></a></p>

```rust
/// Splits text into rows at most `width` columns wide, also breaking at newlines.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    wrap_tagged(&[((), text)], width)
        .into_iter()
        .map(|row| row.into_iter().map(|(_, piece)| piece).collect())
        .collect()
}

/// Like [`wrap`], but keeps each piece's tag so styling survives row breaks.
pub fn wrap_tagged<T: Copy + PartialEq>(
    parts: &[(T, &str)],
    width: usize,
) -> Vec<Vec<(T, String)>> {
    let mut rows = Vec::new();
    if width == 0 {
        return rows;
    }
    let mut row: Vec<(T, String)> = Vec::new();
    let mut used = 0;
    for &(tag, text) in parts {
        for c in text.chars() {
            if c == '\n' {
                rows.push(std::mem::take(&mut row));
                used = 0;
                continue;
            }
            let w = c.width().unwrap_or(0);
            if used + w > width && !row.is_empty() {
                rows.push(std::mem::take(&mut row));
                used = 0;
            }
            match row.last_mut() {
                Some((last, piece)) if *last == tag => piece.push(c),
                _ => row.push((tag, c.to_string())),
            }
            used += w;
        }
    }
    rows.push(row);
    rows
}
```

### Why tags

The text in the live view isn't one colour. A piece might be the client's
text, a header name, or a keyword, and each is drawn differently (chapter
23). The input to `wrap_tagged` is a list of `(tag, text)` pairs, where
`tag` says how to style that text. Wrapping must split pieces across rows
without losing their tags:

```text
input  [(1, "abc"), (2, "defg")]      width 5

row 1: (1,"abc") (2,"de")             5 columns used
row 2: (2,"fg")                       the tag-2 piece continues
```

`wrap_tagged` doesn't know what a tag means. Its type parameter `T` only
needs two abilities, written as **trait bounds** after the colon:

- **`Copy`**, so the tag can be duplicated when a piece is split across two
  rows (`for &(tag, text) in parts` copies it out of the slice);
- **`PartialEq`**, so `*last == tag` can check whether the next character
  continues the previous piece or starts a new one.

The live view uses `(Option<Side>, Mark)` as the tag. Plain `wrap` uses
`()`, the **unit type**, which has exactly one value and so carries no
information. Then it throws the tags away. Writing `wrap` on top of
`wrap_tagged` means there is one wrapping algorithm, not two that could
disagree.

### Columns, not characters

`c.width()` comes from the `unicode-width` crate's `UnicodeWidthChar` trait.
It returns how many terminal columns a character takes: 1 for `a`, 2 for
`世` and most emoji (East Asian wide characters), 0 for combining accents,
and `None` for control characters, which `unwrap_or(0)` counts as 0. Counting
`char`s instead would let a row of Chinese text be twice as wide as the box.

### The loop

For each character:

1. **`\n`** ends the current row. **`std::mem::take(&mut row)`** moves the
   row's contents out and leaves an empty `Vec` in its place, so `row` can be
   reused without cloning.
2. If the character **doesn't fit** (`used + w > width`), the current row is
   finished first. The `&& !row.is_empty()` part handles a character wider
   than the whole box, such as `世` in a box one column wide: it goes on a row
   by itself rather than producing an endless series of empty rows.
3. The character is **added**. If the row's last piece has the same tag, the
   character is appended to it (`piece.push(c)`); otherwise a new piece
   starts. `last_mut()` returns a mutable reference to the last element, and
   the pattern `Some((last, piece))` destructures it into references to its
   two fields.

At the end, the last row is pushed even if it's empty, so text ending in
`\n` produces an empty final row, the same as a line break at the end of a
file. A width of 0 returns no rows at all: there's nowhere to draw.

## Tests

The plain-line tests build a packet with the helpers from chapter 14,
render it into a `Vec<u8>`, and compare the exact text:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/lines.rs#L11-L58"><code>tests/render/lines.rs</code></a></p>

```rust
fn at(micros: u64) -> Option<SystemTime> {
    Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_micros(micros))
}

fn render(link_type: LinkType, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let packet = Packet::parse(link_type, bytes)?;
    let mut out = Vec::new();
    Lines::new(&mut out).packet(at(0), 99, &packet, None)?;
    Ok(String::from_utf8(out)?)
}

fn tcp_line(flags: u8) -> Result<String, Box<dyn Error>> {
    let tcp = common::tcp(51000, 80, flags, &[]);
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);
    render(LinkType::Raw, &ip)
}

#[test]
fn test_line_ipv4_tcp_ok() -> Result<(), Box<dyn Error>> {
    let line = tcp_line(0x02)?;

    assert_eq!(
        line,
        "0.000000 10.0.0.1:51000 > 10.0.0.2:80 TCP [S] len 99\n"
    );
    Ok(())
}

#[test]
fn test_line_ipv6_udp_brackets_ok() -> Result<(), Box<dyn Error>> {
    let udp = common::udp(5353, 53, b"q");
    let ip = common::ipv6(17, Ipv6Addr::LOCALHOST, "2001:db8::1".parse()?, &udp);

    let line = render(LinkType::Raw, &ip)?;

    assert_eq!(line, "0.000000 [::1]:5353 > [2001:db8::1]:53 UDP len 99\n");
    Ok(())
}

#[test]
fn test_line_tcp_flags_order_ok() -> Result<(), Box<dyn Error>> {
    assert!(tcp_line(0x12)?.contains("TCP [SA]"));
    assert!(tcp_line(0x18)?.contains("TCP [PA]"));
    assert!(tcp_line(0x11)?.contains("TCP [FA]"));
    assert!(tcp_line(0x04)?.contains("TCP [R]"));
    assert!(tcp_line(0xff)?.contains("TCP [FSRPAUEW]"));
    Ok(())
}
```

`at` makes timestamps from a fixed point (1,700,000,000 seconds after 1970)
plus some microseconds, so tests don't depend on the clock. `0xff` sets all
eight flags and checks the whole table in one line, in order.

The time trace above is a real test, and so is the write failure:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/lines.rs#L184-L249"><code>tests/render/lines.rs</code></a></p>

```rust
#[test]
fn test_line_time_relative_to_first_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    let mut out = Vec::new();
    let mut lines = Lines::new(&mut out);

    lines.packet(at(5_000_000), 1, &packet, None)?;
    lines.packet(at(6_500_001), 1, &packet, None)?;
    lines.packet(at(4_999_999), 1, &packet, None)?;
    lines.packet(None, 1, &packet, None)?;

    let text = String::from_utf8(out)?;
    let times: Vec<&str> = text.lines().filter_map(|l| l.split(' ').next()).collect();
    assert_eq!(times, ["0.000000", "1.500001", "-0.000001", "?"]);
    Ok(())
}

#[test]
fn test_line_untimed_first_does_not_set_start_ok() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    let mut out = Vec::new();
    let mut lines = Lines::new(&mut out);

    lines.packet(None, 1, &packet, None)?;
    lines.packet(at(7), 1, &packet, None)?;

    let text = String::from_utf8(out)?;
    let times: Vec<&str> = text.lines().filter_map(|l| l.split(' ').next()).collect();
    assert_eq!(times, ["?", "0.000000"]);
    Ok(())
}

#[test]
fn test_line_bad_packet_ok() -> Result<(), Box<dyn Error>> {
    let err = YeyoError::Truncated {
        layer: Layer::Tcp,
        needed: 20,
        got: 4,
    };
    let mut out = Vec::new();

    Lines::new(&mut out).bad(at(0), 58, &err)?;

    assert_eq!(
        String::from_utf8(out)?,
        "0.000000 bad packet: truncated TCP header: needed 20 bytes, got 4, len 58\n"
    );
    Ok(())
}

#[test]
fn test_line_write_failure_err() -> Result<(), Box<dyn Error>> {
    let ip = common::ipv4(47, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    let mut full = [0u8; 4];

    let result = Lines::new(&mut full[..]).packet(at(0), 1, &packet, None);

    assert_eq!(
        result.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::WriteZero)
    );
    Ok(())
}
```

- **Protocol 47** (GRE, Generic Routing Encapsulation) has no parser in yeyo, so it's a packet with an IP
  header and `Transport::Other`: the shortest valid packet to time.
- **The untimed-first test** checks rule 1 of `elapsed`: a `None` before
  any timed packet doesn't become the start, so the next packet, at 7 µs,
  still prints `0.000000`.
- **The write failure** uses a third `Write` type: `&mut [u8]`, a fixed
  four-byte buffer. Writing more than fits returns `ErrorKind::WriteZero`.
  The test checks that `packet` passes the error up rather than ignoring or
  panicking. `map_err(|e| e.kind())` turns the `io::Error`, which can't be
  compared with `==`, into its `ErrorKind`, which can.

`tests/render/lines.rs` also covers every other branch of `layers`: unknown
protocols, ICMP echo and unknown ICMP types, ICMPv6, ARP requests, replies
and other operations, later fragments, non-IP Ethernet frames, and `[cut]`
on four kinds of cut packet.

The text helpers are tested directly:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/text.rs#L16-L59"><code>tests/render/text.rs</code></a></p>

```rust
#[test]
fn test_printable_lone_cr_hidden_ok() {
    assert_eq!(printable(b"a\rb"), "a.b");
    assert_eq!(printable(b"a\r"), "a.");
}

#[test]
fn test_printable_tab_expanded_ok() {
    assert_eq!(printable(b"a\tb"), "a    b");
}

#[test]
fn test_printable_escape_sequence_neutralised_ok() {
    let text = printable(b"\x1b[2J\x1b]0;pwned\x07hi");

    assert_eq!(text, ".[2J.]0;pwned.hi");
    assert!(!text.contains('\x1b'));
}

#[test]
fn test_printable_control_bytes_hidden_ok() {
    assert_eq!(printable(&[0x00, 0x08, 0x7f, b'x']), "...x");
}

#[test]
fn test_printable_c1_controls_hidden_ok() {
    assert_eq!(printable("a\u{9b}b\u{85}c".as_bytes()), "a.b.c");
}

#[test]
fn test_printable_invalid_utf8_hidden_ok() {
    assert_eq!(printable(&[b'a', 0xff, b'b', 0xc3]), "a.b.");
}

#[test]
fn test_printable_unicode_kept_ok() {
    assert_eq!(printable("héllo 世界 🦀".as_bytes()), "héllo 世界 🦀");
}

#[test]
fn test_printable_bidi_override_hidden_ok() {
    assert_eq!(printable("user\u{202e}gpj.exe".as_bytes()), "user.gpj.exe");
    assert_eq!(printable("a\u{2066}b\u{200f}c".as_bytes()), "a.b.c");
}
```

- `\x1b[2J` is the "clear screen" sequence; the test sends it together with
  the title sequence traced above.
- `"a\r"`: a CR at the very end has nothing to peek at, `peek()` returns
  `None`, the guard fails, and it's hidden.
- `0xc3` alone is the first byte of a two-byte UTF-8 character with its
  second byte missing; `from_utf8_lossy` replaces it with U+FFFD, which then
  becomes `.`.
- The Unicode test is the other half of the promise: hiding too much would
  make yeyo useless for non-English traffic.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/text.rs#L121-L164"><code>tests/render/text.rs</code></a></p>

```rust
#[test]
fn test_wrap_tagged_tag_crosses_row_break_ok() {
    let rows = wrap_tagged(&[(1, "abc"), (2, "defg")], 5);

    assert_eq!(
        rows,
        [
            vec![(1, "abc".to_string()), (2, "de".to_string())],
            vec![(2, "fg".to_string())],
        ]
    );
}

#[test]
fn test_wrap_tagged_newline_inside_part_ok() {
    let rows = wrap_tagged(&[(1, "a\nb"), (2, "c\n")], 10);

    assert_eq!(
        rows,
        [
            vec![(1, "a".to_string())],
            vec![(1, "b".to_string()), (2, "c".to_string())],
            vec![],
        ]
    );
}

#[test]
fn test_wrap_tagged_empty_parts_ok() {
    let rows = wrap_tagged::<u8>(&[], 10);

    assert_eq!(rows, [Vec::<(u8, String)>::new()]);
}

#[test]
fn test_human_bytes_boundaries_ok() {
    assert_eq!(human_bytes(0), "0 B");
    assert_eq!(human_bytes(1023), "1023 B");
    assert_eq!(human_bytes(1024), "1.0 KiB");
    assert_eq!(human_bytes(1536), "1.5 KiB");
    assert_eq!(human_bytes(1024 * 1024 - 1), "1.0 MiB");
    assert_eq!(human_bytes(1024 * 1024), "1.0 MiB");
    assert_eq!(human_bytes(u64::MAX), "16.0 EiB");
}
```

The second wrap test shows the trailing empty row from `"c\n"`. The third
needs `::<u8>`, which names the type parameter explicitly (the `::<>`
syntax is nicknamed the "turbofish"), because an empty slice gives
the compiler no way to infer `T`. `1024 * 1024 - 1` is the rounding case
the 1023.95 threshold exists for.

## What to take away

- yeyo picks the renderer by asking whether stdout is a terminal; `--json` is
  the one thing it has to be told. No trait: one `if`.
- `Lines<W: Write>` writes anywhere, so tests render into a `Vec<u8>` and
  check the exact text.
- Edges make it a tool: an untimed packet prints `?`, time going backwards
  prints a minus sign, and a closed pipe ends quietly.
- One `summary` line per packet, shared by both renderers, built by walking
  the layers outside in.
- JSON output is one complete object per line, and every string in it is quoted
  so captured text can't break out of its field.
- Every payload goes through `printable`, which hides control characters,
  lone CRs and bidirectional overrides, and keeps every real letter.
- `wrap_tagged` wraps by terminal columns and keeps each piece's tag, so
  colours survive line breaks.

## Try it

1. What does the summary show for TCP flag bytes `0x11`, `0x29` and `0x00`?
2. What does `human_bytes` return for 1023, 2048 and 1,048,575?
3. What does `printable(b"a\r\nb\x1b[2J")` return? And `printable(b"x\ry")`?
4. `yeyo -r big.pcap | head -3`. Why does yeyo exit quietly, and does a `-w`
   savefile still get flushed?
5. Three packets arrive stamped 10 s, (no timestamp), 9 s. What does
   `elapsed` print for each?
6. A server sends the header `X: a","src":"1.2.3.4`. What does `quote` write
   for its value, and what would happen without it?
7. Why are `show_tui` and `print_lines` two functions instead of two
   implementations of one `Renderer` trait?

<details>
<summary>Answers</summary>

1. `0x11` = FIN + ACK: `FA`. `0x29` = FIN + PSH + URG: `FPU`. `0x00`:
   `none`.
2. `1023 B`, `2.0 KiB`, `1.0 MiB` (1023.999 KiB crosses the 1023.95
   threshold).
3. `"a\nb.[2J"`: CRLF becomes LF, and ESC becomes `.`. `"x.y"`: a lone CR
   is hidden, since it could move the cursor.
4. The write fails with `BrokenPipe`, which `print_lines` treats as the
   reader saying "enough" and returns `Ok(())`. `main` then runs
   `feed.finish()` as usual, which flushes the savefile.
5. `0.000000`, `?` (and the start stays at 10 s), `-1.000000`.
6. `"a\",\"src\":\"1.2.3.4"`: one string. Without the escapes, the object
   would hold a second `src` field that the sender chose.
7. They need different arguments, and `main` calls each in one place. A
   trait would force one signature, and one side would ignore half of it.

</details>

<div class="next">

Next: [The live view](live-view.md), the full-screen renderer.

</div>
