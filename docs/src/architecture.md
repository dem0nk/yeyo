# Architecture

A map of yeyo's code for contributors. For setup, checks and conventions, see
[CONTRIBUTING.md](https://github.com/dem0nk/yeyo/blob/master/CONTRIBUTING.md).
For a chapter-by-chapter explanation of every module, with the code, see the
book [*Building yeyo*](https://dem0nk.github.io/yeyo/book/).

## The pipeline

yeyo is a linear pipeline. Each stage does one job and passes typed data to the
next. `render` never talks to libpcap, and `packet` never knows libpcap exists.

```
capture  →  packet  →  dissect  →  filter  →  render
```

| Stage   | Module         | Responsibility                                                     |
|---------|----------------|--------------------------------------------------------------------|
| capture | `src/capture`  | Open an interface or file with libpcap, apply the BPF filter, save with `-w`, run on its own thread |
| packet  | `src/packet`   | Parse raw bytes: Ethernet/VLAN, loopback, raw IP, Linux cooked, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6, ARP |
| dissect | `src/dissect`  | Parse payloads: HTTP/1.x requests and responses, urlencoded forms, DNS, the TLS ClientHello's server name |
| filter  | `src/filter`   | Lex, parse and evaluate `-Y` display-filter expressions            |
| render  | `src/render`   | The live TUI (ratatui) with keyword highlighting, or one line of text or JSON per packet |

`main.rs` parses the arguments and wires the stages together. Errors for every
stage live in one `YeyoError` type in `src/error.rs`.

## How a packet flows

```
          raw bytes off the wire (or from a .pcap file)
                  │
   capture ───────┤  libpcap + optional BPF filter; worker thread → channel
                  ▼
   packet  ───────┤  [link][IP / ARP][TCP/UDP/ICMP ..][payload]  → Packet
                  ▼
   dissect ───────┤  puts TCP streams back in order; finds HTTP, DNS or a
                  │  TLS ClientHello → App. Sees every packet, shown or not
                  ▼
   filter  ───────┤  does it match the -Y expression?  yes / no
                  ▼
   render  ───────┤  TUI: packet list, payload, conversation stream
                  │  or:  one summary line or JSON object per packet
                  ▼
                screen
```

- **Threads.** Capture runs on its own thread and sends frames over a bounded
  channel (4096 frames). The TUI drains the channel between redraws (about 10
  per second) and handles keys in the same loop, so a flood of packets can't
  block quitting.
- **Borrowed parsing.** A `Packet<'a>` and an `Http<'a>` point into the
  captured bytes instead of copying them.
- **History.** The TUI keeps the newest 50,000 raw frames, up to 64 MiB, and
  parses only the rows on screen. Changing the filter replays them.
- **Conversations.** The TUI keeps a table of the 128 most recent TCP/UDP
  conversations. Each is keyed so that both directions share one entry, and
  each keeps up to 64 KiB of text. Following a conversation copies that
  history, so later eviction doesn't affect what you're watching.

## Design conventions

- **Errors are values.** Fallible functions return `Result<T, YeyoError>`.
  `main` is the only place that prints an error and picks the exit code.
- **No unsafe, no pointer casts.** Byte buffers are parsed as bounds-checked
  `&[u8]` slices. A short packet is a `Truncated` error, a nonsensical one is
  `Malformed`. Neither crashes yeyo; property tests feed the parser random and
  mutated bytes to check this.
- **Bounded work on hostile input.** HTTP headers (64), form pairs (64), filter
  length (1024) and nesting (32), the stream (64 KiB), the conversation
  table (128) and keywords (100,000, from a file of at most 10 MiB) all have
  caps.
- **Streams don't trust the capture.** Each direction of a TCP connection is put
  in sequence order. Repeated bytes are dropped, early segments wait for the ones
  before them, and a gap is given up on when the receiver acknowledges the
  missing bytes, when the connection resets, or when 256 KiB are waiting. At
  most 1024 directions and 16 MiB are held in total.
- **One pass for every keyword.** All keywords are compiled into a single
  [Aho-Corasick](https://docs.rs/aho-corasick) automaton at startup, so
  highlighting costs one scan of the text however many keywords there are.
  The keyword list window draws only its visible rows.
- **Untrusted text is cleaned.** Control and bidirectional-override characters
  in payloads, hostnames and filter text are shown as `.`, so captured data
  can't take over the terminal.
- **Packets are data, not side effects.** Parsing builds a `Packet`; only the
  render stage produces output.

## Repo layout

```
yeyo/
├── Cargo.toml
├── install.sh           # one-line installer for Linux and macOS
├── install.ps1          # one-line installer for Windows
├── src/
│   ├── lib.rs           # declares the modules
│   ├── main.rs          # CLI args, wiring, running
│   ├── error.rs         # YeyoError and Layer
│   ├── capture/         # device.rs, feed.rs (thread), frame.rs, options.rs, stats.rs
│   ├── packet/          # ethernet, cooked, ipv4, ipv6, tcp, udp, icmp, arp, link
│   ├── dissect/         # http.rs, form.rs, dns.rs, tls.rs;
│   │                    # order.rs, head.rs, streams.rs (TCP reassembly)
│   ├── filter/          # lexer.rs, parser.rs, eval.rs
│   └── render/          # tui.rs, lines.rs, json.rs, summary.rs, stream.rs,
│                        # history.rs, packets.rs, detail.rs, prompt.rs, clock.rs,
│                        # conversations.rs, picker.rs, highlight.rs,
│                        # keywords.rs, wordlist.rs, text.rs, theme.rs
├── tests/               # one folder per module (tests/packet/, tests/filter/, …),
│                        # shared helpers in tests/common/
├── docs/                # this documentation (mdBook)
└── .github/workflows/   # lint, release builds, installer tests and the docs site
```

## Known limits

- IP fragments aren't reassembled. TCP streams are.
- HTTP bodies aren't collected: only the part that arrives with the end of the
  headers belongs to the message.
- HTTP/1.x only; HTTPS payloads are encrypted and show as unreadable text.
- ARP is parsed for Ethernet/IPv4 only.
- Link types: Ethernet, BSD loopback, raw IP, Linux cooked (SLL, SLL2).
