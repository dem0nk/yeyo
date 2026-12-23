# Conversations and following

On a busy network, the stream box mixes text from every connection at once:
a web page loading, a package update, a chat client. To read one exchange,
such as a login request and its response, the user presses `f`, picks a
conversation from a list, and from then on the stream box shows only that
conversation, with the client's text in one colour and the server's in
another.

Everything in this chapter is a small data structure with a hard rule
attached: a key that's the same in both directions, a table that never holds
more than 128 entries, a stream that never holds more than 64 KiB. The rules
are what let yeyo run for days on a busy network, or through a port scan,
without its memory growing.

This chapter covers the data behind that: how packets are grouped into
conversations, how yeyo decides which side is the client, how memory stays
bounded, and how following works, including following every connection to a
server at once.

## What a conversation is

A TCP connection, or an exchange of UDP datagrams, is identified by four
values plus the protocol: the two IP addresses and the two ports. Chapter 12
introduced `Endpoints`, which a TCP or UDP packet provides:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L104-L113"><code>src/packet/mod.rs</code></a></p>

```rust
/// Protocol and socket addresses of a TCP or UDP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoints {
    /// IP protocol number: 6 for TCP, 17 for UDP.
    pub protocol: u8,
    /// Source address and port.
    pub src: SocketAddr,
    /// Destination address and port.
    pub dst: SocketAddr,
}
```

A request and its reply have their endpoints the other way round:

```text
request   10.0.0.1:51000 ─▶ 10.0.0.2:80      src = client, dst = server
reply     10.0.0.2:80    ─▶ 10.0.0.1:51000   src = server, dst = client
```

Both belong to one conversation, so the key that identifies a conversation
must be the same for both directions. How do you make two different pairs
give the same key? Put them in a fixed order: smaller endpoint first. That's
the whole trick behind `Key`.

### `Key`: both directions, one key

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/conversations.rs#L7-L44"><code>src/render/conversations.rs</code></a></p>

```rust
// Bounds memory when scanning traffic opens many short-lived connections.
const MAX_CONVERSATIONS: usize = 128;
const PROTO_TCP: u8 = 6;

/// Identifies a conversation in either direction: protocol plus both endpoints, sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key {
    protocol: u8,
    a: SocketAddr,
    b: SocketAddr,
}

impl Key {
    /// Builds the key for a packet's endpoints; both directions give the same key.
    pub fn new(endpoints: Endpoints) -> Self {
        // Sorting the endpoints gives both directions the same key.
        let (a, b) = if endpoints.src <= endpoints.dst {
            (endpoints.src, endpoints.dst)
        } else {
            (endpoints.dst, endpoints.src)
        };
        Self {
            protocol: endpoints.protocol,
            a,
            b,
        }
    }

    /// IP protocol number: 6 for TCP, 17 for UDP.
    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    /// `"TCP"` or `"UDP"`.
    pub fn protocol_name(&self) -> &'static str {
        protocol_name(self.protocol)
    }
}
```

`Key::new` puts the smaller endpoint in `a` and the larger in `b`.
`SocketAddr` implements `Ord`, a total order: IPv4 addresses sort before
IPv6, then by address, then by port. Whichever direction a packet travels,
sorting gives the same pair:

```text
request  src 10.0.0.1:51000, dst 10.0.0.2:80   src ≤ dst ─▶ a = 10.0.0.1:51000, b = 10.0.0.2:80
reply    src 10.0.0.2:80,    dst 10.0.0.1:51000 src > dst ─▶ a = 10.0.0.1:51000, b = 10.0.0.2:80
                                                             same key
```

The key says nothing about which side is the client: `a` is just the
smaller address. Roles are stored separately (below).

The protocol is part of the key, so a TCP and a UDP exchange between the same
two ports are two conversations.

`Key` derives `Hash` and `Eq`, the two traits a `HashMap` key needs: `Hash`
to choose a bucket and `Eq` to compare keys in the same bucket. It derives
`Copy` because it's small (one byte plus two socket addresses) and is passed
around constantly. Its fields are private, so a `Key` can only be made with
`new`, and so is always sorted.

## `Conversation` and roles

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/conversations.rs#L122-L167"><code>src/render/conversations.rs</code></a></p>

```rust
/// One conversation: its roles, counters and recent text.
#[derive(Debug)]
pub struct Conversation {
    client: SocketAddr,
    server: SocketAddr,
    packets: u64,
    bytes: u64,
    first_seen: u64,
    last_active: u64,
    stream: Stream,
}

impl Conversation {
    /// The endpoint that opened it: the SYN sender, else the first one seen.
    pub fn client(&self) -> SocketAddr {
        self.client
    }

    /// The other endpoint.
    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Packets seen.
    pub fn packets(&self) -> u64 {
        self.packets
    }

    /// Bytes seen on the wire.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Recent payload text, up to 64 KiB.
    pub fn stream(&self) -> &Stream {
        &self.stream
    }

    fn side(&self, src: SocketAddr) -> Side {
        if src == self.client {
            Side::Client
        } else {
            Side::Server
        }
    }
}
```

The fields are private and read through methods, so code outside the module
can't change a conversation's counters or roles. `first_seen` and
`last_active` aren't times: they are values of a counter (below).

### Who is the client

The roles are decided once, from the first packet yeyo sees of the
conversation:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/conversations.rs#L266-L277"><code>src/render/conversations.rs</code></a></p>

```rust
fn roles(packet: &Packet<'_>, endpoints: Endpoints) -> (SocketAddr, SocketAddr) {
    match &packet.transport {
        Some(Transport::Tcp(tcp))
            // A SYN+ACK comes from the server. Otherwise the first sender is assumed to be the
            // client, which is right for any conversation seen from its start.
            if tcp.flags.contains(TcpFlags::SYN) && tcp.flags.contains(TcpFlags::ACK) =>
        {
            (endpoints.dst, endpoints.src)
        }
        _ => (endpoints.src, endpoints.dst),
    }
}
```

A TCP connection opens with a **handshake** of three packets (chapter 12):

```text
client                 server
  │ ── SYN ──────────▶   │     "I want to connect"
  │ ◀──────── SYN+ACK ── │     "accepted"
  │ ── ACK ──────────▶   │
```

The rule follows from that:

| First packet seen       | Sent by       | So the client is |
|-------------------------|---------------|------------------|
| SYN (without ACK)       | the client    | the sender       |
| SYN+ACK                 | the server    | the receiver     |
| anything else, any UDP  | unknown       | the sender, assumed |

The SYN+ACK case matters when the capture starts between the first two
packets of the handshake, which happens often on a busy connection. The last
row is a guess: a capture that starts in the middle of a long TCP connection
may see the server's packet first, and then the roles are swapped. For UDP
there's no handshake to go on. The comment in the code states the
assumption, and the guess is right for every conversation seen from its
start.

The match arm has a guard split over several lines, with a comment between
the pattern and the `if`. That's ordinary Rust: comments can go anywhere
whitespace can.

`contains(SYN) && contains(ACK)` checks both flags are set; other flags such
as ECE may be set too, which is still a SYN+ACK.

## `Conversations`: a bounded table

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/conversations.rs#L169-L264"><code>src/render/conversations.rs</code></a></p>

```rust
/// The most recent TCP/UDP conversations, at most 128; the quietest is dropped first.
#[derive(Debug, Default)]
pub struct Conversations {
    map: HashMap<Key, Conversation>,
    clock: u64,
}

impl Conversations {
    /// Counts a TCP or UDP packet in its conversation; [`append`](Self::append) adds its text.
    ///
    /// Returns the conversation key and the sender's side, or `None` for packets
    /// without ports.
    pub fn record(&mut self, packet: &Packet<'_>, len: u32) -> Option<(Key, Side)> {
        let endpoints = packet.endpoints()?;
        let key = Key::new(endpoints);
        if !self.map.contains_key(&key) && self.map.len() >= MAX_CONVERSATIONS {
            self.evict_quietest();
        }
        self.clock += 1;
        let clock = self.clock;
        let conversation = self.map.entry(key).or_insert_with(|| {
            let (client, server) = roles(packet, endpoints);
            Conversation {
                client,
                server,
                packets: 0,
                bytes: 0,
                first_seen: clock,
                last_active: 0,
                stream: Stream::default(),
            }
        });
        conversation.packets += 1;
        conversation.bytes += u64::from(len);
        conversation.last_active = clock;
        let side = conversation.side(endpoints.src);
        Some((key, side))
    }

    /// Appends text a sender's stream released later, without counting a packet.
    ///
    /// Returns the conversation key and the sender's side, or `None` if the
    /// conversation is no longer kept.
    pub fn append(&mut self, sender: Endpoints, text: &str) -> Option<(Key, Side)> {
        let key = Key::new(sender);
        let conversation = self.map.get_mut(&key)?;
        let side = conversation.side(sender.src);
        conversation.stream.push(Some(side), text.to_string());
        Some((key, side))
    }

    /// The conversation with this key, if it is still kept.
    pub fn get(&self, key: &Key) -> Option<&Conversation> {
        self.map.get(key)
    }

    /// Keys of all conversations, most recently active first.
    pub fn recent(&self) -> Vec<Key> {
        let mut entries: Vec<(&Key, &Conversation)> = self.map.iter().collect();
        entries.sort_by_key(|(_, conversation)| std::cmp::Reverse(conversation.last_active));
        entries.into_iter().map(|(key, _)| *key).collect()
    }

    /// Conversations a target follows, oldest first.
    pub fn matching(&self, target: &Target) -> Vec<&Conversation> {
        let mut found: Vec<&Conversation> = self
            .map
            .iter()
            .filter(|(key, _)| target.matches(key))
            .map(|(_, conversation)| conversation)
            .collect();
        found.sort_by_key(|conversation| conversation.first_seen);
        found
    }

    /// Number of conversations kept.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether no conversation is kept.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn evict_quietest(&mut self) {
        let quietest = self
            .map
            .iter()
            .min_by_key(|(_, conversation)| conversation.last_active)
            .map(|(key, _)| *key);
        if let Some(key) = quietest {
            self.map.remove(&key);
        }
    }
}
```

**`HashMap<Key, Conversation>`** maps each key to its conversation. Looking
up a key takes about the same time however many entries there are, which
matters because `record` runs for every TCP and UDP packet.

### A counter instead of a clock

`clock` counts packets recorded. Each packet gets the next number, which is
stored as the conversation's `last_active`, and, for a new conversation, as
`first_seen`. Comparing two numbers tells which packet came later. The
real time isn't needed for that, and a counter has two advantages: no system
call to read the time, and no two packets with the same value. Two packets
captured in the same microsecond would have equal timestamps but always get
different counter values.

### `record`, step by step

```text
packet.endpoints()?      no ports (ICMP, ARP, …) ─▶ return None
key = Key::new(…)
new key and table full?  ─▶ evict the quietest conversation
clock += 1
entry(key).or_insert_with(new conversation, roles decided here)
packets += 1, bytes += len, last_active = clock
side = client or server, by comparing the sender with the stored client
return Some((key, side))
```

**`entry(key).or_insert_with(…)`** is the entry API of `HashMap`. `entry`
looks the key up once and returns a handle to its slot; `or_insert_with`
returns a mutable reference to the value there, first running the closure to
create it if the slot was empty. The closure runs only for a new
conversation, so `roles` is called once per conversation, on its first
packet, and never changes afterwards. Checking with `get` and then inserting
would look the key up twice.

**Evicting before inserting.** The table holds at most 128 conversations.
When a packet starts a new one and the table is full, one is removed first.
The `!self.map.contains_key(&key)` check matters: a packet for a
conversation already in the table must not evict anything, even when the
table is full.

### `append`: text comes separately

`record` counts a packet but doesn't take its text, because the two don't arrive
together. A TCP packet that comes early is counted at once, and its bytes wait
until the ones before them are there (chapter 17). They may be released by a
packet from the *other* side: an acknowledgement shows that the missing bytes
will never come.

So `append` takes the **sender** of the text, not the packet that released it.
It uses `get_mut`, not `entry`: text alone never starts a conversation. If the
table has dropped the conversation in the meantime, `append` returns `None` and
the text isn't stored there.

### Why 128, and why the quietest

The comment on `MAX_CONVERSATIONS` gives the reason for a limit: a port scan
sends one packet to each of thousands of ports, and each one starts a
"conversation". Without a limit, a scan would fill memory with conversations
of one packet each, each with its own stream.

`evict_quietest` removes the conversation whose `last_active` is lowest: the
one that has gone longest without a packet. A long-running conversation that
is still active, such as the one the user cares about, keeps getting new
`last_active` values and survives a scan, while the scan's one-packet
conversations become the quietest as soon as newer ones arrive.

```text
table full (128). A scan packet arrives for a new port:

conversation           last_active
10.0.0.1:51000 ↔ :80   9_431         (still active)
10.0.0.9:1     ↔ :80   9_300   ◀── smallest: removed
10.0.0.9:2     ↔ :80   9_301
…
```

`min_by_key` walks all 128 entries to find the smallest. A structure that
kept entries sorted by activity could find it faster, but with 128 entries,
a scan is a few hundred nanoseconds, and it runs only when a new
conversation arrives into a full table.

Evicting the oldest conversation instead would be wrong: it would remove a
long-lived connection the user is reading, just because it started first.

### Listing conversations

- **`recent`** returns every key, most recently active first. The picker
  shows conversations in this order. `std::cmp::Reverse` wraps a value and
  reverses its ordering, so sorting by `Reverse(last_active)` sorts from the
  highest to the lowest.
- **`matching`** returns the conversations a `Target` follows (below),
  oldest first by `first_seen`, so their text can be joined in the order the
  conversations started.

Both start from `self.map.iter()`, which yields entries in an arbitrary
order (a `HashMap` doesn't keep insertion order), and then sort. Without the
sort, the picker's order would change from run to run.

## `Stream`: text with a cap

Each conversation keeps its recent payload text, and the view keeps one more
for the live stream box:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/stream.rs#L1-L91"><code>src/render/stream.rs</code></a></p>

```rust
use std::collections::VecDeque;

// Keeps memory and redraw time bounded on long captures.
const STREAM_LIMIT: usize = 64 * 1024;

/// Which end of a conversation sent some text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The side that opened the conversation.
    Client,
    /// The other side.
    Server,
}

#[derive(Debug)]
struct Chunk {
    side: Option<Side>,
    text: String,
}

/// Payload text in the order it was added, tagged by side, keeping the last 64 KiB.
#[derive(Debug, Default)]
pub struct Stream {
    chunks: VecDeque<Chunk>,
    len: usize,
}

impl Stream {
    /// Appends text from one side, dropping the oldest text past the cap; empty text is ignored.
    pub fn push(&mut self, side: Option<Side>, text: String) {
        if text.is_empty() {
            return;
        }
        self.len += text.len();
        self.chunks.push_back(Chunk { side, text });
        self.trim();
    }

    /// Removes all text.
    pub fn clear(&mut self) {
        self.chunks.clear();
        self.len = 0;
    }

    /// Bytes of text held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no text is held.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// All text, joined.
    pub fn text(&self) -> String {
        self.chunks
            .iter()
            .map(|chunk| chunk.text.as_str())
            .collect()
    }

    /// Each chunk with its side, oldest first.
    pub fn parts(&self) -> Vec<(Option<Side>, &str)> {
        self.chunks
            .iter()
            .map(|chunk| (chunk.side, chunk.text.as_str()))
            .collect()
    }

    fn trim(&mut self) {
        while self.len > STREAM_LIMIT {
            let excess = self.len - STREAM_LIMIT;
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            if front.text.len() <= excess {
                self.len -= front.text.len();
                self.chunks.pop_front();
            } else {
                let mut cut = excess;
                // Never cut inside a multi-byte character.
                while !front.text.is_char_boundary(cut) {
                    cut += 1;
                }
                front.text.drain(..cut);
                self.len -= cut;
            }
        }
    }
}
```

A stream is a queue of **chunks**, each a piece of text tagged with the side that
sent it. TCP text is added in the order it was sent, each byte once, because the
dissector puts it in order first. `Option<Side>` allows untagged text: the view
uses it for the live stream when the conversation is no longer in the table.

**`VecDeque`** is a double-ended queue: a growable ring buffer that can add
and remove at both ends in constant time. New text goes on the back with
`push_back`; old text comes off the front with `pop_front`. A `Vec` can only
remove from the front by shifting every other element down.

`len` keeps the total size in bytes, updated on every change, so `trim`
doesn't have to add up all the chunks each time.

### Why 64 KiB

The comment gives two reasons. **Memory**: up to 129 streams exist (128
conversations plus the live one), so the cap bounds stream memory at about
8 MiB, however long the capture runs. **Redraw time**: `draw_stream`
(chapter 23) wraps and highlights the whole shown stream on every draw, ten
times a second. 64 KiB is many screens of text, and still small enough to
wrap and highlight in well under a tick.

### `trim`: dropping the oldest text

The idea is the obvious one, keep the newest 64 KiB, and only one detail
needs care. While the stream is over the limit, `trim` removes text from the
front:

- If the whole first chunk is no bigger than the excess, the chunk is
  dropped.
- Otherwise only the start of the first chunk is cut off, with
  `drain(..cut)`, which removes a range of bytes from a `String`.

```text
LIMIT = 10 (for the example)
chunks ["abcdef", "ghij"] len 10, push "XYZ" ─▶ len 13, excess 3

front "abcdef" (6 > 3) ─▶ cut 3 bytes ─▶ "def"     len 10   done
chunks ["def", "ghij", "XYZ"]
```

**Character boundaries.** A `String` must always be valid UTF-8. A character
like `é` is two bytes, and cutting between them would leave half a character
at the front, which `drain` refuses: it panics if the range doesn't end on a
character boundary. So `cut` moves forward with `is_char_boundary` until it
reaches the start of a character. That may remove up to three bytes more
than needed, leaving the stream slightly under the limit, never over it.

`let Some(front) = … else { break; }` covers a case that can't happen (`len`
above the limit with no chunks) without an `unwrap`.

## Following: `Target`

The view can follow two kinds of thing:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/conversations.rs#L46-L120"><code>src/render/conversations.rs</code></a></p>

```rust
/// What the stream box is following.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// One connection: one client port to one server port.
    Connection {
        /// The connection's key.
        key: Key,
        /// Client endpoint.
        client: SocketAddr,
        /// Server endpoint.
        server: SocketAddr,
    },
    /// Every connection from one client IP to one server port, including new ones.
    Server {
        /// IP protocol number.
        protocol: u8,
        /// Client address, any port.
        client: IpAddr,
        /// Server endpoint.
        server: SocketAddr,
    },
}

impl Target {
    /// Follows exactly this conversation.
    pub fn connection(key: Key, conversation: &Conversation) -> Self {
        Self::Connection {
            key,
            client: conversation.client,
            server: conversation.server,
        }
    }

    /// Follows every connection from this conversation's client IP to its server.
    pub fn server(key: Key, conversation: &Conversation) -> Self {
        Self::Server {
            protocol: key.protocol,
            client: conversation.client.ip(),
            server: conversation.server,
        }
    }

    /// Whether the conversation with this key is followed.
    pub fn matches(&self, key: &Key) -> bool {
        match *self {
            Self::Connection { key: wanted, .. } => *key == wanted,
            Self::Server {
                protocol,
                client,
                server,
            } => {
                let other = if key.a == server {
                    key.b
                } else if key.b == server {
                    key.a
                } else {
                    return false;
                };
                key.protocol == protocol && other.ip() == client
            }
        }
    }

    /// Which side sent a packet: the server endpoint is the server, any other the client.
    pub fn side(&self, endpoints: &Endpoints) -> Side {
        let server = match *self {
            Self::Connection { server, .. } | Self::Server { server, .. } => server,
        };
        if endpoints.src == server {
            Side::Server
        } else {
            Side::Client
        }
    }
}
```

### One connection, or one server

A browser loading a site doesn't use one connection. It opens several, and
opens new ones as old ones close; each has a new client port. Following one
connection (`Enter` in the picker) shows exactly one of them. Following the
**server** (`s` in the picker) shows all of them: every connection from the
same client machine to the same server address and port, including
connections opened *after* the user pressed `s`.

```text
following server: TCP 10.0.0.1 > 10.0.0.2:80

10.0.0.1:51000 ↔ 10.0.0.2:80     ✔  same client IP, same server endpoint
10.0.0.1:51007 ↔ 10.0.0.2:80     ✔  new client port: still followed
10.0.0.1:51000 ↔ 10.0.0.2:443    ✘  other server port
10.0.0.9:51000 ↔ 10.0.0.2:80     ✘  other client machine
UDP 10.0.0.1:51000 ↔ 10.0.0.2:80 ✘  other protocol
```

**`matches`** for a server target finds which end of the key is the server
endpoint, takes the other end, and checks its IP address (ignoring the port)
and the protocol. If neither end is the server endpoint, it's another server
and the answer is `false`. `Key` sorts its endpoints, so the server can be in
`a` or `b`; the code checks both.

`match *self` matches on a copy of the target (`Target` is `Copy`), so the
patterns bind plain values, not references. `key: wanted` in the
`Connection` pattern binds the field `key` to a new name, `wanted`, because
`key` is already the name of the parameter.

**`side`** decides who sent a packet by comparing its source with the server
endpoint. Comparing with the **server** endpoint, not the client, is what
makes server-following work: in a server target, the client has many ports,
but the server endpoint is exactly one address and port. The pattern
`Self::Connection { server, .. } | Self::Server { server, .. } => server`
binds `server` in either variant: an **or-pattern**, allowed because both
alternatives bind the same name with the same type.

A test covers the hardest case for `side`: client and server on the same
machine, `127.0.0.1:51000` talking to `127.0.0.1:8080`. Comparing IP
addresses alone would call every packet a server packet there. Comparing
the full endpoint, address and port, gets it right.

## The picker

`f` opens the picker, a pop-up list of conversations drawn over the view.
This is the picker over chapter 23's screen, after a second client sent a
request and the server sent the first client one more packet (part of a
100 × 24 test terminal):

```text
╭ payload ─────────────────────────────────────────────────────────────────────────────────────────╮
│ HTTP/1.1 200 OK                                                                                  │
│ Content-╭ conversations ───────────────────────────────────────────────────────────────╮         │
│         │ ▶ TCP 10.0.0.1:51000 <> 10.0.0.2:80  3 pkts  273 B                           │         │
╰─────────│   TCP 10.0.0.9:4444 <> 10.0.0.2:80  1 pkts  58 B                             │─────────╯
╭ stream ─╰──────────────────────────────────────────────────────────────────────────────╯─────────╮
```

The pop-up is 80% of the screen wide and as tall as its rows plus the
border, centred; `Clear` blanks the area under it first. The cursor is on
the first client's conversation, which the newest packet belongs to.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/picker.rs#L9-L83"><code>src/render/picker.rs</code></a></p>

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Picker {
    keys: Vec<Key>,
    selected: usize,
}

impl Picker {
    pub(super) fn open(conversations: &Conversations, current: Option<Key>) -> Self {
        let keys = conversations.recent();
        let selected = current
            .and_then(|current| keys.iter().position(|key| *key == current))
            .unwrap_or(0);
        Self { keys, selected }
    }

    pub(super) fn up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub(super) fn down(&mut self) {
        if self.selected + 1 < self.keys.len() {
            self.selected += 1;
        }
    }

    pub(super) fn selected(&self) -> Option<Key> {
        self.keys.get(self.selected).copied()
    }

    pub(super) fn draw(&self, frame: &mut Frame, conversations: &Conversations) {
        let area = popup_area(frame.area(), self.keys.len());
        frame.render_widget(Clear, area);
        let block = panel("conversations");
        if self.keys.is_empty() {
            let empty = Line::styled(
                "no TCP/UDP conversations (ICMP/ARP can't be followed)",
                theme::MUTED,
            );
            frame.render_widget(Paragraph::new(empty).block(block), area);
            return;
        }
        let rows: Vec<Line> = self
            .keys
            .iter()
            .map(|key| row(key, conversations))
            .collect();
        let list = List::new(rows)
            .block(block)
            .highlight_style(theme::SELECTED)
            .highlight_symbol("▶ ")
            .highlight_spacing(HighlightSpacing::Always);
        let mut state = ListState::default().with_selected(Some(self.selected));
        frame.render_stateful_widget(list, area, &mut state);
    }
}

fn row(key: &Key, conversations: &Conversations) -> Line<'static> {
    let Some(conversation) = conversations.get(key) else {
        return Line::styled("(gone)", theme::MUTED);
    };
    Line::from(vec![
        Span::raw(format!("{} ", key.protocol_name())),
        Span::styled(conversation.client().to_string(), theme::CLIENT),
        Span::styled(" <> ", theme::MUTED),
        Span::styled(conversation.server().to_string(), theme::SERVER),
        Span::styled(
            format!(
                "  {} pkts  {}",
                conversation.packets(),
                human_bytes(conversation.bytes())
            ),
            theme::HINT,
        ),
    ])
}
```

Each row shows the protocol, both endpoints in the client and server
colours, and the counters: `pkts` is short for packets, and the size comes
from `human_bytes` (chapter 22).

**A snapshot of keys.** `open` copies the list of keys, in most-recent-first
order, once. Packets keep arriving while the picker is open and the table
keeps changing, but the list doesn't reorder itself under the user's cursor.
The counters in each row are read live from the table when drawing, so they
still go up.

**Preselecting what's on screen.** `current` is the key of the packet whose
payload is shown: the selected one, or the newest. If it's in the list, the cursor starts on it, so
`f` then `Enter` follows the conversation the user is looking at. `position`
returns the index of the first matching element, or `None`; `and_then`
chains the two `Option`s, and `unwrap_or(0)` falls back to the top row,
the most recently active conversation. That fallback applies when that
packet had no ports, such as a `ping`.

**A row that's gone.** A conversation can be evicted while the picker is
open (a port scan starts, say). Its key is still in the snapshot, but
`conversations.get` returns `None`, and `row` draws `(gone)` instead of
failing. Choosing it does nothing (below).

`up` and `down` stop at the ends: `saturating_sub(1)` stops at 0, and `down`
only moves if there's a next row.

**`List` and `ListState`** are ratatui's list widget and its selection
state. `render_stateful_widget` draws a widget that needs extra state; the
list uses it to draw the `▶ ` marker and the highlight on the selected row,
and to scroll so the selected row is visible when the list is taller than
the pop-up. `HighlightSpacing::Always` reserves the marker's width on every
row, so rows don't shift sideways when the selection moves.

## Following, in the view

The parts of `tui.rs` that start, stop and feed a follow:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L707-L750"><code>src/render/tui.rs</code></a></p>

```rust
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
```

### A function as a parameter

`follow_selected` takes `target: fn(Key, &Conversation) -> Target`. That's a
**function pointer** type: the address of a function that takes a `Key` and a
`&Conversation` and returns a `Target`. The key handler passes one of the two
constructors:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L374-L375"><code>src/render/tui.rs</code></a></p>

```rust
                KeyCode::Enter => self.follow_selected(Target::connection),
                KeyCode::Char('s') => self.follow_selected(Target::server),
```

`Target::connection` and `Target::server` are associated functions with
exactly that signature, so their names can be passed as values. All the
work of starting a follow (find the selection, check it still exists, copy
the history, switch mode) is shared, and only "which kind of target" differs.
Without the parameter, there would be two near-identical functions.

### Starting a follow

The three `let … else` lines each handle one way the follow can't start,
and leave the picker open:

| Check                         | Fails when                                  |
|-------------------------------|---------------------------------------------|
| mode is `Picking`             | never, in practice: only the picker calls it |
| a row is selected             | the list is empty                           |
| the conversation still exists | it was evicted while the picker was open (`(gone)`) |

Then **the history is copied**. The followed stream starts with the text the
matching conversations already hold, oldest conversation first, so the user
sees what happened before they pressed `f`. For a server target, that joins
several connections' text in order.

The comment says why it's a copy and not a reference to the conversation's
stream: the table can evict the conversation at any time. If the followed
text lived in the table, a port scan could delete the text the user is
reading. The copy belongs to `Following`, so it lasts as long as the follow
does.

From then on, `View::append` (chapter 23) also adds new text to the followed
stream if `target.matches` its conversation, tagged with `target.side`.

The packet list follows too. `relist` rebuilds it with only the followed
packets, and `go_live` drops any selection, so the user lands on the newest one.

### Stopping, and clearing

`f` while following returns to `Live`; the followed stream is dropped with
the `Following` value, and `relist` brings the other packets back. `f` from live opens the picker.

`c` clears the stream that's **shown**: the followed one while following, the
live one otherwise. Clearing the live stream doesn't clear the
conversations' own streams, so following a conversation after `c` still
shows its full history. Both are tested below.

Both `toggle_follow` and `follow_selected` reset `scroll_top` to `None`: a
new stream starts at its newest text.

### The filter bar

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/tui.rs#L621-L652"><code>src/render/tui.rs</code></a></p>

```rust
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
```

The second row of the filter bar says what is followed, using the same
client and server colours as the stream text, so the colours explain
themselves. A connection is written `client <> server` (one exchange in both
directions); a server follow is written `client > server` with the client as
a bare IP address, since its port varies. While following, the stream box's
border also turns yellow (`draw_stream` in chapter 23).

### Trace: following a login

The user is watching the live view while a client logs in, then a second
client connects. Packets in arrival order:

```text
#  packet                                   live stream    table (key: client)               view
─  ───────────────────────────────────────  ─────────────  ────────────────────────────────  ──────────────────────
1  10.0.0.1:51000 → :80 SYN                 (no payload)   new A: client 10.0.0.1:51000
2  :80 → 10.0.0.1:51000 SYN+ACK             (no payload)   A                                  
3  10.0.0.1:51000 → :80 "POST /login …"     +client text   A stream: [C "POST…"]
4  10.0.0.9:4444 → :80 "GET / …"            +client text   new B: client 10.0.0.9:4444
5  :80 → 10.0.0.1:51000 "HTTP/1.1 302 …"    +server text   A stream: [C "POST…", S "HTTP…"]
   ── user presses f ──
   Picker::open: recent() = [A (active at 5), B (at 4)], current = A ─▶ selected 0
   ── user presses Enter ──
   follow_selected(Target::connection): target = A
   followed stream := A's history: [C "POST…", S "HTTP…"]; list := A's packets 1, 2, 3, 5
6  10.0.0.9:4444 → :80 "GET /x …"           +client text   B                                  not A: not listed
7  10.0.0.1:51000 → :80 "GET /home …"       +client text   A                                  followed stream +[C "GET /home…"]
```

Packets 1 and 2 carry no payload, so `Stream::push` ignores their empty
text, but they still create the conversation and fix its roles: packet 1 is
a SYN, so 10.0.0.1:51000 is the client. Packet 6, from the other client,
reaches the live stream and the table, but not the followed stream, the packet
list or the payload box.

## Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/conversations.rs#L11-L69"><code>tests/render/conversations.rs</code></a></p>

```rust
fn tcp(src: ([u8; 4], u16), dst: ([u8; 4], u16), flags: u8, payload: &[u8]) -> Vec<u8> {
    common::ipv4(6, src.0, dst.0, &common::tcp(src.1, dst.1, flags, payload))
}

fn udp(src: ([u8; 4], u16), dst: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    common::ipv4(17, src.0, dst.0, &common::udp(src.1, dst.1, payload))
}

fn record(
    table: &mut Conversations,
    bytes: &[u8],
    text: &str,
) -> Result<Option<(Key, Side)>, Box<dyn Error>> {
    let packet = Packet::parse(LinkType::Raw, bytes)?;
    let recorded = table.record(&packet, 100);
    if let Some(sender) = packet.endpoints() {
        assert_eq!(table.append(sender, text), recorded);
    }
    Ok(recorded)
}

fn key_of(protocol: u8, src: ([u8; 4], u16), dst: ([u8; 4], u16)) -> Key {
    Key::new(Endpoints {
        protocol,
        src: (src.0, src.1).into(),
        dst: (dst.0, dst.1).into(),
    })
}

#[test]
fn test_key_same_for_both_directions_ok() {
    assert_eq!(key_of(6, CLIENT, SERVER), key_of(6, SERVER, CLIENT));
}

#[test]
fn test_key_differs_by_protocol_ok() {
    assert_ne!(key_of(6, CLIENT, SERVER), key_of(17, CLIENT, SERVER));
}

#[test]
fn test_record_both_directions_one_entry_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();

    let request = record(&mut table, &tcp(CLIENT, SERVER, 0x18, b"GET"), "GET")?;
    let reply = record(&mut table, &tcp(SERVER, CLIENT, 0x18, b"OK"), "OK")?;

    let key = key_of(6, CLIENT, SERVER);
    let conversation = table.get(&key).ok_or("missing conversation")?;
    assert_eq!(table.len(), 1);
    assert_eq!(request, Some((key, Side::Client)));
    assert_eq!(reply, Some((key, Side::Server)));
    assert_eq!(conversation.packets(), 2);
    assert_eq!(conversation.bytes(), 200);
    assert_eq!(
        conversation.stream().parts(),
        [(Some(Side::Client), "GET"), (Some(Side::Server), "OK")]
    );
    Ok(())
}
```

`record` here does what the view does for a packet that arrives in order: count it,
then append its text. It also checks that both calls name the same conversation
and side. `(src.0, src.1).into()` builds a `SocketAddr` from a tuple of a 4-byte array
and a port: the standard library implements `From<([u8; 4], u16)>` for
`SocketAddr` (through `IpAddr`'s `From<[u8; 4]>`), so `into` works.
`ok_or("missing conversation")?` turns `None` into an error with that
message, so a missing entry fails the test with a readable reason, without
`unwrap`.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/conversations.rs#L82-L126"><code>tests/render/conversations.rs</code></a></p>

```rust
#[test]
fn test_roles_syn_sender_is_client_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();

    record(&mut table, &tcp(CLIENT, SERVER, 0x02, b""), "")?;

    let conversation = table.get(&key_of(6, CLIENT, SERVER)).ok_or("missing")?;
    assert_eq!(conversation.client(), (CLIENT.0, CLIENT.1).into());
    assert_eq!(conversation.server(), (SERVER.0, SERVER.1).into());
    Ok(())
}

#[test]
fn test_roles_syn_ack_seen_first_sender_is_server_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();

    let first = record(&mut table, &tcp(SERVER, CLIENT, 0x12, b""), "")?;

    let conversation = table.get(&key_of(6, CLIENT, SERVER)).ok_or("missing")?;
    assert_eq!(conversation.client(), (CLIENT.0, CLIENT.1).into());
    assert_eq!(first.map(|(_, side)| side), Some(Side::Server));
    Ok(())
}

#[test]
fn test_roles_first_seen_is_client_without_syn_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();

    record(&mut table, &udp(SERVER, CLIENT, b""), "")?;

    let conversation = table.get(&key_of(17, CLIENT, SERVER)).ok_or("missing")?;
    assert_eq!(conversation.client(), (SERVER.0, SERVER.1).into());
    Ok(())
}

#[test]
fn test_roles_fixed_after_first_packet_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();
    record(&mut table, &tcp(CLIENT, SERVER, 0x02, b""), "")?;

    let later = record(&mut table, &tcp(SERVER, CLIENT, 0x02, b""), "")?;

    assert_eq!(later.map(|(_, side)| side), Some(Side::Server));
    Ok(())
}
```

One test per row of the roles table. The UDP test documents the guess: the
"server" sent first, so it's taken as the client. The last test sends a
second SYN from the other side, and checks the roles don't change after the
first packet: `or_insert_with` doesn't run the closure again.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/conversations.rs#L143-L186"><code>tests/render/conversations.rs</code></a></p>

```rust
#[test]
fn test_evicts_quietest_when_full_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();
    for port in 1..=128 {
        record(
            &mut table,
            &tcp(([10, 0, 0, 9], port), SERVER, 0x18, b""),
            "",
        )?;
    }
    record(&mut table, &tcp(([10, 0, 0, 9], 1), SERVER, 0x18, b""), "")?;

    record(&mut table, &tcp(CLIENT, SERVER, 0x18, b""), "")?;

    assert_eq!(table.len(), 128);
    assert!(table.get(&key_of(6, ([10, 0, 0, 9], 1), SERVER)).is_some());
    assert!(table.get(&key_of(6, ([10, 0, 0, 9], 2), SERVER)).is_none());
    assert!(table.get(&key_of(6, CLIENT, SERVER)).is_some());
    Ok(())
}

#[test]
fn test_flood_stays_bounded_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();

    for port in 0..10_000u16 {
        record(&mut table, &udp(([10, 0, 0, 9], port), SERVER, b"x"), "x")?;
    }

    assert_eq!(table.len(), 128);
    Ok(())
}

#[test]
fn test_huge_payload_capped_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();
    let text = "x".repeat(200_000);

    record(&mut table, &tcp(CLIENT, SERVER, 0x18, b""), &text)?;

    let conversation = table.get(&key_of(6, CLIENT, SERVER)).ok_or("missing")?;
    assert_eq!(conversation.stream().len(), 64 * 1024);
    Ok(())
}
```

The eviction test is the "quietest, not oldest" rule in action:

```text
ports 1..=128 recorded        clock 1..128, table full
port 1 again                  clock 129: port 1 is now the most recent
CLIENT (new, table full)      evict min last_active: port 2 (clock 2)
result                        port 1 kept (oldest, but active), port 2 gone
```

The huge-payload test passes the text separately from the packet bytes
(`record` takes both), so it can test a 200,000-byte text without building a
200,000-byte packet, which IPv4 couldn't hold anyway.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/conversations.rs#L274-L316"><code>tests/render/conversations.rs</code></a></p>

```rust
#[test]
fn test_target_side_on_localhost_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();
    let client = ([127, 0, 0, 1], 51000);
    let server = ([127, 0, 0, 1], 8080);
    record(&mut table, &tcp(client, server, 0x02, b""), "")?;
    let target = target_for(&table, key_of(6, client, server), Target::server)?;

    let reply = Endpoints {
        protocol: 6,
        src: (server.0, server.1).into(),
        dst: (client.0, client.1).into(),
    };
    let request = Endpoints {
        protocol: 6,
        src: (client.0, 52000).into(),
        dst: (server.0, server.1).into(),
    };

    assert_eq!(target.side(&reply), Side::Server);
    assert_eq!(target.side(&request), Side::Client);
    assert!(target.matches(&key_of(6, ([127, 0, 0, 1], 52000), server)));
    Ok(())
}

#[test]
fn test_matching_oldest_conversation_first_ok() -> Result<(), Box<dyn Error>> {
    let mut table = Conversations::default();
    let second = ([10, 0, 0, 1], 51007);
    record(&mut table, &tcp(CLIENT, SERVER, 0x02, b""), "first")?;
    record(&mut table, &tcp(second, SERVER, 0x02, b""), "second")?;
    record(&mut table, &tcp(CLIENT, SERVER, 0x18, b""), " again")?;

    let target = target_for(&table, key_of(6, CLIENT, SERVER), Target::server)?;
    let texts: Vec<String> = table
        .matching(&target)
        .iter()
        .map(|conversation| conversation.stream().text())
        .collect();

    assert_eq!(texts, ["first again", "second"]);
    Ok(())
}
```

`target_for` (not shown) takes the constructor as a function pointer, the
same type `follow_selected` takes. In the second test, the first
conversation was active last (" again") but **started** first, so it comes
first: `matching` sorts by `first_seen`, not `last_active`.

The stream's cap is tested at its edges:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/stream.rs#L55-L95"><code>tests/render/stream.rs</code></a></p>

```rust
#[test]
fn test_stream_exactly_at_limit_kept_ok() {
    let mut stream = Stream::default();

    stream.push(None, "a".repeat(LIMIT));

    assert_eq!(stream.len(), LIMIT);
}

#[test]
fn test_stream_one_byte_over_limit_trimmed_ok() {
    let mut stream = Stream::default();
    stream.push(None, "a".repeat(LIMIT));

    stream.push(None, "b".to_string());

    assert_eq!(stream.len(), LIMIT);
    assert!(stream.text().ends_with("ab"));
}

#[test]
fn test_stream_huge_chunk_capped_ok() {
    let mut stream = Stream::default();

    stream.push(None, format!("{}END", "x".repeat(LIMIT * 2)));

    assert_eq!(stream.len(), LIMIT);
    assert!(stream.text().ends_with("END"));
}

#[test]
fn test_stream_trim_respects_char_boundaries_ok() {
    let mut stream = Stream::default();

    stream.push(None, "é".repeat(LIMIT));

    let text = stream.text();
    assert!(stream.len() <= LIMIT);
    assert_eq!(stream.len(), text.len());
    assert!(text.chars().all(|c| c == 'é'));
}
```

- **One byte over**: the limit is 65,536 `a`s, then one `b`. `trim` cuts one
  byte from the front of the first chunk; the text still ends in `ab`.
- **A single chunk twice the limit**: the cut is inside the only chunk, and
  the newest text, `END`, survives.
- **Character boundaries**: 65,536 copies of `é` are 131,072 bytes. The
  excess, 65,536, is even, which happens to fall on a boundary; the test
  checks the general promise: the length is within the limit, it matches the
  real text length (the counter didn't drift), and every character is still
  a whole `é`.

The view-level tests drive following through keys:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/tui.rs#L655-L670"><code>tests/render/tui.rs</code></a></p>

```rust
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
```

This is why the history is copied. After 300 scan packets, the followed
conversation has been evicted from the table (it had one packet, and 300
newer conversations arrived). The followed stream still holds `x`, and when
the server replies, the conversation is recorded again as a new entry; the
target matches its key, and `y` is appended.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/tui.rs#L624-L653"><code>tests/render/tui.rs</code></a></p>

```rust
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
```

The two tests of `c`: clearing while following empties only the followed
copy, and the live stream still has all three texts after `f` returns to
live; clearing the live stream leaves each conversation's own history, which
a later follow copies.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/tui.rs#L977-L991"><code>tests/render/tui.rs</code></a></p>

```rust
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
```

`LATER` is the same client IP with port 51007, a connection opened after the
user pressed `f` then `s`. Its text joins the followed stream, and the
colour checks confirm `side` tags each direction correctly: 180 is the client
colour and 110 the server colour from `theme.rs`.

The rest of `tests/render/tui.rs` covers the picker: an empty list, its
order and counters, preselection, moving and its limits, `Esc` and `f`
closing it, `q` and Ctrl+C still quitting, the snapshot staying put while
packets arrive, a `(gone)` row that can't be followed, and drawing it on a
tiny terminal.

## What to take away

- A conversation's `Key` sorts its two endpoints, so both directions give
  the same key.
- Roles come from the first packet seen: SYN means the sender is the
  client, SYN+ACK means the receiver is. Anything else is a documented
  guess.
- Every structure has a hard cap: 128 conversations (evict the quietest, not
  the oldest) and 64 KiB per stream (drop the oldest text, on a character
  boundary). That's what keeps memory flat through a port scan.
- A packet counter, not a clock, orders activity.
- Packets are counted when they arrive; text is added when the dissector releases
  it, in order.
- Following copies the history into the follow itself, so eviction can't
  delete what the user is reading. A server follow includes connections
  opened later.

That completes the pipeline: capture, parse, dissect, filter, render. Part
VII is about everything around the code that makes it a tool.

## Try it

1. Build the `Key` for a packet from `10.0.0.2:80` to `10.0.0.1:51000`.
   Which endpoint is `a`?
2. The capture starts and the first packet of a conversation is a SYN+ACK
   from `10.0.0.2:443` to `10.0.0.1:51000`. Who's the client? And if the first
   packet were a plain ACK from the server?
3. The table holds 128 conversations. A packet arrives for one already in the
   table. Is anything evicted?
4. Why does `record` count packets with `clock` instead of reading the time?
5. With `LIMIT` 10, the stream holds `["ab", "cdefgh"]` (8 bytes) and
   `"XYZW"` is pushed. What's left?
6. Following the server `10.0.0.2:80` for client `10.0.0.1`: is
   `10.0.0.1:52000 ↔ 10.0.0.2:80` followed? `10.0.0.1:52000 ↔ 10.0.0.2:8080`?

<details>
<summary>Answers</summary>

1. `a` = `10.0.0.1:51000`, `b` = `10.0.0.2:80`. The smaller endpoint goes in
   `a`, whichever direction the packet travelled.
2. SYN+ACK comes from the server, so the client is the receiver,
   `10.0.0.1:51000`. With a plain ACK, the sender is assumed to be the
   client, so the roles come out swapped. That's the documented limit of
   the guess.
3. No. Eviction happens only when a *new* key arrives at a full table.
4. A counter needs no system call, and no two packets ever get the same value,
   even when they share a timestamp.
5. 12 bytes, 2 over. `"ab"` (2 ≤ 2) is dropped whole:
   `["cdefgh", "XYZW"]`, 10 bytes.
6. Yes: same client IP, same server endpoint; a new client port doesn't
   matter. No: the server port differs.

</details>

<div class="next">

This is the end of Part VI. Part VII, Shipping it, covers what turns working
code into a tool other people can install and trust. It starts with
[Quality](../shipping/quality.md): the tests and checks every change has to
pass.

</div>
