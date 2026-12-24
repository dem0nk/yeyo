# Reading bytes safely

Part II ended with a `Frame`: a `Vec<u8>` of captured bytes, the frame's
length on the wire, and a timestamp. Part III turns those bytes into typed
headers.

This is the chapter where lifetimes appear, and lifetimes are the part of
Rust people most often give up on. So let's be clear from the start about
how much there is to them here. They come up for one concrete reason: a
parsed packet points into the frame's bytes instead of copying them, and the
compiler has to know the bytes outlive the packet. That's the whole idea.
Everything else in the syntax is how you write it down, and we'll read that
syntax one symbol at a time.

This chapter lays the groundwork every parser in the `packet` module relies
on:

- how Rust represents "some bytes I'm looking at" (slices),
- how a parsed packet can point into the frame's bytes without copying them
  (references, borrowing and lifetimes),
- the contract every parser follows,
- the `Packet` type, and the function that walks a frame layer by layer,
- what happens when the snapshot length cut a frame short.

The following chapters then go through each layer's parser in turn.

## Slices

Every parser needs to say "here are some bytes, please read them". Often
those bytes are only *part* of the frame: the IPv4 parser wants everything
after the 14-byte Ethernet header, not the whole frame. Copying that part
out for each parser would be wasteful. What we want is a way to point at a
stretch of bytes where they already are.

That's a **slice**, written `&[u8]`: a view of a run of bytes that lives
somewhere else, in a `Vec<u8>`, an array, or part of either. A slice is just
two values: the address of its first byte and its length.

```text
 frame.data: Vec<u8>    [ 0xaa 0xbb … 0x08 0x00 0x45 0x00 … 0x68 0x69 ]
                          ▲                     ▲
 bytes: &[u8]             └─ start, len 60      │
 after_link: &[u8]                              └─ start + 14, len 46
```

Because the slice carries its length, every access can be checked against it:

| Expression        | Gives                                    | Out of range       |
|-------------------|------------------------------------------|--------------------|
| `bytes.len()`     | the number of bytes                      | —                  |
| `bytes[i]`        | the byte at index `i` (a `u8`)           | **panics**         |
| `bytes[a..b]`     | a slice of indexes `a` to `b - 1`        | **panics**         |
| `bytes[a..]`      | from `a` to the end                      | **panics**         |
| `bytes[..b]`      | from the start to `b - 1`                | **panics**         |
| `bytes.get(i)`    | `Some(&byte)` or `None`                  | returns `None`     |

Indexing out of range panics instead of reading memory that isn't part of the
slice. That's the guarantee C's `packet + offset` didn't give (chapter 2): in
Rust, a forgotten check is a crash with a clear message, never a silent read
of someone else's memory.

But a panic is still a crash, and a sniffer must survive any packet. So
yeyo's parsers never let it come to that. Each one checks the length *once*,
up front, and then indexes freely, because every index after the check is
known to be in range. The IPv4 parser starts like this:

```rust
        if bytes.len() < MIN_HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Ipv4,
                needed: MIN_HEADER_LEN,
                got: bytes.len(),
            });
        }
```

`MIN_HEADER_LEN` is 20, so from the line after this check, `bytes[0]` through
`bytes[19]` all exist.

The alternative, `bytes.get(i)` with a check on every byte, would be correct
but much harder to read, and wouldn't make the code any safer than one
length check that covers every index after it.

## The parser contract

Every parser in `packet/` has the same shape: it takes a slice and returns a
`Result`.

```text
EthernetHeader::parse(bytes: &[u8])                 -> Result<EthernetHeader, YeyoError>
Ipv4Header::parse(bytes: &[u8])                     -> Result<Ipv4Header, YeyoError>
Ipv6Header::parse(bytes: &[u8])                     -> Result<Ipv6Header, YeyoError>
TcpHeader::parse(bytes: &[u8])                      -> Result<TcpHeader, YeyoError>
UdpHeader::parse(bytes: &[u8])                      -> Result<UdpHeader, YeyoError>
Icmp::parse(version: Version, bytes: &[u8])         -> Result<Icmp, YeyoError>
Arp::parse(bytes: &[u8])                            -> Result<Arp, YeyoError>
```

They all follow the same rules:

1. **Take a slice.** The parser borrows the bytes; it never owns or copies
   the frame.
2. **Check the length before indexing.** Every index is covered by an earlier
   length check.
3. **Compute lengths from the header itself.** A header that says how long it
   is (IPv4's IHL, TCP's data offset, IPv6's extension lengths) is believed
   only after checking those bytes exist.
4. **Distinguish the two errors.** `Truncated { layer, needed, got }` when
   more bytes are needed than were captured; `Malformed { layer, reason }`
   when the bytes can't be a valid header.
5. **Never panic.** Any input, however broken, gives `Ok` or `Err`.

Rule 5 is tested directly, with random input, in chapter 14.

## Borrowing: a packet that points into its frame

Let's start with the problem, because lifetimes only make sense once you've
felt it.

A captured frame is a `Vec<u8>`: some bytes the frame owns. After parsing,
we want a `Packet` that holds the headers and the **payload**, the bytes after
the last header. The headers are small, a few numbers and addresses, so we
copy them out. The payload is another matter. It can be 1400 bytes of web
page, and copying it for every packet would double the memory yeyo uses, for
nothing.

So we don't copy it. The `Packet` keeps a **reference** to the payload's bytes,
right where they already are, inside the frame:

```text
 Frame (owns the bytes)                   Packet (borrows some of them)
 ┌──────────────────────────────┐         ┌──────────────────────────────┐
 │ data: Vec<u8> ───────────────┼──▶ [ Ethernet │ IPv4 │ TCP │ G E T / … ]
 │ len, time                    │         │ link, network, transport     │
 └──────────────────────────────┘         │ payload: &[u8] ──────────────┼──▲
                                          └──────────────────────────────┘
```

A reference, written `&T`, gives access to a value without owning it. Making
one is called **borrowing**. You met one in chapter 4 (`&self`), and every
`&bytes` in this book is a borrow.

Now the problem. What if the frame goes away while the packet still points
into it?

```text
let frame = feed.recv()?;                        the frame owns its bytes
let packet = Packet::parse(link, &frame.data)?;  packet points into them
drop(frame);                                     the bytes are freed
show(&packet);                                   packet points at nothing
```

(That's an illustration, not code from yeyo.)

In C this compiles, runs, and reads whatever memory happens to be there now.
That's a **dangling reference**, a close cousin of the bugs chapter 2 found
in `sniffex.c`: reading memory the program no longer has any right to. In Rust it doesn't compile. The compiler refuses with
"cannot move out of `frame` because it is borrowed", and points at the
`drop`.

That's the whole idea of this section, so it's worth saying plainly: **a
reference must never outlive the thing it points to, and Rust checks this
before the program runs.** The part of the compiler that checks it is the
**borrow checker**.

Everything below is just how we tell the borrow checker which reference
points into what.

## Lifetimes

Inside one function, the compiler can see everything: where the frame is
made, where the packet is made, where each is last used. It works the
answer out on its own.

The trouble starts at the edges of a function, and inside structs. Look at a
`Packet` on its own. It holds a `&[u8]`. Into *what*? A struct definition
doesn't say where its references will point when it's used. So we have to
say it, and the way we say it is a **lifetime**.

A lifetime is a name for "however long some borrowed data stays alive". It's
written with an apostrophe: `'a`, `'b`. The name itself means nothing; `'a`
is just the usual first choice, like `T` for a type.

Here is the real struct:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L82-L102"><code>src/packet/mod.rs</code></a></p>

```rust
/// One parsed frame, borrowing its payload from the captured bytes.
pub struct Packet<'a> {
    /// The link layer.
    pub link: Link,
    /// `None` for frames that are neither IP nor ARP, or whose network header was cut.
    pub network: Option<Network>,
    /// `None` for later fragments, ARP, non-IP frames, or a cut transport header.
    pub transport: Option<Transport>,
    /// Bytes after the last parsed header, trimmed to the declared IP length.
    pub payload: &'a [u8],
    /// Whether a header was cut off by the capture; only [`Packet::parse_partial`] sets it.
    pub cut: bool,
    /// Length of the whole frame on the wire.
    ///
    /// Parsing sets it to the number of bytes given; for a frame the capture cut
    /// short, set it to the original length.
    pub wire_len: usize,
    captured: usize,
    // Payload bytes the headers declare beyond those captured.
    absent: usize,
}
```

Only two spots mention `'a`. Read them together:

- **`Packet<'a>`** says: this struct borrows something, and we'll call how
  long that something lives `'a`.
- **`payload: &'a [u8]`** says: the payload is that borrowed something.

Put into one sentence: **a `Packet` can't outlive the bytes its payload
points into.** That's all the annotation says. Notice that `link`, `network`
and `transport` have no `'a`. They're copies, so they don't care what
happens to the frame.

The last two fields have no `pub`: `captured` and `absent` are notes the parser
leaves for the packet's own methods, and chapter 12 uses them. They also mean
that code outside this module can't write a `Packet { … }` by hand. Every
`Packet` that exists came out of a parser.

### Connecting the input to the output

The struct says a packet borrows *something*. The parse function says *what*:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L149-L176"><code>src/packet/mod.rs</code></a> (documentation left out)</p>

```rust
impl<'a> Packet<'a> {
    pub fn parse(link_type: LinkType, bytes: &'a [u8]) -> Result<Packet<'a>, YeyoError> {
        layers(link_type, bytes, Mode::Strict)
    }
```

Find the three `'a`s on the second line and read them left to right:

1. `bytes: &'a [u8]`: the input bytes are borrowed for `'a`.
2. `Packet<'a>`: the packet that comes back borrows for that same `'a`.
3. So the packet borrows *from the input bytes*.

The first line, `impl<'a> Packet<'a>`, only introduces the name `'a` so the
functions inside can use it, the same way `impl<T>` introduces a type name.

Now go back to the broken example. `parse` was called with `&frame.data`, so
`'a` is "as long as `frame.data` lives". The packet is tied to that. When
`drop(frame)` comes before `show(&packet)`, the compiler sees a packet used
after its `'a` has ended, and stops. It didn't need to run anything. The
signature told it everything.

The live view (Part VI) leans on this guarantee. It keeps the raw frames, not
the packets, and parses a frame again whenever it needs to show one, so no
`Packet` ever has to live longer than the bytes under it.

### Most of the time, you write nothing

You might expect every function that takes or returns a reference to carry
these annotations. Most don't. Here is the function that does the actual
work:

```rust
fn layers(link_type: LinkType, bytes: &[u8], mode: Mode) -> Result<Packet<'_>, YeyoError> {
```

No `'a` in the input at all, and `'_` in the output. `'_` means "work it out
yourself", and the compiler can, by one simple rule: **if exactly one
reference goes in, anything borrowed that comes out borrows from it.**
`bytes` is the only reference here, so the `Packet` borrows from `bytes`.
That's the same thing `parse` spelled out by hand.

The rule is called **lifetime elision**, and it covers most real functions.
You'll write lifetime names when there's more than one reference coming in
and the compiler can't guess which one the output borrows from, or when a
struct holds a reference, as `Packet` does. Elsewhere, leave them out.

### In short

If lifetimes still feel slippery, hold on to just this:

- A lifetime doesn't change how long anything lives. It's a *label* that
  lets you tell the compiler which data a reference points into.
- `Packet<'a>` plus `payload: &'a [u8]` means "a packet can't outlive its
  frame's bytes".
- `bytes: &'a [u8]` in, `Packet<'a>` out means "the packet points into these
  bytes".
- With one reference in, the compiler works it out, and you write `'_` or
  nothing.

That's enough to read every lifetime in the rest of this book. Chapter 15
meets the same pattern again with HTTP text, and it'll look familiar.

## The shape of a packet

A frame has up to four layers, and each layer can be one of several
protocols. Each choice is an enum:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L40-L80"><code>src/packet/mod.rs</code></a></p>

```rust
/// The link layer a packet arrived on.
pub enum Link {
    /// An Ethernet header.
    Ethernet(EthernetHeader),
    /// BSD loopback; its header holds nothing else of use.
    Loopback,
    /// Raw IP, with no link header.
    Raw,
    /// A Linux cooked header.
    Cooked(CookedHeader),
}

/// An IPv4 or IPv6 header.
pub enum IpHeader {
    /// IPv4.
    V4(Ipv4Header),
    /// IPv6.
    V6(Ipv6Header),
}

/// The network layer of a packet.
pub enum Network {
    /// IPv4 or IPv6.
    Ip(IpHeader),
    /// An ARP message; no transport layer follows.
    Arp(Arp),
}

/// The transport layer of a packet.
pub enum Transport {
    /// TCP.
    Tcp(TcpHeader),
    /// UDP.
    Udp(UdpHeader),
    /// ICMP over IPv4.
    Icmp(Icmp),
    /// ICMPv6.
    Icmpv6(Icmp),
    /// Any other IP protocol, by number; its bytes are the payload.
    Other(u8),
}
```

Each variant holds the parsed header for that protocol. Together they form a
tree of possibilities:

```text
Packet
├── link        Ethernet(EthernetHeader) | Loopback | Raw | Cooked(CookedHeader)
├── network     None | Some( Ip( V4(Ipv4Header) | V6(Ipv6Header) )
│                          | Arp(Arp) )
├── transport   None | Some( Tcp | Udp | Icmp | Icmpv6 | Other(protocol) )
├── payload     &[u8]
├── cut         bool
└── wire_len    usize
```

The types rule out impossible combinations. An `Ipv4Header` can only appear
inside `IpHeader::V4`; ARP has its own variant of `Network`, so code can't
look for an IP address in it. When a layer is genuinely absent, the field is
`None`: `network` is `None` for an Ethernet frame carrying neither IP nor
ARP, and `transport` is `None` for ARP, which has no transport layer.

`Other(u8)` keeps protocols yeyo doesn't parse instead of rejecting them. An
IPv6 packet carrying protocol 89 (OSPF, Open Shortest Path First, a routing
protocol) still shows its
addresses and its protocol number.

These enums don't derive `Debug` or `PartialEq`; tests use `matches!`
(below) to check which variant they hold.

## Walking the layers

`Packet::parse` and `Packet::parse_partial` both call `layers`, which walks
the frame from the outside in. It's the longest function in the module, but
don't let the length worry you: it does the same thing three times, once per
layer. Read a header, decide what comes next, move past it:

```text
bytes ─▶ 1. link layer ──▶ which network protocol? (Next) ─▶ after_link
                                                              │
         2. network layer ◀───────────────────────────────────┘
            IPv4 / IPv6 ─▶ trim to the IP length ─▶ ip_payload
            ARP          ─▶ done, no transport
            other        ─▶ done, payload = after_link
                                                              │
         3. transport layer ◀─────────────────────────────────┘
            TCP / UDP / ICMP / ICMPv6 / other ─▶ payload
```

### Stage 1: the link layer

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L215-L241"><code>src/packet/mod.rs</code></a></p>

```rust
fn layers(link_type: LinkType, bytes: &[u8], mode: Mode) -> Result<Packet<'_>, YeyoError> {
    let (link, network, link_len) = match link_type {
        LinkType::Ethernet => {
            let eth = EthernetHeader::parse(bytes)?;
            let network = Next::from_ethertype(eth.ethertype);
            let len = eth.header_len;
            (Link::Ethernet(eth), network, len)
        }
        LinkType::Loopback => {
            if bytes.len() < LOOPBACK_HEADER_LEN {
                return Err(YeyoError::Truncated {
                    layer: Layer::Loopback,
                    needed: LOOPBACK_HEADER_LEN,
                    got: bytes.len(),
                });
            }
            // The loopback family field is in host byte order and its values differ per OS,
            // so the IP version nibble is the reliable signal.
            let network = ip_by_version(&bytes[LOOPBACK_HEADER_LEN..]);
            (Link::Loopback, network, LOOPBACK_HEADER_LEN)
        }
        LinkType::Raw => (Link::Raw, ip_by_version(bytes), 0),
        LinkType::Cooked => cooked(CookedHeader::parse_v1(bytes)?),
        LinkType::Cooked2 => cooked(CookedHeader::parse_v2(bytes)?),
    };

    let after_link = &bytes[link_len..];
```

In Rust, `match` is an **expression**: it produces a value, the value of
whichever arm ran. Each arm here produces a **tuple** of three values, and
`let (link, network, link_len) = …` takes the tuple apart into three
variables. One `match` decides all three things the next stage needs: the
parsed link layer, which network parser comes next, and where the network
layer starts.

Note `let len = eth.header_len;` before `(Link::Ethernet(eth), network, len)`.
`Link::Ethernet(eth)` **moves** `eth` into the enum, after which `eth` can't
be used, so its length is read out first.

The choice of next parser is a private enum:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L115-L120"><code>src/packet/mod.rs</code></a></p>

```rust
enum Next {
    Ipv4,
    Ipv6,
    Arp,
    Other,
}
```

It exists only inside this module, so it needs no documentation and no
derives. It turns "the EtherType was `0x0800`" (Ethernet) and "the first
nibble was 4" (loopback, raw) into the same answer, so stage 2 doesn't need
to know which link layer the frame had. Chapter 9 covers each link type in
detail, with the helpers `from_ethertype`, `ip_by_version` and `cooked`.

`&bytes[link_len..]` can't panic: every arm has made sure `link_len` bytes
exist. The Ethernet and cooked parsers checked their own lengths, loopback
checked 4, and raw uses 0.

### Stage 2: the network layer

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L243-L288"><code>src/packet/mod.rs</code></a></p>

```rust
    let parsed = match network {
        Next::Ipv4 => Ipv4Header::parse(after_link).map(IpHeader::V4),
        Next::Ipv6 => Ipv6Header::parse(after_link).map(IpHeader::V6),
        Next::Arp => {
            let network = match Arp::parse(after_link) {
                Ok(arp) => Some(Network::Arp(arp)),
                Err(err) => {
                    mode.tolerate(err)?;
                    return Ok(cut_short(bytes.len(), link, None, None));
                }
            };
            return Ok(Packet {
                link,
                network,
                transport: None,
                payload: &[],
                cut: false,
                wire_len: bytes.len(),
                captured: bytes.len(),
                absent: 0,
            });
        }
        Next::Other => {
            return Ok(Packet {
                link,
                network: None,
                transport: None,
                payload: after_link,
                cut: false,
                wire_len: bytes.len(),
                captured: bytes.len(),
                absent: 0,
            });
        }
    };
    let ip = match parsed {
        Ok(ip) => ip,
        Err(err) => {
            mode.tolerate(err)?;
            return Ok(cut_short(bytes.len(), link, None, None));
        }
    };

    // Trim to the declared IP length so Ethernet padding never reaches the payload.
    let datagram = &after_link[..ip.datagram_len(after_link.len())];
    let ip_payload = &datagram[ip.header_len()..];
```

**`.map(IpHeader::V4)`** applies a function to the value inside an `Ok`, and
leaves an `Err` unchanged. An enum variant that holds a value is itself a
function: `IpHeader::V4` takes an `Ipv4Header` and returns an `IpHeader`. So
`Ipv4Header::parse(after_link).map(IpHeader::V4)` has type
`Result<IpHeader, YeyoError>`, the same as the IPv6 line, and from here on
the code handles IPv4 and IPv6 together.

ARP and "other" finish here with an early `return`: ARP has no transport
layer, and for an unknown EtherType everything after the link header is the
payload. `payload: &[]` is an empty slice.

An IP error isn't returned with `?` directly. It goes through
`mode.tolerate(err)?` first, which is how `parse_partial` keeps cut packets
(below).

The last two lines cut out the IP payload. Chapter 10 explains
`datagram_len` and why these two slices can't panic.

### Stage 3: the transport layer

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L290-L356"><code>src/packet/mod.rs</code></a></p>

```rust
    // Only the first fragment carries the transport header.
    if ip.is_later_fragment() {
        return Ok(Packet {
            link,
            network: Some(Network::Ip(ip)),
            transport: None,
            payload: ip_payload,
            cut: false,
            wire_len: bytes.len(),
            captured: bytes.len(),
            absent: 0,
        });
    }

    let parsed = match ip.protocol() {
        PROTO_TCP => TcpHeader::parse(ip_payload).map(|tcp| {
            let payload = &ip_payload[tcp.header_len..];
            (Transport::Tcp(tcp), payload)
        }),
        PROTO_UDP => UdpHeader::parse(ip_payload).map(|udp| {
            // Bytes past the UDP length are not UDP data; a snaplen cut can also end it early.
            let end = usize::from(udp.length).min(ip_payload.len());
            (Transport::Udp(udp), &ip_payload[udp::HEADER_LEN..end])
        }),
        PROTO_ICMP => Icmp::parse(Version::V4, ip_payload).map(|icmp| {
            let payload = &ip_payload[icmp.header_len..];
            (Transport::Icmp(icmp), payload)
        }),
        PROTO_ICMPV6 => Icmp::parse(Version::V6, ip_payload).map(|icmp| {
            let payload = &ip_payload[icmp.header_len..];
            (Transport::Icmpv6(icmp), payload)
        }),
        other => Ok((Transport::Other(other), ip_payload)),
    };

    match parsed {
        Ok((transport, payload)) => Ok(Packet {
            absent: absent(&ip, &transport, payload.len()),
            link,
            network: Some(Network::Ip(ip)),
            transport: Some(transport),
            payload,
            cut: false,
            wire_len: bytes.len(),
            captured: bytes.len(),
        }),
        Err(err) => {
            mode.tolerate(err)?;
            let transport = fixed_transport(ip.protocol(), ip_payload);
            let absent = transport
                .as_ref()
                .map_or(0, |transport| absent(&ip, transport, 0));
            let packet = cut_short(bytes.len(), link, Some(Network::Ip(ip)), transport);
            Ok(Packet { absent, ..packet })
        }
    }
}

// How much of a TCP segment's declared data isn't in the captured bytes.
fn absent(ip: &IpHeader, transport: &Transport, held: usize) -> usize {
    match transport {
        Transport::Tcp(tcp) => ip
            .datagram_len(usize::MAX)
            .saturating_sub(ip.header_len() + tcp.header_len + held),
        _ => 0,
    }
}
```

The IP header names the transport protocol by number: 6 for TCP, 17 for UDP,
1 for ICMP (Internet Control Message Protocol, chapter 13), 58 for ICMPv6. The same numbers are used by IPv4 and IPv6, so one
`match` on `ip.protocol()` serves both.

Each arm parses its header and, in a closure passed to `.map`, pairs it with
the payload that follows it. Every arm produces the same type,
`Result<(Transport, &[u8]), YeyoError>`, so the final `match` builds the
`Packet` once for all of them. Chapters 12 and 13 explain each arm's payload
slice.

`absent` answers a question that matters later. When the capture keeps only
the first bytes of a TCP segment, how many data bytes did it lose? The IP
header still says how long the packet was, so the answer is that length minus
the headers and the bytes held. Passing `usize::MAX` to `datagram_len` asks for
the declared length with no cap, and `saturating_sub` stops at 0 if a header
declares less than was captured. Chapter 17 needs this number to put streams
together: lost bytes still use up sequence numbers.

`Ok(Packet { absent, ..packet })` is **struct update syntax**: a new `Packet`
with this `absent`, and every other field moved out of `packet`.

## Strict and partial parsing

Chapter 7 ended with `render::parse` choosing between two functions: `parse`
for complete frames and `parse_partial` for frames the snapshot length cut
short. They differ in exactly one decision: what to do with a `Truncated`
error.

Here's why that one decision matters. Consider a TCP packet captured with
`-s 64`. The Ethernet and IPv4 headers
fit, but the TCP header, with 12 bytes of options, is 32 bytes long, and only
30 were captured. `parse` must report that: in a complete frame, a short
header means something is wrong. But in a frame the capture deliberately
cut, it's expected, and the first 20 bytes of the TCP header, with both
ports, are still there and worth showing.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L133-L147"><code>src/packet/mod.rs</code></a></p>

```rust
#[derive(Clone, Copy)]
enum Mode {
    Strict,
    Partial,
}

impl Mode {
    // In partial mode a truncated header is expected: the capture cut the frame.
    fn tolerate(self, err: YeyoError) -> Result<(), YeyoError> {
        match (self, &err) {
            (Mode::Partial, YeyoError::Truncated { .. }) => Ok(()),
            _ => Err(err),
        }
    }
}
```

`tolerate` decides, for each error, whether to give up. It matches on a
**tuple** of two values at once, so one pattern can test both:

- `(Mode::Partial, YeyoError::Truncated { .. })` matches only in partial
  mode with a truncated error. `{ .. }` means "any values in the remaining
  fields".
- `_` matches everything else: any error in strict mode, and a `Malformed`
  error in either mode. A malformed header isn't explained by the capture
  cutting the frame, so it's still an error.

`&err` puts a *reference* in the tuple, so the match only inspects the error
and the `_` arm can still return the original, `Err(err)`.

`Mode` derives `Copy` so `mode.tolerate(...)`, which takes `self` by value,
can be called several times in `layers` without moving `mode` away.

In `layers`, every error passes through the same two lines:

```rust
                    mode.tolerate(err)?;
                    return Ok(cut_short(bytes.len(), link, None, None));
```

The `?` returns the error in strict mode; in partial mode execution continues
and returns a packet with what was parsed so far:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L364-L390"><code>src/packet/mod.rs</code></a></p>

```rust
fn cut_short<'a>(
    captured: usize,
    link: Link,
    network: Option<Network>,
    transport: Option<Transport>,
) -> Packet<'a> {
    Packet {
        link,
        network,
        transport,
        payload: &[],
        cut: true,
        wire_len: captured,
        captured,
        absent: 0,
    }
}

// What can still be read from a transport header the capture cut short.
fn fixed_transport(protocol: u8, bytes: &[u8]) -> Option<Transport> {
    match protocol {
        PROTO_TCP => TcpHeader::parse_fixed(bytes).ok().map(Transport::Tcp),
        PROTO_ICMP => Icmp::parse_fixed(Version::V4, bytes).map(Transport::Icmp),
        PROTO_ICMPV6 => Icmp::parse_fixed(Version::V6, bytes).map(Transport::Icmpv6),
        _ => None,
    }
}
```

`cut_short` declares its own lifetime parameter, `<'a>`. It takes no
references, so there's nothing for elision to tie the output to; naming
`'a` lets the caller choose. The payload is `&[]`, an empty slice, which is
valid for any lifetime because it points at nothing.

`fixed_transport` salvages what it can from a cut transport header. TCP's
first 20 bytes hold the ports and flags whatever the options say; ICMP's first
4 hold the type and code. Chapters 12 and 13 show `parse_fixed`. UDP has no
salvage: its header is 8 bytes, so a cut UDP header has nothing worth
showing.

### Trace: a TCP header cut by `-s 64`

The frame: 14 bytes Ethernet, 20 bytes IPv4, a 32-byte TCP header (data
offset 8), and 4 bytes of data, cut to 64 bytes.

```text
step                                  strict (parse)                  partial (parse_partial)
────────────────────────────────────  ──────────────────────────────  ──────────────────────────────
Ethernet, 64 bytes                    ok, header_len 14               same
IPv4, 50 bytes                        ok, protocol 6                  same
datagram_len(50)                      min(56, 50) = 50                same
ip_payload                            30 bytes                        same
TcpHeader::parse(30 bytes)            Err(Truncated Tcp, needed 32, got 30)
mode.tolerate(err)                    Strict: Err(err) ─▶ ? returns   Partial, Truncated: Ok(())
fixed_transport(6, 30 bytes)                                          parse_fixed: ports 443 → 5000
result                                Err(Truncated …)                Packet { transport: Some(Tcp),
                                                                        payload: [], cut: true }
```

The live view shows the partial packet with its addresses and ports and marks
it `[cut]`.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/packet.rs#L643-L674"><code>tests/packet/packet.rs</code></a></p>

```rust
fn ethernet_ipv4(protocol: u8, transport: &[u8]) -> Vec<u8> {
    let ip = common::ipv4(protocol, [10, 0, 0, 1], [10, 0, 0, 2], transport);
    common::ethernet(0x0800, &ip)
}

#[test]
fn test_partial_tcp_options_cut_keeps_ports_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(6, &common::tcp_with_options(443, 5000, 3, b"data"));

    let strict = Packet::parse(LinkType::Ethernet, &bytes[..64]);
    let pkt = Packet::parse_partial(LinkType::Ethernet, &bytes[..64])?;

    assert!(matches!(
        strict,
        Err(YeyoError::Truncated {
            layer: Layer::Tcp,
            needed: 32,
            got: 30
        })
    ));
    let Some(Transport::Tcp(tcp)) = &pkt.transport else {
        return Err("expected TCP".into());
    };
    assert_eq!(
        (tcp.src_port, tcp.dst_port, tcp.header_len),
        (443, 5000, 32)
    );
    assert!(pkt.cut);
    assert!(pkt.payload.is_empty());
    assert!(pkt.endpoints().is_some());
    Ok(())
}
```

This is the trace above, as a test. Two pieces of syntax are new:

- **`matches!(value, pattern)`** is `true` if the value matches the pattern.
  It's how tests check an enum's variant when the type doesn't implement
  `PartialEq`, or when only some fields matter.
- **`let PATTERN = value else { … };`** is a **let-else** statement. If the
  pattern matches, its variables (here `tcp`) are bound for the rest of the
  function. If it doesn't, the `else` block runs, and it must leave the
  function, here by returning an error. It replaces a `match` whose second arm
  only bails out.

The opposite case matters as much: partial mode must not hide real damage.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/packet.rs#L778-L821"><code>tests/packet/packet.rs</code></a></p>

```rust
#[test]
fn test_partial_malformed_tcp_still_err() {
    let mut bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x10, b"data"));
    bytes[14 + 20 + 12] = 0x40;

    let result = Packet::parse_partial(LinkType::Ethernet, &bytes[..14 + 20 + 21]);

    assert!(matches!(
        result,
        Err(YeyoError::Malformed {
            layer: Layer::Tcp,
            ..
        })
    ));
}

#[test]
fn test_partial_whole_packet_same_as_strict_ok() -> Result<(), Box<dyn Error>> {
    let bytes = ethernet_ipv4(6, &common::tcp(443, 5000, 0x18, b"hello"));

    let strict = Packet::parse(LinkType::Ethernet, &bytes)?;
    let partial = Packet::parse_partial(LinkType::Ethernet, &bytes)?;

    assert!(!strict.cut && !partial.cut);
    assert_eq!(strict.payload, partial.payload);
    assert_eq!(strict.endpoints(), partial.endpoints());
    Ok(())
}
```

`0x40` in the TCP data-offset byte means a 16-byte header, below the 20-byte
minimum: `Malformed`, which partial mode passes on. Offsets like
`14 + 20 + 12` are written as sums on purpose: Ethernet, IPv4, then byte 12
of TCP. The last test checks that on a complete frame the two modes agree
exactly, so `render::parse` choosing between them can never change how a
complete packet is shown.

## What to take away

This chapter is the foundation for the rest of Part III. If you keep these,
the next six chapters are each just "one more header":

- A slice, `&[u8]`, is bytes plus a length. Check the length once, then
  index freely.
- Every parser takes a slice and returns `Result`, with `Truncated` for "not
  enough bytes" and `Malformed` for "these bytes make no sense".
- A `Packet` borrows its payload from the frame. `Packet<'a>` is how we tell
  the compiler, and it stops the frame from being dropped too early.
- `layers` walks link, network, transport, each step choosing the next
  parser from the header it just read.
- `parse_partial` differs from `parse` in one place: a `Truncated` error
  becomes a packet marked `cut`.

## Try it

1. `bytes` is 10 bytes long. Which of these panic: `bytes[9]`, `bytes[10]`,
   `bytes[..10]`, `bytes[10..]`, `bytes.get(10)`?
2. After `if bytes.len() < 20 { return Err(...) }`, is `&bytes[12..20]` safe?
   Is `bytes[20]`?
3. Why does `Packet` have a lifetime parameter, but `Ipv4Header` doesn't?
4. In stage 1, why is `eth.header_len` read into `len` *before*
   `Link::Ethernet(eth)` is built?
5. A frame cut by `-s` has a TCP header whose data offset says 4 (16 bytes).
   What do `parse` and `parse_partial` return?
6. Rewrite this with let-else:

   ```rust
   let tcp = match &pkt.transport {
       Some(Transport::Tcp(tcp)) => tcp,
       _ => return Err("expected TCP".into()),
   };
   ```

<details>
<summary>Answers</summary>

1. Only `bytes[10]` panics. `bytes[..10]` is the whole slice, `bytes[10..]`
   is an empty slice at the end (allowed), and `get(10)` returns `None`.
2. `&bytes[12..20]` is safe: it ends before index 20. `bytes[20]` isn't
   covered by the check.
3. `Packet` holds a reference, `payload: &'a [u8]`, into the frame.
   `Ipv4Header` holds only copied values: numbers, `bool`s and `Ipv4Addr`.
4. Building `Link::Ethernet(eth)` moves `eth` into the enum, and `eth` can't
   be used after a move.
5. Both return `Err(Malformed …)` for TCP. A header shorter than its minimum
   isn't explained by the cut, so `tolerate` passes it on in both modes.
6. `let Some(Transport::Tcp(tcp)) = &pkt.transport else { return Err("expected TCP".into()); };`

</details>

<div class="next">

Next: [The link layer](link-layer.md): Ethernet with its VLAN tags,
loopback, and raw IP.

</div>
