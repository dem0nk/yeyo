# Reading bytes safely

Part II ended with a `Frame`: a `Vec<u8>` of captured bytes, the frame's
length on the wire, and a timestamp. Part III turns those bytes into typed
headers.

This is the chapter where lifetimes appear, and lifetimes are the part of
Rust people most often give up on. Here they come up for one concrete reason:
a parsed packet points into the frame's bytes instead of copying them, and
the compiler has to know the bytes outlive the packet. That's the whole idea.
Everything else in the syntax is how you write it down.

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

A **slice**, written `&[u8]`, is a view of a run of bytes that lives
somewhere else: in a `Vec<u8>`, an array, or part of either. A slice is two
values: the address of its first byte and its length.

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

The parsed headers are small structs of numbers and addresses, copied out of
the bytes. The **payload**, the bytes after the last header, can be large: a
1400-byte segment of a web page. Copying it for every packet would double the
memory yeyo uses and cost time for nothing. So a `Packet` doesn't copy the
payload; it holds a **reference** to the payload's bytes inside the frame:

```text
 Frame (owns the bytes)                   Packet (borrows some of them)
 ┌──────────────────────────────┐         ┌──────────────────────────────┐
 │ data: Vec<u8> ───────────────┼──▶ [ Ethernet │ IPv4 │ TCP │ G E T / … ]
 │ len, time                    │         │ link, network, transport     │
 └──────────────────────────────┘         │ payload: &[u8] ──────────────┼──▲
                                          └──────────────────────────────┘
```

A **reference** (`&T`) gives access to a value without owning it. The value
it refers to stays with its owner. Creating a reference is called
**borrowing**, and Rust's **borrow checker** enforces one rule about it at
compile time: **a reference must never outlive the value it refers to**. If
the frame's `Vec` were freed while a `Packet` still pointed into it, the
`Packet` would point at freed memory, a **dangling reference**, which in C is
undefined behaviour and in Rust doesn't compile.

## Lifetimes

To check that rule across function calls and structs, the compiler needs to
know which references are tied to which values. A **lifetime** is the name
for "the span of the program during which a reference is valid". Lifetimes
are written as `'a`, `'b`, and so on.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L78-L90"><code>src/packet/mod.rs</code></a></p>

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
}
```

`Packet<'a>` declares that the struct has a **lifetime parameter** named
`'a`, and `payload: &'a [u8]` says the payload reference is valid for `'a`.
Read it as: "a `Packet` can't outlive the bytes its payload borrows from".

The parse function connects the two:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L126-L153"><code>src/packet/mod.rs</code></a> (documentation left out)</p>

```rust
impl<'a> Packet<'a> {
    pub fn parse(link_type: LinkType, bytes: &'a [u8]) -> Result<Packet<'a>, YeyoError> {
        layers(link_type, bytes, Mode::Strict)
    }
```

`impl<'a> Packet<'a>` introduces `'a` for the whole `impl` block. The
signature then says: the input bytes are borrowed for `'a`, and the returned
`Packet` borrows from them for the same `'a`. So wherever the caller keeps
the `Packet`, the compiler checks the bytes are still alive. In practice:

```text
let frame = feed.recv()?;                        the frame owns its bytes
let packet = Packet::parse(link, &frame.data)?;  packet borrows from frame.data
drop(frame);                                     compile error: frame.data is still
show(&packet);                                   borrowed by packet, used here
```

(That's an illustration of the rule, not code from yeyo.) yeyo never needs to keep a
`Packet` for long: the renderer parses each frame as it arrives, copies out
the text and numbers it will show, and lets both go (Part VI).

The internal function that does the work writes the same thing more briefly:

```rust
fn layers(link_type: LinkType, bytes: &[u8], mode: Mode) -> Result<Packet<'_>, YeyoError> {
```

`'_` asks the compiler to infer the lifetime. With exactly one reference
among the inputs, the rule is simple: the output borrows from that input.
This inference is called **lifetime elision**, and it's why most functions
that take and return references need no lifetime names at all.

## The shape of a packet

A frame has up to four layers, and each layer can be one of several
protocols. Each choice is an enum:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L38-L76"><code>src/packet/mod.rs</code></a></p>

```rust
/// The link layer a packet arrived on.
pub enum Link {
    /// An Ethernet header.
    Ethernet(EthernetHeader),
    /// BSD loopback; its header holds nothing else of use.
    Loopback,
    /// Raw IP, with no link header.
    Raw,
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
├── link        Ethernet(EthernetHeader) | Loopback | Raw
├── network     None | Some( Ip( V4(Ipv4Header) | V6(Ipv6Header) )
│                          | Arp(Arp) )
├── transport   None | Some( Tcp | Udp | Icmp | Icmpv6 | Other(protocol) )
├── payload     &[u8]
└── cut         bool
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
the frame from the outside in. It's the longest function in the module, and
it's organised in three stages, one per layer:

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L192-L221"><code>src/packet/mod.rs</code></a></p>

```rust
fn layers(link_type: LinkType, bytes: &[u8], mode: Mode) -> Result<Packet<'_>, YeyoError> {
    let (link, network, link_len) = match link_type {
        LinkType::Ethernet => {
            let eth = EthernetHeader::parse(bytes)?;
            let network = match eth.ethertype {
                ETHERTYPE_IPV4 => Next::Ipv4,
                ETHERTYPE_IPV6 => Next::Ipv6,
                ETHERTYPE_ARP => Next::Arp,
                _ => Next::Other,
            };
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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L103-L108"><code>src/packet/mod.rs</code></a></p>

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
to know which link layer the frame had. Chapter 9 covers the three link
types in detail.

`&bytes[link_len..]` can't panic: every arm has made sure `link_len` bytes
exist. Ethernet's parser checked its own length, loopback checked 4, and raw
uses 0.

### Stage 2: the network layer

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L223-L262"><code>src/packet/mod.rs</code></a></p>

```rust
    let parsed = match network {
        Next::Ipv4 => Ipv4Header::parse(after_link).map(IpHeader::V4),
        Next::Ipv6 => Ipv6Header::parse(after_link).map(IpHeader::V6),
        Next::Arp => {
            let network = match Arp::parse(after_link) {
                Ok(arp) => Some(Network::Arp(arp)),
                Err(err) => {
                    mode.tolerate(err)?;
                    return Ok(cut_short(link, None, None));
                }
            };
            return Ok(Packet {
                link,
                network,
                transport: None,
                payload: &[],
                cut: false,
            });
        }
        Next::Other => {
            return Ok(Packet {
                link,
                network: None,
                transport: None,
                payload: after_link,
                cut: false,
            });
        }
    };
    let ip = match parsed {
        Ok(ip) => ip,
        Err(err) => {
            mode.tolerate(err)?;
            return Ok(cut_short(link, None, None));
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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L264-L310"><code>src/packet/mod.rs</code></a></p>

```rust
    // Only the first fragment carries the transport header.
    if ip.is_later_fragment() {
        return Ok(Packet {
            link,
            network: Some(Network::Ip(ip)),
            transport: None,
            payload: ip_payload,
            cut: false,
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
            link,
            network: Some(Network::Ip(ip)),
            transport: Some(transport),
            payload,
            cut: false,
        }),
        Err(err) => {
            mode.tolerate(err)?;
            let transport = fixed_transport(ip.protocol(), ip_payload);
            Ok(cut_short(link, Some(Network::Ip(ip)), transport))
        }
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

## Strict and partial parsing

Chapter 7 ended with `render::parse` choosing between two functions: `parse`
for complete frames and `parse_partial` for frames the snapshot length cut
short. They differ in one decision: what to do with a `Truncated` error.

Consider a TCP packet captured with `-s 64`. The Ethernet and IPv4 headers
fit, but the TCP header, with 12 bytes of options, is 32 bytes long, and only
30 were captured. `parse` must report that: in a complete frame, a short
header means something is wrong. But in a frame the capture deliberately
cut, it's expected, and the first 20 bytes of the TCP header, with both
ports, are still there and worth showing.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L110-L124"><code>src/packet/mod.rs</code></a></p>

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
                    return Ok(cut_short(link, None, None));
```

The `?` returns the error in strict mode; in partial mode execution continues
and returns a packet with what was parsed so far:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L312-L330"><code>src/packet/mod.rs</code></a></p>

```rust
fn cut_short<'a>(link: Link, network: Option<Network>, transport: Option<Transport>) -> Packet<'a> {
    Packet {
        link,
        network,
        transport,
        payload: &[],
        cut: true,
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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/packet.rs#L643-L675"><code>tests/packet/packet.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/packet.rs#L778-L821"><code>tests/packet/packet.rs</code></a></p>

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
