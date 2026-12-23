# TCP and UDP

The transport layer says which **program** on each machine a packet belongs
to. Both of the common transport protocols do that with **ports**: 16-bit
numbers, one for the sender and one for the receiver. A web server listens on
port 80 or 443; the browser talking to it uses a temporary port such as
51034. An IP address and a port together, `10.0.0.5:443`, identify one end of
a conversation.

The two protocols differ in everything else:

| | TCP (Transmission Control Protocol) | UDP (User Datagram Protocol) |
|---|---|---|
| Connection | opened with a handshake, closed explicitly | none: each packet stands alone |
| Delivery | reliable, in order; lost data is resent | best effort; may be lost or reordered |
| Header | 20 to 60 bytes | always 8 bytes |
| Used by | HTTP, TLS, SSH, email | DNS, video calls, games, QUIC |

(TLS is Transport Layer Security, the encryption behind HTTPS, HTTP Secure;
SSH is Secure Shell; QUIC is the transport under HTTP/3, a name rather than an
abbreviation.)

After IPv4 and IPv6, these two are a relief. TCP's header uses the same
tricks as IPv4's (a length in 4-byte words, a byte of flags), and UDP's is
four numbers. The new idea in this chapter is a small one: wrapping the flag
byte in a type of its own, so code can't ask about the wrong bit.

This chapter covers both parsers, how `layers` cuts out each payload, and the
`Endpoints` type the rest of yeyo uses to name a conversation.

## TCP

```text
 byte   0       1       2       3
      ┌───────────────┬───────────────┐
  0   │ source port   │ dest port     │
      ├───────────────┴───────────────┤
  4   │ sequence number               │
      ├───────────────────────────────┤
  8   │ acknowledgment number         │
      ├───┬───┬───────┬───────────────┤
 12   │off│rsv│ flags │ window        │
      ├───┴───┴───────┼───────────────┤
 16   │ checksum      │ urgent pointer│
      ├───────────────┴───────────────┤
 20   │ options (0–40 bytes) …        │
      └───────────────────────────────┘
```

| Field                  | Bytes  | Meaning                                                       |
|------------------------|--------|---------------------------------------------------------------|
| ports                  | 0–3    | sender's and receiver's port                                  |
| sequence number        | 4–7    | position of this segment's first data byte in the sender's stream |
| acknowledgment number  | 8–11   | the next byte the sender expects from the other side          |
| data offset            | 12 (high nibble) | header length in 4-byte words, like IPv4's IHL      |
| flags                  | 13     | 8 one-bit flags (below)                                       |
| window                 | 14–15  | how many more bytes the sender is willing to receive          |
| checksum               | 16–17  | covers header and data; not verified, as for IPv4             |
| urgent pointer         | 18–19  | rarely used                                                   |

The **data offset** is the TCP counterpart of IPv4's IHL: the header length
in 4-byte words, 5 to 15, so 20 to 60 bytes. It's in the **high** nibble of
byte 12 (IPv4's IHL is in the low nibble of byte 0), so it's read with a shift
instead of a mask.

### The flags

Byte 13 holds eight flags, one bit each:

| Bit | Value  | Flag | Name                       | Means                                  |
|-----|--------|------|----------------------------|----------------------------------------|
| 0   | `0x01` | FIN  | finish                     | the sender has no more data            |
| 1   | `0x02` | SYN  | synchronize                | opens a connection                     |
| 2   | `0x04` | RST  | reset                      | aborts the connection                  |
| 3   | `0x08` | PSH  | push                       | pass the data to the application now   |
| 4   | `0x10` | ACK  | acknowledgment             | the acknowledgment number is valid     |
| 5   | `0x20` | URG  | urgent                     | the urgent pointer is valid            |
| 6   | `0x40` | ECE  | ECN-Echo                   | congestion was signalled (ECN, Explicit Congestion Notification) |
| 7   | `0x80` | CWR  | Congestion Window Reduced  | the sender slowed down in response     |

A connection opens with a **three-way handshake**: the client sends SYN, the
server answers SYN+ACK, the client sends ACK. yeyo's live view uses exactly
that to decide which side of a conversation is the client (Part VI).

### `TcpFlags`

The flags could simply be a `u8`, and code would ask `flags & 0x02 != 0`.
That works, but nothing stops someone writing `0x20` when they meant SYN, or
`0x12` thinking it's one flag. The fix is to give the byte a type of its own
that only knows the eight named flags:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/tcp.rs#L1-L38"><code>src/packet/tcp.rs</code></a></p>

```rust
//! TCP headers and flags.

use crate::error::{Layer, YeyoError};

const MIN_HEADER_LEN: usize = 20;

/// The 8 TCP flag bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags(u8);

impl TcpFlags {
    /// No more data from the sender.
    pub const FIN: TcpFlags = TcpFlags(0x01);
    /// Synchronize sequence numbers: opens a connection.
    pub const SYN: TcpFlags = TcpFlags(0x02);
    /// Reset the connection.
    pub const RST: TcpFlags = TcpFlags(0x04);
    /// Push buffered data to the application.
    pub const PSH: TcpFlags = TcpFlags(0x08);
    /// The acknowledgment number is valid.
    pub const ACK: TcpFlags = TcpFlags(0x10);
    /// The urgent pointer is valid.
    pub const URG: TcpFlags = TcpFlags(0x20);
    /// ECN echo.
    pub const ECE: TcpFlags = TcpFlags(0x40);
    /// Congestion window reduced.
    pub const CWR: TcpFlags = TcpFlags(0x80);

    /// Whether every bit of `flag` is set.
    pub fn contains(self, flag: TcpFlags) -> bool {
        self.0 & flag.0 == flag.0
    }

    /// The raw flag byte.
    pub fn bits(self) -> u8 {
        self.0
    }
}
```

`TcpFlags` is a **newtype** (chapter 5) around the flag byte. Its field is
private: code outside the module can't build a `TcpFlags` from an arbitrary
number or reach into `.0`. It can only use what the type offers:

- **Associated constants.** `pub const SYN: TcpFlags = TcpFlags(0x02);` inside
  the `impl` block defines a constant that belongs to the type, used as
  `TcpFlags::SYN`. Code that checks for SYN names it, instead of writing
  `0x02` and hoping it's the right bit.
- **`contains`.** `self.0 & flag.0 == flag.0` is true when every bit set in
  `flag` is also set in `self`. (`==` binds more loosely than `&`, so the AND
  happens first.) For a single flag, that's "is this bit set". For a
  combination, it's "are all of these set".
- **`bits`.** The raw byte, for displaying flags or comparing them in tests.

Compared with passing the raw `u8` around, the newtype makes a mistake like
`flags.contains(0x20)` (which flag is `0x20`?) impossible to write: the
argument must be a `TcpFlags`, and the only `TcpFlags` values outside the
module are the named constants and parsed headers.

### The header struct and parser

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/tcp.rs#L40-L111"><code>src/packet/tcp.rs</code></a></p>

```rust
/// A TCP header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// Header length in bytes, including options (20-60).
    pub header_len: usize,
    /// Flag bits.
    pub flags: TcpFlags,
    /// Receive window.
    pub window: u16,
    /// Checksum as sent; not verified.
    pub checksum: u16,
    /// Urgent pointer.
    pub urgent_pointer: u16,
}

impl TcpHeader {
    /// Parses a TCP header and skips its options.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] if the header or its options are cut short,
    /// [`YeyoError::Malformed`] for a header length under 20.
    pub fn parse(bytes: &[u8]) -> Result<TcpHeader, YeyoError> {
        let header = Self::parse_fixed(bytes)?;
        if bytes.len() < header.header_len {
            return Err(YeyoError::Truncated {
                layer: Layer::Tcp,
                needed: header.header_len,
                got: bytes.len(),
            });
        }
        Ok(header)
    }

    // Reads the 20 fixed bytes only, for headers whose options were cut off.
    pub(crate) fn parse_fixed(bytes: &[u8]) -> Result<TcpHeader, YeyoError> {
        if bytes.len() < MIN_HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Tcp,
                needed: MIN_HEADER_LEN,
                got: bytes.len(),
            });
        }

        let header_len = (bytes[12] >> 4) as usize * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(YeyoError::Malformed {
                layer: Layer::Tcp,
                reason: format!("header length {header_len}, minimum {MIN_HEADER_LEN}"),
            });
        }
        Ok(TcpHeader {
            src_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            dst_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            seq: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            ack: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            header_len,
            flags: TcpFlags(bytes[13]),
            window: u16::from_be_bytes([bytes[14], bytes[15]]),
            checksum: u16::from_be_bytes([bytes[16], bytes[17]]),
            urgent_pointer: u16::from_be_bytes([bytes[18], bytes[19]]),
        })
    }
}
```

The work is split in two functions, so the partial parsing of chapter 8 can
reuse half of it:

- **`parse_fixed`** checks and reads the 20 fixed bytes. It needs only those
  20 bytes, whatever the data offset says, and it still rejects a data offset
  below 5 as `Malformed`.
- **`parse`** calls `parse_fixed`, then adds the one check `parse_fixed`
  skips: that all `header_len` bytes, options included, were captured.

`fixed_transport` in `mod.rs` calls `parse_fixed` directly, so a frame cut in
the middle of the TCP options still shows its ports and flags. `parse_fixed`
is **`pub(crate)`**: callable anywhere in the yeyo library, but not by users
of it, who should always use the strict `parse`.

`Self::parse_fixed` calls an associated function of the type being
implemented; `Self` is `TcpHeader` here.

yeyo skips the options rather than parsing them. They carry things like the
maximum segment size and timestamps, which matter for TCP performance but not
for showing what a packet is.

The **sequence and acknowledgment numbers** are 32-bit, read with
`u32::from_be_bytes` from four bytes.

### Cutting out the TCP payload

In `layers`:

```rust
        PROTO_TCP => TcpHeader::parse(ip_payload).map(|tcp| {
            let payload = &ip_payload[tcp.header_len..];
            (Transport::Tcp(tcp), payload)
        }),
```

The payload is everything after the TCP header, up to the end of the IP
payload. `&ip_payload[tcp.header_len..]` can't panic: `parse` succeeded, which
means `ip_payload` has at least `header_len` bytes. The end was already
fixed by `datagram_len` (chapter 10), so padding is gone.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/tcp.rs#L7-L51"><code>tests/packet/tcp.rs</code></a></p>

```rust
fn flags(bits: u8) -> TcpFlags {
    TcpHeader::parse(&common::tcp(1, 2, bits, &[]))
        .expect("builder produces a valid header")
        .flags
}

#[test]
fn test_flags_each_bit_ok() {
    assert!(flags(0x01).contains(TcpFlags::FIN));
    assert!(flags(0x02).contains(TcpFlags::SYN));
    assert!(flags(0x04).contains(TcpFlags::RST));
    assert!(flags(0x08).contains(TcpFlags::PSH));
    assert!(flags(0x10).contains(TcpFlags::ACK));
    assert!(flags(0x20).contains(TcpFlags::URG));
    assert!(flags(0x40).contains(TcpFlags::ECE));
    assert!(flags(0x80).contains(TcpFlags::CWR));
}

#[test]
fn test_flags_syn_ack_ok() {
    let f = flags(0x12);

    assert!(f.contains(TcpFlags::SYN));
    assert!(f.contains(TcpFlags::ACK));
    assert!(!f.contains(TcpFlags::FIN));
    assert!(!f.contains(TcpFlags::RST));
}
```

Tests can't build a `TcpFlags` directly, since its field is private. The
helper gets one the way real code does: by parsing a header. **`expect`** is
used here, in test code, where a failure means the test helper itself is
broken; its message says what was assumed. (Non-test code in yeyo avoids
`expect` on anything input can influence, chapter 4.)

`test_flags_each_bit_ok` would catch two constants with swapped values;
`test_flags_syn_ack_ok` checks a combination (`0x12` = SYN + ACK, the
handshake's second packet) and that flags that aren't set aren't reported.

The boundary tests follow the IPv4 pattern: a 19-byte header, a data offset of
4 and of 0, the maximum of 15 with 60 bytes (valid) and 59 bytes (truncated).

## UDP

UDP's header is four 16-bit fields, 8 bytes, with no options:

```text
 byte   0       1       2       3
      ┌───────────────┬───────────────┐
  0   │ source port   │ dest port     │
      ├───────────────┼───────────────┤
  4   │ length        │ checksum      │
      └───────────────┴───────────────┘
```

**Length** counts the header and the data, so it's at least 8.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/udp.rs"><code>src/packet/udp.rs</code></a></p>

```rust
/// Size of a UDP header.
pub const HEADER_LEN: usize = 8;

/// A UDP header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHeader {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Length of the header and data as declared.
    pub length: u16,
    /// Checksum as sent; not verified.
    pub checksum: u16,
}

impl UdpHeader {
    /// Parses a UDP header.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] under 8 bytes, [`YeyoError::Malformed`] for a
    /// declared length under 8.
    pub fn parse(bytes: &[u8]) -> Result<UdpHeader, YeyoError> {
        if bytes.len() < HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Udp,
                needed: HEADER_LEN,
                got: bytes.len(),
            });
        }

        let length = u16::from_be_bytes([bytes[4], bytes[5]]);
        if (length as usize) < HEADER_LEN {
            return Err(YeyoError::Malformed {
                layer: Layer::Udp,
                reason: format!("length {length}, minimum {HEADER_LEN}"),
            });
        }

        Ok(UdpHeader {
            src_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            dst_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            length,
            checksum: u16::from_be_bytes([bytes[6], bytes[7]]),
        })
    }
}
```

The same pattern again: check the size, check the one field that can be
nonsense, read the rest. A length larger than the captured data isn't an
error here, for the same reason as IPv4's total length: the capture may have
cut the data, and the header itself is complete.

### Cutting out the UDP payload

UDP has its own length, and it doesn't always agree with IP's. Which one do
we believe? Both: the payload ends at whichever comes first.

```rust
        PROTO_UDP => UdpHeader::parse(ip_payload).map(|udp| {
            // Bytes past the UDP length are not UDP data; a snaplen cut can also end it early.
            let end = usize::from(udp.length).min(ip_payload.len());
            (Transport::Udp(udp), &ip_payload[udp::HEADER_LEN..end])
        }),
```

| Case                                   | `udp.length` | `ip_payload.len()` | `end` | Payload                  |
|----------------------------------------|--------------|--------------------|-------|--------------------------|
| normal                                 | 13           | 13                 | 13    | 5 data bytes             |
| UDP length shorter than IP payload     | 13           | 17                 | 13    | the 5 bytes UDP declares |
| UDP length longer (cut, or a lie)      | 65535        | 13                 | 13    | what was captured        |

The slice can't panic: `end ≥ 8` because `parse` rejected any `length` under 8
and checked that `ip_payload` has at least 8 bytes, so both sides of `min` are
at least 8.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/packet.rs#L366-L390"><code>tests/packet/packet.rs</code></a></p>

```rust
#[test]
fn test_payload_udp_length_shorter_than_ip_ok() -> Result<(), Box<dyn Error>> {
    let mut udp_bytes = common::udp(12345, 53, b"query");
    udp_bytes.extend_from_slice(b"junk");
    let ip_bytes = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &udp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"query");
    Ok(())
}

#[test]
fn test_payload_udp_length_longer_than_data_clamped_ok() -> Result<(), Box<dyn Error>> {
    let mut udp_bytes = common::udp(12345, 53, b"query");
    udp_bytes[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    let ip_bytes = common::ipv4(17, [10, 0, 0, 1], [8, 8, 8, 8], &udp_bytes);
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"query");
    Ok(())
}
```

These are rows 2 and 3 of the table. In the first, `common::udp` writes a
length of 13 (8 + 5 for `query`), and 4 more bytes are appended after it, so
the IP payload is 17: the `junk` must not appear. In the second, the length
is rewritten to the largest possible value, `u16::MAX` (65535), and the
payload must stop at the captured data.

One more test shows the layers working together. A TCP header is fully
captured, but the IP header's total length says the packet ends 10 bytes into
it:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/packet.rs#L392-L409"><code>tests/packet/packet.rs</code></a></p>

```rust
#[test]
fn test_payload_ip_length_cuts_tcp_header_err() {
    let tcp_bytes = common::tcp(51000, 80, 0x18, b"data");
    let mut ip_bytes = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp_bytes);
    ip_bytes[2..4].copy_from_slice(&30u16.to_be_bytes());
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let result = Packet::parse(LinkType::Ethernet, &bytes);

    assert_eq!(
        result.err(),
        Some(YeyoError::Truncated {
            layer: Layer::Tcp,
            needed: 20,
            got: 10,
        })
    );
}
```

`datagram_len` trims the IP packet to 30 bytes, leaving 10 for TCP, and the
TCP parser reports exactly that. The bytes after position 30 exist in the
frame but are outside the IP packet, so TCP never sees them.

## `Endpoints`

Most of yeyo, from the display filter's `tcp.port` to the live view's
conversations, needs one thing from a TCP or UDP packet: who's talking to
whom.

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

A **`SocketAddr`** is the standard library's address-plus-port type, for IPv4
or IPv6: `10.0.0.5:443` or `[2001:db8::1]:443`. `Endpoints` derives **`Hash`**,
which lets it be used as a key in a `HashMap` (a lookup table); the live
view's table of conversations is keyed by a value built from it (Part VI).
Everything in it is `Copy`, so `Endpoints` is `Copy` too.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L392-L438"><code>src/packet/mod.rs</code></a></p>

```rust
impl Packet<'_> {
    /// The IP header, if the network layer is IPv4 or IPv6.
    pub fn ip(&self) -> Option<&IpHeader> {
        match &self.network {
            Some(Network::Ip(ip)) => Some(ip),
            _ => None,
        }
    }

    /// TCP payload bytes that were on the wire but not captured, because of the snaplen.
    pub fn missing(&self) -> usize {
        // A header can declare any length; only what the capture really cut counts.
        self.absent.min(self.wire_len.saturating_sub(self.captured))
    }

    /// The ARP message, if this is ARP.
    pub fn arp(&self) -> Option<&Arp> {
        match &self.network {
            Some(Network::Arp(arp)) => Some(arp),
            _ => None,
        }
    }

    /// Protocol and both socket addresses, for TCP and UDP packets only.
    pub fn endpoints(&self) -> Option<Endpoints> {
        let ip = self.ip()?;
        let (src_port, dst_port) = match self.transport.as_ref()? {
            Transport::Tcp(tcp) => (tcp.src_port, tcp.dst_port),
            Transport::Udp(udp) => (udp.src_port, udp.dst_port),
            Transport::Icmp(_) | Transport::Icmpv6(_) | Transport::Other(_) => return None,
        };
        Some(Endpoints {
            protocol: ip.protocol(),
            src: SocketAddr::new(ip.src(), src_port),
            dst: SocketAddr::new(ip.dst(), dst_port),
        })
    }
}

impl IpHeader {
    /// Source address.
    pub fn src(&self) -> IpAddr {
        match self {
            IpHeader::V4(h) => IpAddr::V4(h.src),
            IpHeader::V6(h) => IpAddr::V6(h.src),
        }
    }
```

`impl Packet<'_>` implements methods for a `Packet` of any lifetime; `'_`
means none of these methods care which.

`ip()` and `arp()` are **accessors** for the common questions "does this
packet have an IP header?" and "is it ARP?". `match &self.network` matches on
a reference, so the patterns bind references (`ip` is an `&IpHeader`) and
nothing is moved out of the packet.

`missing()` says how many bytes of TCP data were on the wire but not captured.
`absent` (chapter 8) is what the headers claim is missing, and a header can
claim anything. So the answer is capped by what the capture really cut: the
frame's length on the wire minus the bytes captured. On a complete frame
that's 0, whatever the headers say.

`endpoints()` uses `?` on `Option`s, which returns `None` early: no IP header
means no endpoints; no transport layer means none either.
**`self.transport.as_ref()`** turns `&Option<Transport>` into
`Option<&Transport>`, so `?` can take the reference out without moving the
`Transport` out of the packet. The `match` lists every variant explicitly,
rather than ending with `_`: if a new transport variant is ever added, the
compiler will point at this `match`, and someone will have to decide whether
it has ports.

`IpHeader::src()` returns an **`IpAddr`**, the standard library's enum of
`V4(Ipv4Addr)` or `V6(Ipv6Addr)`, so callers handle both IP versions with one
type.

## What to take away

- Ports say which program a packet belongs to. TCP and UDP both start with
  them.
- TCP's header length works like IPv4's IHL. `parse_fixed` reads the 20
  fixed bytes, and `parse` adds the options check, so a cut header still
  shows its ports.
- `TcpFlags` is a newtype: only named flags exist outside the module, so a
  wrong bit can't be written.
- UDP is 8 bytes. Its payload ends at the smaller of the UDP length and the
  IP payload.
- `Endpoints` is "who's talking to whom", and most of yeyo asks for that
  rather than for raw headers.

## Try it

1. Byte 12 of a TCP header is `0x80`. What is `header_len`? And for `0x30`?
2. Byte 13 is `0x18`. Which flags are set? What does
   `flags.contains(TcpFlags::SYN)` return?
3. Why can't code outside `packet::tcp` write `TcpFlags(0x20)`?
4. A UDP header declares length 4. What does `UdpHeader::parse` return?
5. A UDP header declares length 20, and `ip_payload` is 15 bytes. How long
   is the payload?
6. `endpoints()` lists `Icmp`, `Icmpv6` and `Other` instead of using `_`.
   What does that buy?

<details>
<summary>Answers</summary>

1. `0x80 >> 4` = 8, × 4 = 32 bytes. `0x30`: 3 × 4 = 12, below 20, so
   `Malformed`.
2. `0x18` = `0x10 | 0x08`: ACK and PSH. `contains(SYN)` is `false`.
3. The field of `TcpFlags` is private, so its constructor is too. Outside the
   module, the only values are the named constants and parsed headers.
4. `Malformed`: "length 4, minimum 8".
5. 7 bytes: `end = min(20, 15)` = 15, and the payload is `[8..15]`.
6. If a new `Transport` variant is added, this `match` stops compiling until
   someone decides whether the new protocol has ports. A `_` would silently
   return `None` for it.

</details>

<div class="next">

Next: [ICMP, ICMPv6 and ARP](icmp-arp.md): the protocols without ports.

</div>
