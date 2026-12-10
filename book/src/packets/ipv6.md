# IPv6

IPv6 replaced IPv4's variable-length header with a simpler design: a fixed
40-byte header, followed by a **chain** of optional **extension headers**,
each naming the one after it. The fixed part is easier to parse than IPv4's.
The chain is harder: its length isn't known until it has been walked, one
header at a time.

The chain sounds like a linked list you have to chase through untrusted
memory. It's simpler than that: every extension header starts with the same
two bytes, "what comes next" and "how long am I". The parser reads those two
bytes, skips ahead, and repeats. The care goes into making sure a hostile
packet can't make it read too far or loop forever.

This chapter covers both, in the order
[`Ipv6Header::parse`](https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv6.rs)
reads them, and the IPv6 cases in `datagram_len`.

## The fixed header

```text
 byte   0       1       2       3
      ┌───┬─────┴─┬─────┴───────────────┐
  0   │ver│ traffic class │ flow label   │
      ├───────────────┼───────┬─────────┤
  4   │ payload length│ next  │ hop     │
      │               │ header│ limit   │
      ├───────────────┴───────┴─────────┤
  8   │ source address (16 bytes)       │
      │ …                               │
 24   │ destination address (16 bytes)  │
      │ …                               │
 40   └─────────────────────────────────┘ extension headers or payload
```

| Field          | Bytes   | Meaning                                                      |
|----------------|---------|--------------------------------------------------------------|
| version        | 0 (high nibble) | 6                                                     |
| traffic class  | 0–1     | priority bits, like IPv4's ToS; yeyo ignores it              |
| flow label     | 1–3     | groups packets of one flow; yeyo ignores it                  |
| payload length | 4–5     | bytes **after** the 40-byte header, extensions included      |
| next header    | 6       | what follows: an extension header, or the transport protocol |
| hop limit      | 7       | IPv4's TTL under an honest name                              |
| addresses      | 8–39    | 16 bytes each                                                |

Three differences from IPv4 matter to the parser:

- **No header length field.** The fixed header is always 40 bytes.
- **The payload length excludes the fixed header.** IPv4's total length
  includes it.
- **"Next header" replaces "protocol".** It names whatever comes next, which
  may be the transport protocol (6 TCP, 17 UDP, 58 ICMPv6) or an extension
  header.

## The parsed header

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv6.rs#L1-L49"><code>src/packet/ipv6.rs</code></a></p>

```rust
//! IPv6 headers and the extension-header chain.

use std::net::Ipv6Addr;

use crate::error::{Layer, YeyoError};

/// Size of the fixed IPv6 header.
pub const HEADER_LEN: usize = 40;
const VERSION: u8 = 6;

const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const AUTHENTICATION: u8 = 51;
const DESTINATION_OPTIONS: u8 = 60;

const EXTENSION_MIN_LEN: usize = 8;
const FRAGMENT_OFFSET_MASK: u16 = 0xfff8;
const MORE_FRAGMENTS: u16 = 0x0001;

/// Fields of an IPv6 fragment header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Fragment {
    /// Offset of this fragment's data, in bytes.
    pub offset: u16,
    /// More fragments follow this one.
    pub more_fragments: bool,
    /// Identifier shared by the fragments of one packet.
    pub identification: u32,
}

/// An IPv6 header and its extension-header chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Header {
    /// Declared bytes after the fixed header; 0 for jumbograms.
    pub payload_length: u16,
    /// Protocol after the extension headers, e.g. 6 for TCP.
    pub protocol: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Source address.
    pub src: Ipv6Addr,
    /// Destination address.
    pub dst: Ipv6Addr,
    /// Bytes used by the fixed header and its extension headers.
    pub header_len: usize,
    /// Fragment header fields, if the packet is a fragment.
    pub fragment: Option<Ipv6Fragment>,
}
```

Two fields are *results* of walking the chain rather than copies of header
bytes:

- **`protocol`** is the next-header value at the **end** of the chain, the
  real transport protocol. It's named `protocol` to match IPv4, so
  `IpHeader::protocol()` (chapter 8) works the same for both versions.
- **`header_len`** is 40 plus the length of every extension header, so the
  transport layer starts at `header_len`, as it does for IPv4.

`HEADER_LEN` is `pub` because `datagram_len` in `mod.rs` needs it.

The start of `parse` is the same as IPv4's: check the minimum length, then
the version.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv6.rs#L59-L78"><code>src/packet/ipv6.rs</code></a></p>

```rust
    pub fn parse(bytes: &[u8]) -> Result<Ipv6Header, YeyoError> {
        if bytes.len() < HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Ipv6,
                needed: HEADER_LEN,
                got: bytes.len(),
            });
        }

        let version = bytes[0] >> 4;
        if version != VERSION {
            return Err(YeyoError::Malformed {
                layer: Layer::Ipv6,
                reason: format!("version {version}, expected {VERSION}"),
            });
        }

        let mut protocol = bytes[6];
        let mut offset = HEADER_LEN;
        let mut fragment = None;
```

`protocol` starts as the fixed header's next-header byte, and `offset` at
byte 40. The loop below advances both. `fragment` starts as `None`; the
compiler infers its full type, `Option<Ipv6Fragment>`, from the line that
later assigns `Some(frag)`.

## Extension headers

Extension headers carry information that IPv4 kept in options or fixed
fields. Each one starts with the same two bytes: the **next header** value
for whatever follows it, and its own length.

```text
 IPv6 fixed header         hop-by-hop         routing            TCP header
 ┌──────────────────────┐  ┌──────────────┐   ┌──────────────┐   ┌─────────
 │ … next header = 0 …  │─▶│ next = 43    │──▶│ next = 6     │──▶│ ports …
 └──────────────────────┘  │ len, options │   │ len, data    │   └─────────
                           └──────────────┘   └──────────────┘
```

The ones yeyo walks:

| Value | Header                  | Carries                                               |
|-------|-------------------------|-------------------------------------------------------|
| 0     | hop-by-hop options      | options every router must look at; must come first    |
| 43    | routing                 | a list of addresses to route through                  |
| 44    | fragment                | fragmentation fields (below)                          |
| 51    | authentication (AH)     | Authentication Header: an integrity check for the packet (part of IPsec, IP Security) |
| 60    | destination options     | options for the destination only                      |

Anything else ends the chain. That includes the transport protocols, and also
59, "no next header" (nothing follows), and 50, ESP (Encapsulating Security
Payload), whose contents are encrypted and can't be parsed. In those cases
`protocol` ends as 59 or 50, and the packet's transport layer becomes
`Transport::Other` (chapter 8).

### Lengths

The length byte doesn't count bytes directly, and its unit depends on the
header. That comes from the specifications (RFC, Request for Comments,
documents: RFC 8200 for IPv6, RFC 4302 for AH):

| Header           | Length byte `n` means                          | Bytes          |
|------------------|------------------------------------------------|----------------|
| fragment         | (always 8 bytes; the byte is reserved)         | 8              |
| authentication   | 4-byte units, minus 2                          | `(n + 2) × 4`  |
| all others       | 8-byte units, not counting the first 8 bytes   | `(n + 1) × 8`  |

So `n = 0` means 8 bytes for most headers, the minimum: 2 bytes of next
header and length, and 6 bytes of content.

### The loop

Before the code, the idea in four words: read, check, skip, repeat. Hold
on to that while reading the loop; everything else in it is checks that
keep a hostile packet from making it read too far. If you'd like to see it
run first, the trace further down walks one packet through it.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv6.rs#L80-L131"><code>src/packet/ipv6.rs</code></a></p>

```rust
        while matches!(
            protocol,
            HOP_BY_HOP | ROUTING | FRAGMENT | AUTHENTICATION | DESTINATION_OPTIONS
        ) {
            if protocol == HOP_BY_HOP && offset != HEADER_LEN {
                return Err(YeyoError::Malformed {
                    layer: Layer::Ipv6Extension,
                    reason: format!(
                        "hop-by-hop header at offset {offset}, must directly follow the IPv6 header"
                    ),
                });
            }
            if bytes.len() < offset + EXTENSION_MIN_LEN {
                return Err(truncated(offset + EXTENSION_MIN_LEN, bytes.len()));
            }

            let ext_len = match protocol {
                FRAGMENT => EXTENSION_MIN_LEN,
                // AH counts 4-byte units minus 2 (RFC 4302); the others count 8-byte units
                // after the first 8 bytes (RFC 8200).
                AUTHENTICATION => (bytes[offset + 1] as usize + 2) * 4,
                _ => (bytes[offset + 1] as usize + 1) * 8,
            };
            if bytes.len() < offset + ext_len {
                return Err(truncated(offset + ext_len, bytes.len()));
            }

            let mut later_fragment = false;
            if protocol == FRAGMENT {
                let field = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
                let frag = Ipv6Fragment {
                    offset: field & FRAGMENT_OFFSET_MASK,
                    more_fragments: field & MORE_FRAGMENTS != 0,
                    identification: u32::from_be_bytes([
                        bytes[offset + 4],
                        bytes[offset + 5],
                        bytes[offset + 6],
                        bytes[offset + 7],
                    ]),
                };
                later_fragment = frag.offset > 0;
                fragment = Some(frag);
            }

            protocol = bytes[offset];
            offset += ext_len;

            // In a later fragment the bytes after this header are mid-stream data, not headers.
            if later_fragment {
                break;
            }
        }
```

Each pass handles one extension header at `offset`:

1. **Position rule.** The hop-by-hop header is only allowed directly after
   the fixed header, at offset 40. Found anywhere else, the packet breaks the
   specification: `Malformed`.
2. **Two length checks.** First that the 8-byte minimum exists, so the length
   byte at `offset + 1` can be read; then, once the real length is known,
   that the whole header exists. Each failure is `Truncated`, reported by a
   small helper that fills in `Layer::Ipv6Extension`:

   <p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv6.rs#L160-L166"><code>src/packet/ipv6.rs</code></a></p>

   ```rust
   fn truncated(needed: usize, got: usize) -> YeyoError {
       YeyoError::Truncated {
           layer: Layer::Ipv6Extension,
           needed,
           got,
       }
   }
   ```

3. **The length**, from the table above. `bytes[offset + 1] as usize` is
   converted before the arithmetic, so `(255 + 1) * 8 = 2048` can't overflow
   a `u8`.
4. **The fragment header**, if this is one (next section).
5. **Advance.** The next-header byte, at `offset`, says what follows; `offset`
   moves past this header.

**`break`** leaves the loop immediately; its use here is explained with the
fragment header below.

### Why the loop always ends

You saw the same argument for VLAN tags in chapter 9, and it works the same
way here. A loop that a packet controls must not run forever. This one
can't: every pass
either returns an error or advances `offset` by at least 8, and every pass
first checks that `offset + 8` bytes exist. A frame of `n` bytes allows at
most `(n − 40) / 8` passes. A packet built to loop, with each extension header
naming another, simply runs out of bytes and gets `Truncated`.

### The fragment header

IPv6 routers never fragment packets; only the sender may, and it says so with
a fragment header:

```text
 offset +0      +1       +2           +3        +4 … +7
 ┌─────────┬──────────┬──────────────────────┬──────────────────┐
 │ next    │ reserved │ offset (13 bits) │res│M│ identification   │
 └─────────┴──────────┴──────────────────────┴──────────────────┘
```

Bytes 2–3 hold the fragment offset in their top 13 bits and the "more
fragments" flag (`M`) in the lowest bit. The offset counts 8-byte units, like
IPv4's, but it sits *above* 3 unused bits, so the 16-bit field is
`offset_units × 8 + flags`. Masking away the low 3 bits therefore gives the
offset already multiplied by 8: `field & 0xfff8` is the offset in bytes, with
no shift needed.

```text
 field = 0x05a8 = 0000 0101 1010 1000
 field & 0xfff8 = 0000 0101 1010 1000 = 1448 bytes   (181 units)
 field & 0x0001 = 0                    no more fragments
```

The identification is 32 bits here, read with `u32::from_be_bytes` from four
bytes.

**Later fragments stop the walk.** In a fragment at a non-zero offset, the
bytes after the fragment header are data from the middle of the original
packet. If the code kept going, it would read that data as more extension
headers or as a transport header. So it records `later_fragment` before
advancing, and breaks out after: `protocol` keeps the value the fragment
header named, and `header_len` ends right after the fragment header.

### After the loop

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv6.rs#L133-L157"><code>src/packet/ipv6.rs</code></a></p>

```rust
        let payload_length = u16::from_be_bytes([bytes[4], bytes[5]]);
        if payload_length != 0 && offset > HEADER_LEN + usize::from(payload_length) {
            return Err(YeyoError::Malformed {
                layer: Layer::Ipv6,
                reason: format!(
                    "extension headers end at byte {offset}, past payload length {payload_length}"
                ),
            });
        }

        let mut src = [0u8; 16];
        src.copy_from_slice(&bytes[8..24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&bytes[24..40]);

        Ok(Ipv6Header {
            payload_length,
            protocol,
            hop_limit: bytes[7],
            src: Ipv6Addr::from(src),
            dst: Ipv6Addr::from(dst),
            header_len: offset,
            fragment,
        })
    }
```

**The extension headers must fit inside the declared payload.** If they end
past `40 + payload_length`, the header contradicts itself: `Malformed`. This
is the IPv6 counterpart of IPv4's "total length smaller than the header"
check, and it's what keeps `datagram_len`'s slices in bounds (below).

A payload length of **0** is exempt. It's used by **jumbograms**, packets
larger than 65,535 bytes (RFC 2675), which carry their real length in a
hop-by-hop option. It also appears in captures taken on the sending machine
with segmentation offload (chapter 2), where the card fills the length in
later. In both cases the captured bytes are the best information available.

**The addresses** are 16 bytes each. `[0u8; 16]` creates an array of 16 zero
bytes; **`copy_from_slice`** fills it from a 16-byte slice of the header.
`Ipv6Addr::from` then builds the address from the array. (The four-byte IPv4
address could be built from four individual bytes; sixteen would be
unreadable.)

### Trace: hop-by-hop, routing, UDP

A packet with a hop-by-hop header, then a routing header, then UDP, each
extension 8 bytes:

```text
pass  protocol  offset  checks                     ext_len  next protocol  new offset
────  ────────  ──────  ─────────────────────────  ───────  ─────────────  ──────────
—     0         40      (from byte 6)
1     0         40      hop-by-hop at 40 ✓, 48 ≤ len ✓   8   43             48
2     43        48      56 ≤ len ✓                       8   17             56
—     17                17 is not an extension: stop
result: protocol 17 (UDP), header_len 56
```

## The IPv6 cases of `datagram_len`

Chapter 10 showed how `datagram_len` trims a packet to its declared length.
The IPv6 arms:

```rust
            // Zero means a jumbogram (RFC 2675) or an offloaded capture; trust what was captured.
            IpHeader::V6(h) if h.payload_length == 0 => captured,
            IpHeader::V6(h) => ipv6::HEADER_LEN + usize::from(h.payload_length),
```

The declared length is 40 plus the payload length, because IPv6's length
field excludes the fixed header. With a payload length of 0, there's no
declared length to trust, so the captured length is used.

The slices that follow, `&after_link[..end]` and `&datagram[header_len..]`,
are safe for the same reasons as IPv4's: `header_len` bytes were captured
(every pass of the loop checked), and `header_len ≤ 40 + payload_length` (the
check after the loop). With a payload length of 0, `end` is the captured
length, which is at least `header_len`.

## Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/ipv6.rs#L84-L214"><code>tests/packet/ipv6.rs</code></a></p>

```rust
#[test]
fn test_parse_extension_chain_ok() -> Result<(), Box<dyn Error>> {
    let routing = common::ipv6_ext(17, &[]);
    let dest_opts = common::ipv6_ext(43, &routing);
    let bytes = common::ipv6(0, SRC, DST, &common::ipv6_ext(60, &dest_opts));

    let ip = Ipv6Header::parse(&bytes)?;

    assert_eq!(ip.protocol, 17);
    assert_eq!(ip.header_len, 64);
    Ok(())
}

#[test]
fn test_parse_authentication_header_ok() -> Result<(), Box<dyn Error>> {
    let ah = [6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let bytes = common::ipv6(51, SRC, DST, &ah);

    let ip = Ipv6Header::parse(&bytes)?;

    assert_eq!(ip.header_len, 52);
    assert_eq!(ip.protocol, 6);
    Ok(())
}

#[test]
fn test_parse_later_fragment_stops_walk_ok() -> Result<(), Box<dyn Error>> {
    let frag = common::ipv6_fragment(43, 1448, false, 7, &[0xff; 8]);
    let bytes = common::ipv6(44, SRC, DST, &frag);

    let ip = Ipv6Header::parse(&bytes)?;

    assert_eq!(ip.protocol, 43);
    assert_eq!(ip.header_len, 48);
    assert_eq!(ip.fragment.map(|f| f.offset), Some(1448));
    Ok(())
}

#[test]
fn test_parse_hop_by_hop_not_first_err() {
    let inner = common::ipv6_ext(0, &common::ipv6_ext(6, &[]));
    let bytes = common::ipv6(60, SRC, DST, &inner);

    assert_eq!(
        Ipv6Header::parse(&bytes),
        Err(YeyoError::Malformed {
            layer: Layer::Ipv6Extension,
            reason: "hop-by-hop header at offset 48, must directly follow the IPv6 header"
                .to_string(),
        })
    );
}

#[test]
fn test_parse_extensions_past_payload_length_err() {
    let mut bytes = common::ipv6(0, SRC, DST, &common::ipv6_ext(17, &[]));
    bytes[4..6].copy_from_slice(&4u16.to_be_bytes());

    let result = Ipv6Header::parse(&bytes);

    assert_eq!(
        result.err(),
        Some(YeyoError::Malformed {
            layer: Layer::Ipv6,
            reason: "extension headers end at byte 48, past payload length 4".to_string(),
        })
    );
}
```

The helpers build extension headers inside out: `common::ipv6_ext(next,
payload)` writes an 8-byte extension header naming `next`, followed by
`payload`. So `test_parse_extension_chain_ok` builds hop-by-hop → destination
options → routing → UDP, three headers of 8 bytes: `header_len` 40 + 24 = 64.

Each test targets one rule:

| Test                                           | Rule                                              |
|------------------------------------------------|---------------------------------------------------|
| `test_parse_extension_chain_ok`                | the walk follows each next-header value           |
| `test_parse_extension_length_field_ok`         | `(n + 1) × 8` with `n = 1`: 16 bytes              |
| `test_parse_authentication_header_ok`          | AH's `(n + 2) × 4` with `n = 1`: 12 bytes         |
| `test_parse_first_fragment_ok`                 | offset 0: the walk continues to UDP               |
| `test_parse_later_fragment_stops_walk_ok`      | offset 1448: stop, `protocol` stays 43            |
| `test_parse_extension_header_truncated_err`    | the 8-byte minimum check                          |
| `test_parse_extension_length_exceeds_data_err` | the full-length check                             |
| `test_parse_hop_by_hop_not_first_err`          | the position rule                                 |
| `test_parse_extensions_past_payload_length_err` | headers past the declared payload               |
| `test_parse_extensions_exactly_fill_payload_length_ok` | the boundary of that check: equal is fine |
| `test_parse_zero_payload_length_with_extensions_ok` | 0 is exempt                                  |

The later-fragment test is the most telling. Its fragment header names 43
(routing) as the next header, and the data after it is 8 bytes of `0xff`,
which would parse as a routing header if the walk continued. The test checks
that it stops: `protocol` is 43 and `header_len` is 48, right after the
fragment header.

The AH test's 12-byte header also exercises the bound on the walk: with the
other formula, `(1 + 1) × 8 = 16`, the parser would want 4 bytes that aren't
there and fail with `Truncated`.

## What to take away

- IPv6's fixed header is always 40 bytes, so its start is simpler than
  IPv4's: one length check, one version check.
- Extension headers form a chain. Each starts with "next header" and "my
  length", so the walk is: read, check, skip, repeat.
- Lengths come in different units per header type: 8-byte units for most,
  4-byte for AH, fixed 8 for fragments.
- The walk always ends, because each pass moves at least 8 bytes forward
  after checking they exist. It also stops at a later fragment, whose bytes
  are data, not headers.
- The chain has to fit inside the declared payload length, except when that
  length is 0.

## Try it

1. A routing header's length byte is 2. How many bytes is it? An
   authentication header's length byte is 4. How many bytes is that?
2. A fragment header's bytes 2–3 are `0x0b 0x51`. What are the offset in
   bytes and the more-fragments flag?
3. The fixed header's next header is 60 (destination options), and that
   header names 0 (hop-by-hop). What does `parse` return?
4. A packet has payload length 0 and 1,000 bytes after the link layer. What
   does `datagram_len` return, and why?
5. A 104-byte packet is 40 bytes of fixed header followed by 8-byte
   destination-options headers, each naming 60 again. How many passes run,
   and how does it end?

<details>
<summary>Answers</summary>

1. Routing: `(2 + 1) × 8` = 24 bytes. AH: `(4 + 2) × 4` = 24 bytes.
2. `0x0b51 & 0xfff8` = `0x0b50` = 2896 bytes (362 units). `0x0b51 & 1` = 1:
   more fragments follow.
3. `Malformed` on `Ipv6Extension`: "hop-by-hop header at offset 48, must
   directly follow the IPv6 header".
4. 1,000. A payload length of 0 means a jumbogram or an offloaded capture,
   so the captured length is the best information there is.
5. Eight passes read headers at offsets 40, 48, …, 96, each ending at most at
   byte 104. The ninth, at offset 104, needs 112 bytes:
   `Truncated { layer: Ipv6Extension, needed: 112, got: 104 }`.

</details>

<div class="next">

Next: [TCP and UDP](tcp-udp.md): ports, flags, and where the payload starts.

</div>
