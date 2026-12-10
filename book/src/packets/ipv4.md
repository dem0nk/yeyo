# IPv4

[`src/packet/ipv4.rs`](https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv4.rs)
parses an IPv4 header. Its one public function, `Ipv4Header::parse`, takes the
bytes that follow the link layer and returns either a filled-in `Ipv4Header`
or an error. This chapter goes through the header field by field, in the order
the parser reads it, and then shows how `Packet::parse` uses the result to cut
out the payload.

IPv4 is where bit-level parsing starts in earnest: nibbles, masks, flags
packed into the same two bytes as a number. None of it is hard once you've
seen each operator on its own, so that's how the chapter introduces them.

## The header

An IPv4 header is 20 bytes of fixed fields, optionally followed by up to 40
bytes of options:

```text
 byte   0       1       2       3
      ┌───────┬───────┬───────────────┐
  0   │ver│IHL│  ToS  │ total length  │
      ├───────┴───────┼───┬───────────┤
  4   │identification │flg│ frag offset│
      ├───────┬───────┼───┴───────────┤
  8   │  TTL  │ proto │   checksum    │
      ├───────┴───────┴───────────────┤
 12   │        source address         │
      ├───────────────────────────────┤
 16   │      destination address      │
      ├───────────────────────────────┤
 20   │   options (0–40 bytes) …      │
      └───────────────────────────────┘
```

| Field              | Bytes      | Meaning                                                    |
|--------------------|------------|------------------------------------------------------------|
| version, IHL       | 0          | IP version (4), and the header length                      |
| ToS                | 1          | Type of Service: priority and congestion bits; yeyo ignores it |
| total length       | 2–3        | header plus payload, in bytes                              |
| identification     | 4–5        | shared by all fragments of one packet                      |
| flags, fragment offset | 6–7    | fragmentation control (section 10.4)                       |
| TTL                | 8          | Time To Live: how many more routers may forward it         |
| protocol           | 9          | what's in the payload: 6 TCP, 17 UDP, 1 ICMP …             |
| checksum           | 10–11      | detects damaged headers; yeyo doesn't check it             |
| source, destination | 12–19     | 4-byte IPv4 addresses                                      |

yeyo doesn't verify the checksum. A sniffer on the sending machine often sees
packets *before* the network card fills the checksum in (an optimisation
called **checksum offload**), so a correct packet would look damaged.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv4.rs#L1-L37"><code>src/packet/ipv4.rs</code></a></p>

```rust
//! IPv4 headers, with options and fragment fields.

use std::net::Ipv4Addr;

use crate::error::{Layer, YeyoError};

const MIN_HEADER_LEN: usize = 20;
const VERSION: u8 = 4;
const DONT_FRAGMENT: u16 = 0x4000;
const MORE_FRAGMENTS: u16 = 0x2000;
const OFFSET_MASK: u16 = 0x1fff;
const OFFSET_UNIT: u16 = 8;

/// An IPv4 header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Header length in bytes, including options (20-60).
    pub header_len: usize,
    /// Length of the whole datagram as declared.
    pub total_length: u16,
    /// Identifier shared by the fragments of one datagram.
    pub identification: u16,
    /// The don't-fragment flag.
    pub dont_fragment: bool,
    /// More fragments follow this one.
    pub more_fragments: bool,
    /// Offset of this fragment's data, in bytes.
    pub fragment_offset: u16,
    /// Time to live.
    pub ttl: u8,
    /// Protocol of the payload, e.g. 6 for TCP.
    pub protocol: u8,
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
}
```

The struct stores values in the form the rest of yeyo wants, not the form
they had on the wire: the header length in bytes rather than in 4-byte words,
the flags as `bool`s, the fragment offset in bytes rather than in 8-byte
units, the addresses as `Ipv4Addr`, the standard library's IPv4 address type.
Every conversion happens once, here, and nothing else in yeyo has to know the
wire format.

## 10.1 Version and header length

The first byte of an IPv4 header looks like the worst part of the chapter: bit
shifts, masks, a length counted in units that aren't bytes. It's four short
checks. By the end of this section you'll read `(bytes[0] & 0x0f) as usize * 4`
as easily as `x + 1`.

### What the four checks are for

Before yeyo trusts any field, it has to answer two questions:

1. Are these bytes an IPv4 header at all?
2. How long is the header?

Everything after this section reads fields at fixed offsets. If either answer
is wrong, every one of those reads is wrong too. So the parser settles both
first, and gives up early with a precise error if it can't.

### Reading the first byte

Byte 0 holds two numbers, 4 bits each. A 4-bit half of a byte is called a
**nibble**. The high nibble is the IP **version**; the low nibble is the
**IHL (Internet Header Length)**:

```text
 byte 0 = 0x45

   bit:  7   6   5   4   3   2   1   0
       ┌───┬───┬───┬───┬───┬───┬───┬───┐
       │ 0 │ 1 │ 0 │ 0 │ 0 │ 1 │ 0 │ 1 │
       └───┴───┴───┴───┴───┴───┴───┴───┘
        version = 4       IHL = 5
```

**The version** is 4 for IPv4 and 6 for IPv6, in the same place in both.
That's what lets `ip_by_version` (chapter 9) peek at it and pick a parser. It
sends 6 to the IPv6 parser and everything else here, so this parser must
reject anything that isn't 4.

**The IHL** counts the header in 32-bit **words**, 4 bytes each, not in bytes.
Multiply by 4 to get bytes:

| IHL  | Header length | What it means                                 |
|------|---------------|-----------------------------------------------|
| 0–4  | 0–16 bytes    | Invalid: the fixed fields alone take 20 bytes |
| 5    | 20 bytes      | No options. Almost all traffic                |
| 6    | 24 bytes      | 4 bytes of options, e.g. Router Alert         |
| 15   | 60 bytes      | The largest value 4 bits can hold             |

Why words? Four bits only count to 15. Fifteen bytes is too short for the
fixed fields; fifteen words is 60 bytes, room for 40 bytes of options. It also
forces the header to a multiple of 4 bytes, which kept the fields after it
aligned for the hardware IPv4 was designed on.

**Options** sit between the 20 fixed bytes and the payload. They're rare, and
we won't decode them: yeyo only needs to know how many bytes to skip. But it
must skip the right number, or every later field shifts.

### Two operators you need first

The code uses two bit operators. Here is each one on its own, before it
appears in context.

`x >> n` **shifts** the bits of `x` right by `n` places. Bits that fall off
the right end are gone; zeros come in from the left (for unsigned types such
as `u8`). Shifting a byte right by 4 leaves just its high nibble:

```text
0b0100_0101 >> 4  =  0b0000_0100  =  4
```

`x & m` is **bitwise AND**: a result bit is 1 only where both inputs have a 1.
The constant `m` is called a **mask**, and it works like a stencil cut to the
shape of the bits you want. ANDing with `0x0f` (`0b0000_1111`) keeps the low
nibble and clears the rest:

```text
  0b0100_0101
& 0b0000_1111
= 0b0000_0101  =  5
```

(`0b` starts a binary literal, as `0x` starts a hexadecimal one. Rust ignores
the underscores; they're only there to make nibbles visible.)

That's all the bit-twiddling in this section.

### The code, check by check

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv4.rs#L39-L77"><code>src/packet/ipv4.rs</code></a></p>

```rust
impl Ipv4Header {
    /// Parses an IPv4 header and its options.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] if the header is cut short, [`YeyoError::Malformed`]
    /// for a version other than 4, a header length under 20, or a total length
    /// smaller than the header.
    pub fn parse(bytes: &[u8]) -> Result<Ipv4Header, YeyoError> {
        if bytes.len() < MIN_HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Ipv4,
                needed: MIN_HEADER_LEN,
                got: bytes.len(),
            });
        }
```

**Check 1: at least 20 bytes.** Every later read is at a fixed offset up to
byte 19. One length check here covers all of them. Without it, `bytes[0]` on
an empty slice would panic.

```rust
        let version = bytes[0] >> 4;
        if version != VERSION {
            return Err(YeyoError::Malformed {
                layer: Layer::Ipv4,
                reason: format!("version {version}, expected {VERSION}"),
            });
        }
```

**Check 2: version 4.** The shift from above, nothing more.

The order matters. If the bytes aren't IPv4, the low nibble isn't an IHL, and
complaining about it would point at the wrong problem. A misrouted IPv6
packet is reported as `version 6, expected 4`, which names the real one.

```rust
        let header_len = (bytes[0] & 0x0f) as usize * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(YeyoError::Malformed {
                layer: Layer::Ipv4,
                reason: format!("header length {header_len}, minimum {MIN_HEADER_LEN}"),
            });
        }
```

**Check 3: IHL of at least 5.** Read the first line inside out:

1. `bytes[0] & 0x0f`: the mask, giving the IHL (say 5).
2. `as usize`: convert to `usize`, Rust's type for lengths and indexes.
3. `* 4`: words to bytes (20).

The parentheses aren't decoration. `as` binds tighter than `*`, and `*`
tighter than `&`. Without them the line means
`bytes[0] & ((0x0f as usize) * 4)`: a `u8` ANDed with a `usize`. That doesn't
compile, because Rust never converts between integer types on its own.

Converting before multiplying is a habit worth keeping. Here 15 × 4 = 60 fits
in a `u8` anyway, but in a narrower type a multiplication can **overflow**:
the true result needs more bits than the type has. Debug builds panic;
release builds silently wrap.

A too-small IHL is `Malformed`, not `Truncated`. Capturing more bytes
wouldn't fix it: no header is shorter than its own fixed fields.

```rust
        if bytes.len() < header_len {
            return Err(YeyoError::Truncated {
                layer: Layer::Ipv4,
                needed: header_len,
                got: bytes.len(),
            });
        }
```

**Check 4: the whole header captured.** Check 1 guaranteed 20 bytes; the
header may claim up to 60. If the snapshot length cut the options off, the
header is fine but incomplete, so this one is `Truncated`.

### Which input fails which check

| Input                | Check 1 | Check 2 | Check 3 | Check 4 | Result                        |
|----------------------|---------|---------|---------|---------|-------------------------------|
| 19 bytes             | ✗       |         |         |         | `Truncated` needed 20, got 19 |
| `0x65…`, 20 bytes    | ✓       | ✗       |         |         | `Malformed` version 6         |
| `0x44…`, 20 bytes    | ✓       | ✓       | ✗       |         | `Malformed` header length 16  |
| `0x46…`, 20 bytes    | ✓       | ✓       | ✓       | ✗       | `Truncated` needed 24, got 20 |
| `0x46…`, 24 bytes    | ✓       | ✓       | ✓       | ✓       | header length 24              |

### Trace

Input: an IGMP (Internet Group Management Protocol) packet, 32 bytes,
starting with `0x46`.

```text
line                              values               result
────────────────────────────────  ───────────────────  ─────────────────
bytes.len() < MIN_HEADER_LEN      32 < 20              false
version = bytes[0] >> 4           0x46 >> 4            4
version != VERSION                4 != 4               false
header_len = (0x46 & 0x0f) * 4    6 * 4                24
header_len < MIN_HEADER_LEN       24 < 20              false
bytes.len() < header_len          32 < 24              false
                                                       continue: bytes 0–23 are the header
```

### Tests

From [`tests/packet/ipv4.rs`](https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/ipv4.rs).
`common::ipv4(protocol, src, dst, payload)` builds a valid 20-byte header plus
payload (chapter 14). Each test then changes one byte to break exactly one
check:

```rust
#[test]
fn test_parse_wrong_version_err() {
    let mut bytes = common::ipv4(17, SRC, DST, &[]);
    bytes[0] = 0x65;

    assert_eq!(
        Ipv4Header::parse(&bytes),
        malformed("version 6, expected 4")
    );
}

#[test]
fn test_parse_options_truncated_err() {
    let mut bytes = common::ipv4(17, SRC, DST, &[]);
    bytes[0] = 0x46;

    let result = Ipv4Header::parse(&bytes);

    assert_eq!(
        result,
        Err(YeyoError::Truncated {
            layer: Layer::Ipv4,
            needed: 24,
            got: 20
        })
    );
}
```

`assert_eq!` compares the **whole** error, reason text included. That works
because `YeyoError` derives `PartialEq`. A looser check, "is it some kind of
`Malformed`?", would still pass if the check fired for the wrong reason.
`malformed(…)` is a small helper at the top of the test file that builds the
expected `Err(Malformed { layer: Ipv4, reason })`.

The file also tests both edges of the valid range:

| Test                                       | Input                | Checks                         |
|--------------------------------------------|----------------------|--------------------------------|
| `test_parse_one_byte_short_err`            | `&bytes[..19]`       | check 1 at its exact boundary  |
| `test_parse_header_length_too_small_err`   | IHL 4                | check 3, one below the minimum |
| `test_parse_max_header_length_ok`          | IHL 15, 60 bytes     | the largest valid header       |
| `test_parse_max_header_one_byte_short_err` | IHL 15, 59 bytes     | check 4 at its exact boundary  |

Boundary values are where off-by-one mistakes live, for example `<=` written
where `<` was meant. Each boundary test fails if its comparison is off by one.

### Compared with the C original

```c
ip = (struct sniff_ip*)(packet + SIZE_ETHERNET);
size_ip = IP_HL(ip)*4;
if (size_ip < 20) {
        printf("   * Invalid IP header length: %u bytes\n", size_ip);
        return;
}
```

`sniffex.c` makes check 3 only. It never checks that 20 bytes were captured
before reading `ip->ip_vhl`, never checks the version, and never checks that
`size_ip` bytes exist before reading the TCP header at
`packet + SIZE_ETHERNET + size_ip`.

## 10.2 Total length and padding

The header length says where the payload **starts**. Bytes 2–3, the **total
length**, say where the IPv4 packet **ends**. This section covers reading that
field, the one check it gets in `Ipv4Header::parse`, and how `Packet::parse`
uses it to cut out the payload.

### Byte order

The total length is an unsigned 16-bit number (0–65535) counting the header
plus the payload, in bytes. Two bytes can store a 16-bit number in two
orders:

```text
total length 42 = 0x002a

                 byte 2   byte 3
big-endian       0x00     0x2a      most significant byte first
little-endian    0x2a     0x00      least significant byte first
```

Every IP header field uses **big-endian**, which is why it's also called
**network byte order**. x86 and ARM processors store numbers little-endian. If
the two bytes were read as a native `u16`, 42 would come out as `0x2a00` =
10752. `sniffex.c` reads fields through a struct pointer, so it has to call
`ntohs()` on each one, and forgetting it is a silent bug.

Rust makes the byte order part of the call:

```rust
        let total_length = u16::from_be_bytes([bytes[2], bytes[3]]);
```

`u16::from_be_bytes` takes an array of exactly 2 bytes, `[u8; 2]`, and reads it
big-endian on every processor. Because the length is part of the type,
passing 1 or 3 bytes is a compile error, not a wrong result at run time. The
two indexes are safe because check 1 guaranteed 20 bytes.

### The check

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv4.rs#L79-L87"><code>src/packet/ipv4.rs</code></a></p>

```rust
        let total_length = u16::from_be_bytes([bytes[2], bytes[3]]);
        if (total_length as usize) < header_len {
            return Err(YeyoError::Malformed {
                layer: Layer::Ipv4,
                reason: format!(
                    "total length {total_length}, smaller than header length {header_len}"
                ),
            });
        }
```

A packet can't be shorter than its own header, so a total length below
`header_len` is `Malformed`.

These parentheses are required too, for a different reason. Without them,
`total_length as usize < header_len` is read as the start of a **generic
type**, `usize<header_len …>`, the same syntax as `Vec<u8>`. The compiler
rejects it and suggests the parentheses.

Equal values are valid: a header with no payload.
`test_parse_total_length_equals_header_ok` covers exactly that boundary.

There is **no** check that `total_length` bytes were captured. A total length
larger than the capture is normal: the snapshot length may have cut the
payload. `parse` only needs the header, and it already checked that.

### Padding

Ethernet frames have a minimum length: 64 bytes on the wire, including the
4-byte FCS that captures usually strip, so 60 captured bytes. The sender pads
a shorter frame with zero bytes. A TCP segment carrying the two bytes `hi`:

```text
 offset  0        14              34              54  56     60
         ├────────┼───────────────┼───────────────┼───┼──────┤
         │Ethernet│ IPv4 header   │ TCP header    │hi │ 0000 │
         │   14   │      20       │      20       │ 2 │ pad 4│
         └────────┴───────────────┴───────────────┴───┴──────┘
                  ├──────────── total length 42 ──────┤
                  ├──────────── after the link layer: 46 ────┤
```

The 46 bytes after the Ethernet header are more than the 42-byte IPv4 packet.
If the payload ran to the end of the capture, TCP's payload would be
`hi\0\0\0\0`, and the HTTP dissector (Part IV) would see 4 bytes that were
never sent.

### Cutting out the payload

In `layers` (chapter 8), once the IP header has parsed:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L260-L262"><code>src/packet/mod.rs</code></a></p>

```rust
    // Trim to the declared IP length so Ethernet padding never reaches the payload.
    let datagram = &after_link[..ip.datagram_len(after_link.len())];
    let ip_payload = &datagram[ip.header_len()..];
```

`ip` is an `IpHeader`, with one variant for IPv4 and one for IPv6.
`datagram_len` decides where the packet ends:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L398-L413"><code>src/packet/mod.rs</code></a></p>

```rust
    fn header_len(&self) -> usize {
        match self {
            IpHeader::V4(h) => h.header_len,
            IpHeader::V6(h) => h.header_len,
        }
    }

    fn datagram_len(&self, captured: usize) -> usize {
        let declared = match self {
            IpHeader::V4(h) => usize::from(h.total_length),
            // Zero means a jumbogram (RFC 2675) or an offloaded capture; trust what was captured.
            IpHeader::V6(h) if h.payload_length == 0 => captured,
            IpHeader::V6(h) => ipv6::HEADER_LEN + usize::from(h.payload_length),
        };
        declared.min(captured)
    }
```

For IPv4 the declared length is the total length. The two IPv6 arms are
covered in chapter 11. The `if` in the second arm is a **match guard**
(chapter 4).

`usize::from(h.total_length)` converts `u16` to `usize` like `as usize` does,
with one difference. `From` is only implemented for conversions that can never
lose a value, so it states that intent, and it stops compiling if the field's
type ever changes to one that could lose data. `as` would truncate silently.

`declared.min(captured)` returns the smaller of the two values. Each case
needs a different one:

| Case                          | declared | captured | `min` | Effect                              |
|-------------------------------|----------|----------|-------|-------------------------------------|
| Padded Ethernet frame         | 42       | 46       | 42    | padding dropped                     |
| Exact frame                   | 42       | 42       | 42    | nothing changes                     |
| Cut by the snapshot length    | 1500     | 96       | 96    | stops at the last captured byte     |

### Why the slices can't panic

Slicing with a range out of bounds panics, so both lines need
`header_len ≤ end ≤ after_link.len()`, where `end` is what `datagram_len`
returned:

```text
end ≤ after_link.len()      min(declared, captured) is never more than captured
header_len ≤ declared       10.2's check: total length ≥ header length
header_len ≤ captured       10.1's check 4: all of the header was captured
──────────────────────────
header_len ≤ min(declared, captured) = end   ✓
```

The slices are safe **because** of checks made in another function. That's
why those checks belong in `Ipv4Header::parse` and not in its callers: every
caller relies on them.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/ipv4.rs"><code>tests/packet/ipv4.rs</code></a></p>

```rust
#[test]
fn test_parse_total_length_too_small_err() {
    let mut bytes = common::ipv4(17, SRC, DST, &[]);
    bytes[2..4].copy_from_slice(&16u16.to_be_bytes());

    assert_eq!(
        Ipv4Header::parse(&bytes),
        malformed("total length 16, smaller than header length 20")
    );
}
```

`16u16.to_be_bytes()` is the opposite of `from_be_bytes`: it gives the two
big-endian bytes of 16, `[0x00, 0x10]`. `copy_from_slice` overwrites bytes 2–3
with them. It panics if the two lengths differ, which in a test is a useful
guard against a typo in the range.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/packet.rs#L315-L326"><code>tests/packet/packet.rs</code></a></p>

```rust
#[test]
fn test_payload_ipv4_ethernet_padding_trimmed_ok() -> Result<(), Box<dyn Error>> {
    let tcp_bytes = common::tcp(51000, 80, 0x18, b"hi");
    let ip_bytes = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp_bytes);
    let mut bytes = common::ethernet(0x0800, &ip_bytes);
    bytes.extend_from_slice(&[0; 6]);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert_eq!(pkt.payload, b"hi");
    Ok(())
}
```

The test appends 6 zero bytes rather than the 4 a real sender would add. Any
amount of trailing bytes must be dropped, so the exact number doesn't matter.
This test is in `packet.rs`, not `ipv4.rs`, because the trimming happens in
`Packet::parse`: the IPv4 parser only reports the length. `b"hi"` is a **byte
string literal**: the bytes of the ASCII text, as a `&[u8; 2]`.

## 10.3 Fragments, TTL, protocol and addresses

The hard part is behind you. Once the header's length and end are settled,
every remaining field sits at a fixed offset that check 1 already covered,
so the rest of the header is read in one go:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ipv4.rs#L89-L104"><code>src/packet/ipv4.rs</code></a></p>

```rust
        let flags_and_offset = u16::from_be_bytes([bytes[6], bytes[7]]);

        Ok(Ipv4Header {
            header_len,
            total_length,
            identification: u16::from_be_bytes([bytes[4], bytes[5]]),
            dont_fragment: flags_and_offset & DONT_FRAGMENT != 0,
            more_fragments: flags_and_offset & MORE_FRAGMENTS != 0,
            fragment_offset: (flags_and_offset & OFFSET_MASK) * OFFSET_UNIT,
            ttl: bytes[8],
            protocol: bytes[9],
            src: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]),
            dst: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]),
        })
    }
}
```

`header_len,` and `total_length,` use **field init shorthand**: a variable
with the same name as the field.

### Fragmentation

Suppose a 4000-byte packet reaches a link that only carries 1500. Something
has to give. Each network link has an **MTU (Maximum Transmission Unit)**:
the largest packet it can carry, 1500 bytes on most Ethernet. An IPv4 router that must
forward a packet onto a link with a smaller MTU can split it into
**fragments**: several smaller packets, each with its own IPv4 header, which
the destination puts back together. Three fields describe the split:

- **identification** (bytes 4–5): the same number in every fragment of one
  original packet, so the receiver knows which pieces belong together.
- **flags** (the top 3 bits of bytes 6–7): bit 14 is **don't fragment**,
  which forbids routers from splitting the packet; bit 13 is **more
  fragments**, set on every fragment except the last. Bit 15 is reserved.
- **fragment offset** (the low 13 bits): where this fragment's data belongs
  in the original packet, counted in units of 8 bytes.

```text
 bytes 6–7 = 0x20b9 = 0010 0000 1011 1001
                      │││└─────────────────┴── offset = 0x00b9 = 185 units = 1480 bytes
                      ││└── more fragments = 1
                      │└─── don't fragment = 0
                      └──── reserved = 0
```

The masks pick these apart:

| Expression                              | Mask       | Bits kept      |
|-----------------------------------------|------------|----------------|
| `flags_and_offset & DONT_FRAGMENT`      | `0x4000`   | bit 14         |
| `flags_and_offset & MORE_FRAGMENTS`     | `0x2000`   | bit 13         |
| `flags_and_offset & OFFSET_MASK`        | `0x1fff`   | bits 0–12      |

`!= 0` turns a masked value into a `bool`; as in chapter 9, Rust's `&` binds
more tightly than `!=`, so no parentheses are needed.

The offset is multiplied by 8 to store it in bytes. Can that overflow a
`u16`? The largest 13-bit value is 8191, and 8191 × 8 = 65528, which fits. The
mask guarantees the multiplication is safe.

### Only the first fragment has ports

A TCP or UDP header is part of the IP payload, so after fragmentation it's
only in the **first** fragment, the one at offset 0. Later fragments carry
plain data from the middle of the original packet. Reading ports from them
would give garbage.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/mod.rs#L390-L396"><code>src/packet/mod.rs</code></a></p>

```rust
    /// Whether this is a fragment after the first, which carries no transport header.
    pub fn is_later_fragment(&self) -> bool {
        match self {
            IpHeader::V4(h) => h.fragment_offset > 0,
            IpHeader::V6(h) => h.fragment.is_some_and(|f| f.offset > 0),
        }
    }
```

`layers` checks this before parsing the transport layer (chapter 8): a later
fragment becomes a packet with its IP header, no transport, and the fragment's
data as the payload. yeyo doesn't reassemble fragments; it shows each one as
it was captured. (The capture filter in chapter 6 made the same decision with
its `jset #0x1fff`.)

### TTL and protocol

**TTL (Time To Live)** starts at a value the sender chooses, often 64 or 128,
and every router that forwards the packet decreases it by 1. A router that
would decrease it to 0 drops the packet instead, so packets caught in a
routing loop don't circulate forever. A TTL near 64 or 128 suggests the sender
is close.

The **protocol** byte names the payload: 1 ICMP, 6 TCP, 17 UDP, and so on.
Chapter 8's `layers` uses it to choose the transport parser.

### Addresses

`Ipv4Addr::new(a, b, c, d)` builds an address from its four bytes in the
order they're written: `Ipv4Addr::new(192, 168, 1, 2)` is `192.168.1.2`. The
type prints itself in that dotted form and can be compared with other
addresses, which the display filter's `ip.addr == 10.0.0.0/8` builds on
(Part V).

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/ipv4.rs"><code>tests/packet/ipv4.rs</code></a></p>

```rust
#[test]
fn test_parse_fragment_fields_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::ipv4(17, SRC, DST, &[]);
    bytes[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    bytes[6..8].copy_from_slice(&0x20b9u16.to_be_bytes());

    let ip = Ipv4Header::parse(&bytes)?;

    assert_eq!(ip.identification, 0x1234);
    assert!(ip.more_fragments);
    assert!(!ip.dont_fragment);
    assert_eq!(ip.fragment_offset, 1480);
    Ok(())
}
```

That's the diagram above. `0x20b9` sets "more fragments" and an offset of 185
units, so the test catches a missing `* OFFSET_UNIT` (185 instead of 1480), a
wrong mask, or swapped flag constants. A sibling test sets only don't-fragment
(`0x4000`) and checks the other two values stay off.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/packet.rs#L52-L64"><code>tests/packet/packet.rs</code></a></p>

```rust
#[test]
fn test_parse_ipv4_later_fragment_has_no_transport_ok() -> Result<(), Box<dyn Error>> {
    let data = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00];
    let mut ip_bytes = common::ipv4(17, [192, 168, 1, 2], [8, 8, 8, 8], &data);
    ip_bytes[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());
    let bytes = common::ethernet(0x0800, &ip_bytes);

    let pkt = Packet::parse(LinkType::Ethernet, &bytes)?;

    assert!(matches!(pkt.ip(), Some(IpHeader::V4(_))));
    assert!(pkt.transport.is_none());
    Ok(())
}
```

The protocol byte says UDP (17), and the 8 data bytes are long enough to be
read as a UDP header. Only the offset (185 units, 1480 bytes) says they're
fragment data. The test checks that yeyo believes the offset: the IP header
is kept, and no transport header is invented from the data.

## What to take away

- Four checks, in order, before trusting anything: 20 bytes, version 4, IHL
  at least 5, the whole header captured. Each failure gets its own precise
  error.
- `>>` and `&` pull small fields out of a byte; `from_be_bytes` reads
  multi-byte fields in network byte order, with the order in the name.
- The total length says where the packet ends. `min(declared, captured)`
  drops Ethernet padding and respects a snapshot cut.
- Those payload slices can't panic because of checks the parser already
  made. That's why the checks live in the parser.
- Only the first fragment has a transport header, so later fragments keep
  their IP header and nothing more.

## Try it

Work these out on paper, then check against the answers.

1. Byte 0 is `0x4f`. What is the header length in bytes?
2. Byte 0 is `0x60`, and the slice is 40 bytes long. Which check fails, and
   what's the error?
3. Byte 0 is `0x47`, and the slice is 24 bytes long. Which check fails?
4. Someone drops the parentheses and writes `bytes[0] & 0x0f * 4`. It
   compiles. What does it give for byte `0x45`?
5. A 60-byte Ethernet frame carries an IPv4 packet with total length 42 and
   a 20-byte header. How long is `ip_payload`, and what happened to the rest?
6. Bytes 6–7 are `0x40 0x00`. What are `dont_fragment`, `more_fragments` and
   `fragment_offset`? And for `0x00 0x01`?
7. Why does `layers` skip the transport parser when `fragment_offset > 0`,
   even if the protocol byte says TCP?

<details>
<summary>Answers</summary>

1. `0x4f & 0x0f` = 15; 15 × 4 = **60 bytes**, the maximum.
2. Check 2: `Malformed`, `version 6, expected 4`. The length is never looked at.
3. Check 4: the IHL is 7, so the header claims 28 bytes and only 24 arrived.
   `Truncated`, needed 28, got 24.
4. `*` binds tighter than `&`, so it's `0x45 & (0x0f * 4)` = `0x45 & 0x3c`:
   `0b0100_0101 & 0b0011_1100` = `0b0000_0100` = **4**, where the right answer
   is 20. Both sides are `u8`, so the compiler has nothing to object to.
   Precedence bugs don't always announce themselves.
5. 22 bytes. After the link layer there are 46 bytes, but the declared
   length is 42, so `datagram_len` returns `min(42, 46)` = 42 and the payload
   is 42 − 20 = 22. The last 4 bytes are Ethernet padding, dropped.
6. `0x4000`: don't fragment `true`, more fragments `false`, offset 0. The
   usual value on modern traffic. `0x0001`: both flags `false`, offset
   1 × 8 = 8 bytes: the last fragment of a split packet.
7. Only the first fragment holds the transport header. A later fragment's
   payload is data from the middle of the original packet, and reading
   "ports" from it would give garbage.

</details>

<div class="next">

Next: [IPv6](ipv6.md): a fixed header and a chain of extension headers.

</div>
