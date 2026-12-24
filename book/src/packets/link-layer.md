# The link layer

The link layer is the outermost header of a frame, and the one that tells the
parser what comes next. yeyo reads four kinds, chosen by the capture's link
type (chapter 1): Ethernet, BSD loopback, raw IP, and the "cooked" header Linux
puts on captures of every interface at once. This chapter covers each, starting
with Ethernet and the **VLAN tags** that can sit inside it.

The job of every link-layer parser is the same, and small: answer two
questions.

1. How many bytes does the link header use?
2. Which network-layer parser should read the rest?

Ethernet answers both from fixed offsets, unless VLAN tags push the answer
further along. Loopback and raw IP barely have a link header at all, and a
cooked header answers both at fixed offsets again. That's
the whole chapter, and after chapter 8 it should feel like a gentle start:
one length check, a loop, and a couple of `match`es.

## Ethernet

An Ethernet header is 14 bytes: two MAC addresses and an EtherType.

```text
 offset  0                 6                 12        14
         ├─────────────────┼─────────────────┼─────────┤
         │ destination MAC │ source MAC      │EtherType│ payload …
         │ 6 bytes         │ 6 bytes         │ 2 bytes │
```

### VLAN tags

A **VLAN (virtual LAN)** splits one physical network into several separate
ones: the office's phones, guests' laptops and servers can share the same
switches without seeing each other's traffic. A switch keeps them apart by
adding a 4-byte **tag** to each frame, defined by the IEEE (Institute of
Electrical and Electronics Engineers) standard 802.1Q. The tag is inserted
where the EtherType was, and the real EtherType moves to after it:

```text
 untagged   │ dst MAC │ src MAC │ 0x0800 │ IPv4 …
 802.1Q     │ dst MAC │ src MAC │ 0x8100 │ TCI │ 0x0800 │ IPv4 …
                                 └─ tag (4 bytes) ┘
```

Notice the trick. The first two bytes of a tag, `0x8100`, are its **TPID
(Tag Protocol Identifier)**, and they sit exactly where an EtherType would
be. So a tag looks like "an EtherType that means *a tag follows*". A parser
that doesn't know about tags just sees an unknown EtherType; one that does
knows to skip 4 bytes and look again. The next two bytes are the
**TCI (Tag Control Information)**, three fields packed into 16 bits:

```text
 TCI  bit  15 14 13 │ 12 │ 11 10  9  8  7  6  5  4  3  2  1  0
          ──────────┼────┼─────────────────────────────────────
          priority  │drop│ VLAN identifier (0–4095)
          (0–7)     │    │
```

| Field            | Bits | Meaning                                                         |
|------------------|------|-----------------------------------------------------------------|
| priority (PCP)   | 3    | Priority Code Point: which traffic to forward first             |
| drop eligible (DEI) | 1 | Drop Eligible Indicator: may be dropped first under congestion  |
| VLAN identifier  | 12   | which virtual network the frame belongs to                      |

Tags can be **stacked**. A service provider carrying a customer's tagged
traffic adds its own outer tag, so the frame has two. This is called
**QinQ** ("802.1Q in 802.1Q"), standardised as 802.1ad with TPID `0x88a8`.
Some older switches use `0x9100` for the outer tag instead. A parser has to
walk the tags until it finds an EtherType that isn't a TPID.

### The parser

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/ethernet.rs"><code>src/packet/ethernet.rs</code></a></p>

```rust
const HEADER_LEN: usize = 14;
const TAG_LEN: usize = 4;
const TPID_8021Q: u16 = 0x8100;
const TPID_8021AD: u16 = 0x88a8;
// Pre-802.1ad Q-in-Q tag, still sent by some switches.
const TPID_QINQ_LEGACY: u16 = 0x9100;

/// One 802.1Q or 802.1ad VLAN tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanTag {
    /// Priority code point (0-7).
    pub priority: u8,
    /// Drop eligible indicator.
    pub drop_eligible: bool,
    /// VLAN identifier (0-4095).
    pub id: u16,
}

/// An Ethernet II header and any VLAN tags after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetHeader {
    /// Destination hardware address.
    pub dst_mac: [u8; 6],
    /// Source hardware address.
    pub src_mac: [u8; 6],
    /// VLAN tags, outermost first.
    pub vlans: Vec<VlanTag>,
    /// Type of the payload after the last tag, e.g. `0x0800` for IPv4.
    pub ethertype: u16,
    /// Bytes used by the header and its tags.
    pub header_len: usize,
}
```

**`[u8; 6]`** is an **array**: exactly 6 bytes, stored inline in the struct.
Unlike a `Vec`, an array's length is part of its type and fixed at compile
time, so it needs no heap memory and can't be the wrong size. A MAC address is
always 6 bytes, so an array is the exact type for it.

`vlans` is a `Vec<VlanTag>` because the number of tags isn't known in
advance: usually zero, sometimes one or two. An empty `Vec` doesn't allocate
memory, so untagged frames cost nothing extra.

`ethertype` is the EtherType *after* the last tag, the one that names the
payload. `header_len` is 14 plus 4 per tag, so the next layer knows where to
start.

```rust
impl EthernetHeader {
    /// Parses an Ethernet header and any stacked VLAN tags.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] if the header or a tag is cut short.
    pub fn parse(bytes: &[u8]) -> Result<EthernetHeader, YeyoError> {
        if bytes.len() < HEADER_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Ethernet,
                needed: HEADER_LEN,
                got: bytes.len(),
            });
        }

        let ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
        let (vlans, ethertype, header_len) = vlan_tags(bytes, ethertype, HEADER_LEN)?;

        Ok(EthernetHeader {
            dst_mac: [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]],
            src_mac: [bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11]],
            vlans,
            ethertype,
            header_len,
        })
    }
}

/// Reads the VLAN tags at `offset`, if `ethertype` announces one.
///
/// Returns the tags, the ethertype after the last one and the offset past it.
pub(super) fn vlan_tags(
    bytes: &[u8],
    mut ethertype: u16,
    mut offset: usize,
) -> Result<(Vec<VlanTag>, u16, usize), YeyoError> {
    let mut vlans = Vec::new();
    // Tags can be stacked (Q-in-Q); each one hides the real ethertype behind it.
    while matches!(ethertype, TPID_8021Q | TPID_8021AD | TPID_QINQ_LEGACY) {
        if bytes.len() < offset + TAG_LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Vlan,
                needed: offset + TAG_LEN,
                got: bytes.len(),
            });
        }

        let tci = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        vlans.push(VlanTag {
            priority: (tci >> 13) as u8,
            drop_eligible: tci & 0x1000 != 0,
            id: tci & 0x0fff,
        });
        ethertype = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
        offset += TAG_LEN;
    }
    Ok((vlans, ethertype, offset))
}
```

Ethernet has no `Malformed` case: every 14-byte sequence is a valid Ethernet
header. It's the EtherType that decides whether the rest makes sense, and
that's the next layer's question.

**`u16::from_be_bytes([bytes[12], bytes[13]])`** reads the EtherType as a
big-endian 16-bit number. It takes an array of exactly two bytes; passing the
wrong number is a compile error. (Chapter 10 covers byte order in detail.)

#### The tag loop

The loop has a function of its own, `vlan_tags`, because Ethernet isn't the
only header a tag can follow: the cooked header at the end of this chapter
uses it too. The caller says which EtherType it read and where the header
ended, and gets back three things: the tags, the real EtherType, and the
offset past the last tag.

The loop is the "skip 4 bytes and look again" from above, written in Rust.
**`while matches!(ethertype, TPID_8021Q | TPID_8021AD | TPID_QINQ_LEGACY)`**
repeats while the current EtherType is one of the three TPIDs. Each pass reads
one tag at `offset`:

1. Check the 4 tag bytes were captured, else `Truncated` with `Layer::Vlan`.
   `needed` is the total length up to the end of this tag, so the message
   says exactly how far the frame should have gone.
2. Unpack the TCI with shifts and masks:
   - `tci >> 13` moves the top 3 bits to the bottom, giving 0 to 7. The
     `as u8` can't lose anything: after shifting a 16-bit value right by 13,
     at most 3 bits remain.
   - `tci & 0x1000 != 0` tests bit 12. In Rust, `&` binds more tightly than
     `!=`, so this is `(tci & 0x1000) != 0`. (In C it's the other way round,
     a classic bug that Rust's precedence avoids.)
   - `tci & 0x0fff` keeps the low 12 bits.
3. **`vlans.push(...)`** appends the tag to the vector.
4. Read the next EtherType, which follows the TCI, and move `offset` past
   the tag.

`ethertype` and `offset` are marked **`mut`** in the parameter list: Rust
variables, parameters included, are **immutable** by default, and must be
marked `mut` to be changed. The loop needs both to change. They're the
function's own copies, so the caller's values stay as they were.

Could a frame make this loop run forever? No. Every pass either returns an
error or moves `offset` 4 bytes further, and every pass first checks that
`offset + 4` bytes exist. A frame of `n` bytes allows at most `(n − 14) / 4`
passes. A frame full of `0x8100`s produces a long list of tags and then a
`Truncated` error, which is what such a frame deserves.

The MAC addresses are built as arrays from six individual bytes. All of them
are within the 14 bytes checked at the top.

### Trace: a QinQ frame

A frame with an outer 802.1ad tag for VLAN 200, an inner 802.1Q tag for
VLAN 100, and IPv6 inside:

```text
offset 12: 88 a8 │ 00 c8 │ 81 00 │ 00 64 │ 86 dd │ IPv6 …
           TPID    TCI     TPID    TCI     EtherType
```

```text
step                              ethertype  offset  vlans
────────────────────────────────  ─────────  ──────  ──────────────────────
read bytes 12–13                  0x88a8     14      []
0x88a8 is a TPID: read tag at 14  0x8100     18      [id 200]
0x8100 is a TPID: read tag at 18  0x86dd     22      [id 200, id 100]
0x86dd is not a TPID: stop
result                            0x86dd             header_len 22
```

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/ethernet.rs#L81-L127"><code>tests/packet/ethernet.rs</code></a></p>

```rust
#[test]
fn test_parse_qinq_ok() -> Result<(), Box<dyn Error>> {
    let inner = common::vlan_tag(100, 0x86dd, &[]);
    let bytes = common::ethernet(0x88a8, &common::vlan_tag(200, 0x8100, &inner));

    let eth = EthernetHeader::parse(&bytes)?;

    assert_eq!(eth.vlans.len(), 2);
    assert_eq!(eth.vlans[0].id, 200);
    assert_eq!(eth.vlans[1].id, 100);
    assert_eq!(eth.ethertype, 0x86dd);
    assert_eq!(eth.header_len, 22);
    Ok(())
}

#[test]
fn test_parse_vlan_tci_fields_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ethernet(0x8100, &[0xf0, 0x64, 0x08, 0x00]);

    let eth = EthernetHeader::parse(&bytes)?;

    assert_eq!(
        eth.vlans,
        vec![VlanTag {
            priority: 7,
            drop_eligible: true,
            id: 100
        }]
    );
    Ok(())
}

#[test]
fn test_parse_vlan_truncated_err() {
    let bytes = common::ethernet(0x8100, &[0x00, 0x64]);

    let result = EthernetHeader::parse(&bytes);

    assert_eq!(
        result,
        Err(YeyoError::Truncated {
            layer: Layer::Vlan,
            needed: 18,
            got: 16,
        })
    );
}
```

The first test is the trace. The second sets every TCI field at once:
`0xf064` is `1111 0000 0110 0100` in binary: priority `111` = 7, drop bit 1,
identifier `0000 0110 0100` = 100. A mistake in any shift or mask changes at
least one of the three values. The third cuts a tag in half.

### Dispatching on the EtherType

Back in `layers` (chapter 8), the EtherType chooses the next parser:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L122-L131"><code>src/packet/mod.rs</code></a></p>

```rust
impl Next {
    fn from_ethertype(ethertype: u16) -> Next {
        match ethertype {
            ETHERTYPE_IPV4 => Next::Ipv4,
            ETHERTYPE_IPV6 => Next::Ipv6,
            ETHERTYPE_ARP => Next::Arp,
            _ => Next::Other,
        }
    }
}
```

with `ETHERTYPE_IPV4 = 0x0800`, `ETHERTYPE_IPV6 = 0x86dd`,
`ETHERTYPE_ARP = 0x0806`. Because the Ethernet parser already looked past the
VLAN tags, ARP or IPv4 inside a VLAN is dispatched exactly like untagged
traffic. Any other EtherType, such as `0x88cc` for **LLDP (Link Layer
Discovery Protocol)**, which switches use to announce themselves, becomes
`Next::Other`: the packet keeps its Ethernet header, and everything after it
is the payload.

## Loopback

On macOS and the BSDs, the loopback interface (`DLT_NULL`) has a 4-byte
header holding the **address family**: a number the operating system uses to
say which protocol a packet belongs to. `AF_INET` (address family Internet,
meaning IPv4) is 2 everywhere. The value for IPv6 differs between systems:
30 on macOS, 24 on NetBSD and OpenBSD, 28 on FreeBSD. And the 4 bytes are
written in the byte order of the machine that captured them, which matters
when a capture file moves between machines.

So the family field is unreliable. Rather than keep a table of every
system's numbers in both byte orders, yeyo sidesteps the problem and doesn't
read it at all:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L223-L236"><code>src/packet/mod.rs</code></a></p>

```rust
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
```

It skips the 4 bytes, and looks at the first byte of the IP header instead.

## Raw IP

A raw-IP capture, typical of VPN tunnels, has no link header at all: each
frame starts with the IP header. Both loopback and raw IP use the same helper
to choose between IPv4 and IPv6:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L482-L489"><code>src/packet/mod.rs</code></a></p>

```rust
// Anything that isn't version 6 goes to the IPv4 parser, which reports the bad version.
fn ip_by_version(bytes: &[u8]) -> Next {
    if !bytes.is_empty() && bytes[0] >> 4 == IP_VERSION_6 {
        Next::Ipv6
    } else {
        Next::Ipv4
    }
}
```

Every IP header, version 4 or 6, starts with the version in the high nibble
of byte 0 (chapter 10). `bytes[0] >> 4` reads it.

`!bytes.is_empty() &&` guards the index. `&&` only evaluates its right side
when the left is `true`, so `bytes[0]` is never read from an empty slice.

Only version 6 is chosen explicitly. Everything else, including an empty
slice, version 5 or garbage, goes to the IPv4 parser, which already knows how
to reject it with a precise error: `Truncated` needing 20 bytes for an empty
frame, `Malformed` with "version 5, expected 4" for a wrong version. The
helper doesn't need its own error handling, and the user gets the same
message they'd get on any other link type.

## Linux cooked captures

Linux has a pseudo-device, `any`, that captures from every interface at once
(chapter 5). That raises a problem: the frames come from different kinds of
device. One arrives with an Ethernet header, the next from a VPN tunnel with
no link header at all, yet a capture has only one link type. Linux's answer is
to throw the original link header away and put the same made-up one in front
of every packet. That's a **cooked** header, as opposed to the raw one from
the wire. libpcap calls it **SLL**, for Linux "cooked" socket link layer.

There are two versions. The second adds the number of the interface the packet
came through, and moves the other fields around:

```text
SLL, 16 bytes
 offset  0          2          4         6                    14         16
         ├──────────┼──────────┼─────────┼────────────────────┼──────────┤
         │direction │ hardware │ address │ address            │ protocol │
         │          │ type     │ length  │ 8 bytes            │          │

SLL2, 20 bytes
 offset  0          2          4                    8         10   11   12         20
         ├──────────┼──────────┼────────────────────┼─────────┼────┼────┼──────────┤
         │ protocol │ reserved │ interface index    │hardware │dir.│addr│ address  │
         │          │          │ 4 bytes            │type     │    │len │ 8 bytes  │
```

The **direction** says who the packet was for: this machine, everyone, another
machine, or sent by this one. The **hardware type** says what kind of device it
came through. The **protocol** is, nearly always, an EtherType, and that's the
one we need.

Both versions hold the same facts at different offsets, so each has a short
function that reads its own layout into a private `Fields` struct, and `build`
does the rest once for both:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/cooked.rs#L95-L120"><code>src/packet/cooked.rs</code></a></p>

```rust
    fn build(bytes: &[u8], len: usize, fields: Fields) -> Result<CookedHeader, YeyoError> {
        // The declared length can exceed the field; Linux then stores only its start.
        let address_len = fields.address_len.min(ADDRESS_LEN);
        let mut header = CookedHeader {
            direction: Direction::from(fields.direction),
            interface: fields.interface,
            hardware: fields.hardware,
            address: bytes[fields.address..fields.address + address_len].to_vec(),
            vlans: Vec::new(),
            protocol: fields.protocol,
            header_len: len,
        };
        if let Some(ethertype) = header.ethertype() {
            (header.vlans, header.protocol, header.header_len) = vlan_tags(bytes, ethertype, len)?;
        }
        Ok(header)
    }

    /// The payload's ethertype, or `None` when the device's protocol field isn't one.
    pub fn ethertype(&self) -> Option<u16> {
        let other = matches!(
            self.hardware,
            ARPHRD_FRAD | ARPHRD_IEEE80211_RADIOTAP | ARPHRD_NETLINK
        );
        (!other && self.protocol >= MIN_ETHERTYPE).then_some(self.protocol)
    }
```

### What to notice

**The address length is a claim, not a fact.** The field for the address is 8
bytes, but the length beside it can say anything up to 65,535. Using it
unchecked would read past the field, or past the frame.
`.min(ADDRESS_LEN)` caps it, so a hostile length gives 8 bytes and no panic.
It isn't an error either, because real devices have longer addresses (20 bytes
on InfiniBand) and Linux then stores only the start.

**The protocol isn't always an EtherType.** EtherTypes start at `0x0600`;
Linux uses smaller numbers for frame types of its own. And on three kinds of
device (Frame Relay, Wi-Fi in monitor mode, and Netlink, the kernel's own
message channel) the field means something else whatever its value. `ethertype`
returns `None` for all of those, and the packet becomes `Next::Other`: its
bytes are kept as the payload and nothing is guessed.

**VLAN tags again.** The protocol can be a TPID, with tags right after the
cooked header, so `build` calls the same `vlan_tags` as Ethernet.
`(header.vlans, header.protocol, header.header_len) = …` is a **destructuring
assignment**: it takes a tuple apart like `let` does, but into places that
already exist.

In `layers`, both versions then meet in one small helper:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L358-L362"><code>src/packet/mod.rs</code></a></p>

```rust
fn cooked(header: CookedHeader) -> (Link, Next, usize) {
    let network = header.ethertype().map_or(Next::Other, Next::from_ethertype);
    let len = header.header_len;
    (Link::Cooked(header), network, len)
}
```

**`map_or(Next::Other, Next::from_ethertype)`** gives `Next::Other` for `None`,
and otherwise passes the EtherType to the function Ethernet uses.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/packet.rs#L189-L266"><code>tests/packet/packet.rs</code></a></p>

```rust
#[test]
fn test_parse_loopback_ipv6_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::loopback(
        30,
        &common::ipv6(
            17,
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::LOCALHOST,
            &common::udp(1, 2, &[]),
        ),
    );

    let pkt = Packet::parse(LinkType::Loopback, &bytes)?;

    assert!(matches!(pkt.ip(), Some(IpHeader::V6(_))));
    Ok(())
}

#[test]
fn test_parse_raw_empty_err() {
    assert_eq!(
        Packet::parse(LinkType::Raw, &[]).err(),
        Some(YeyoError::Truncated {
            layer: Layer::Ipv4,
            needed: 20,
            got: 0
        })
    );
}

#[test]
fn test_parse_raw_bad_version_err() {
    let mut bytes = common::ipv4(17, [10, 0, 0, 1], [10, 0, 0, 2], &[]);
    bytes[0] = 0x55;

    assert_eq!(
        Packet::parse(LinkType::Raw, &bytes).err(),
        Some(YeyoError::Malformed {
            layer: Layer::Ipv4,
            reason: "version 5, expected 4".to_string(),
        })
    );
}
```

`common::loopback(30, …)` writes macOS's IPv6 family number in little-endian,
as a Mac would. **`.err()`** turns a `Result` into an `Option` of its error,
so the test can compare it with `assert_eq!` without `Packet` needing
`PartialEq`. The two error tests show the delegation working: neither
`ip_by_version` nor `layers` has code for these cases, yet each gets the
exact error the IPv4 parser gives.

The cooked header's own tests include the hostile length, for both versions:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/cooked.rs#L64-L73"><code>tests/packet/cooked.rs</code></a></p>

```rust
fn test_parse_address_length_past_field_is_capped_ok() -> Result<(), Box<dyn Error>> {
    let mut v1 = common::cooked(IPV4, &[]);
    v1[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    let mut v2 = common::cooked2(IPV4, &[]);
    v2[11] = u8::MAX;

    assert_eq!(CookedHeader::parse_v1(&v1)?.address.len(), 8);
    assert_eq!(CookedHeader::parse_v2(&v2)?.address.len(), 8);
    Ok(())
}
```

## What to take away

- A link-layer parser answers two questions: how long is my header, and who
  reads next?
- Ethernet is 14 bytes. A VLAN tag disguises itself as an EtherType, so the
  parser loops: while the EtherType is a TPID, read a tag and look again.
- The loop always ends, because every pass checks 4 more bytes exist and
  then moves past them.
- Loopback and raw IP ignore their (unreliable) family field and pick IPv4
  or IPv6 from the version nibble. Anything that isn't 6 goes to the IPv4
  parser, which gives the precise error.
- Linux's `any` device replaces every link header with a cooked one of 16 or
  20 bytes. Its protocol field is an EtherType only from `0x0600` up, and its
  address length is capped at the 8 bytes that exist.

## Try it

1. An Ethernet frame's bytes 12–17 are `81 00 20 0a 08 06`. What are the
   VLAN priority, drop bit and identifier, which EtherType follows, and what
   is `header_len`?
2. Why is `tci & 0x1000 != 0` correct in Rust but a bug in C?
3. A 30-byte frame has `81 00` repeated in every pair of bytes from offset 12
   to the end. How many tags are parsed before the error, and what is the
   error?
4. A Mac and a FreeBSD machine each capture IPv6 on loopback. Why doesn't
   yeyo care that their family numbers differ?
5. A 20-byte raw-IP frame starts with `0x55`. Which parser reads it, and what
   error does the user see?
6. An SLL frame has hardware type 1 and protocol `0x0004`. What does
   `ethertype()` return, and what happens to the bytes after the header?

<details>
<summary>Answers</summary>

1. TCI `0x200a` = `0010 0000 0000 1010`: priority 1, drop bit 0, identifier
   10. EtherType `0x0806` (ARP). `header_len` 18.
2. In Rust, `&` binds tighter than `!=`, so it's `(tci & 0x1000) != 0`. In C,
   `!=` binds tighter, so it's `tci & (0x1000 != 0)` = `tci & 1`, which tests
   bit 0.
3. Four. Tags at offsets 14, 18, 22 and 26 each fit (the last ends exactly
   at byte 30), and each one's EtherType is `0x8100` again. The fifth, at
   30, needs 34 bytes: `Truncated { layer: Vlan, needed: 34, got: 30 }`.
4. yeyo never reads the family field. It skips the 4 bytes and takes the IP
   version from the first nibble of the IP header.
5. The version nibble is 5, not 6, so `ip_by_version` sends it to the IPv4
   parser, which reports `malformed IPv4 header: version 5, expected 4`.
6. `None`: `0x0004` is below `0x0600`, so it's one of Linux's own frame types.
   The packet becomes `Next::Other`, and the bytes are its payload.

</details>

<div class="next">

Next: [IPv4](ipv4.md), the header length, total length, fragments and
addresses.

</div>
