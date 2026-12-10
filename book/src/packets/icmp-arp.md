# ICMP, ICMPv6 and ARP

Not every packet belongs to a conversation between two programs. Some exist to
keep the network itself working: reporting errors, testing whether a host is
reachable, finding which hardware address belongs to an IP address. They have
no ports. This chapter covers the three yeyo parses, **ICMP**, **ICMPv6** and
**ARP**, and what yeyo does with every other protocol.

After IPv6's chain this chapter is light work: the headers are short and
fixed, and there's little new parsing. What's worth watching is a pattern
that recurs: a length check whose size depends on
what an earlier byte said, and a refusal to guess when a message doesn't
have the layout the code expects.

## ICMP and ICMPv6

**ICMP (Internet Control Message Protocol)** carries control messages for
IPv4. Two uses are familiar:

- **`ping`** sends an ICMP *echo request* and waits for an *echo reply*.
- **Error reports.** A router that drops a packet can tell the sender why:
  *destination unreachable*, or *time exceeded* when the TTL reached 0.
  `traceroute` works by sending packets with TTL 1, 2, 3, … and collecting
  the *time exceeded* replies from each router on the way.

**ICMPv6** is the IPv6 version, and does more: it also replaces ARP (below)
with *neighbor solicitation* and *neighbor advertisement* messages, and lets
routers announce themselves with *router advertisements*. An IPv6 network
can't work without it.

The two have the same header layout but different numbers. ICMP is IP
protocol 1; ICMPv6 is next-header 58. And the message types are numbered
differently: an echo request is type 8 in ICMP and type 128 in ICMPv6.

```text
 byte   0       1       2       3
      ┌───────┬───────┬───────────────┐
  0   │ type  │ code  │ checksum      │
      ├───────┴───────┴───────────────┤
  4   │ rest of header: depends on type │   echo: identifier │ sequence
      └───────────────────────────────┘
```

**Type** says what the message is; **code** refines it (destination
unreachable code 3 means "port unreachable"). For echo messages, the next 4
bytes hold an **identifier**, which usually tells apart different `ping`
processes, and a **sequence number**, which counts up with each request.

### The types

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/icmp.rs#L1-L71"><code>src/packet/icmp.rs</code></a></p>

```rust
//! ICMP and ICMPv6 messages: type, code, and echo identifier and sequence.

use crate::error::{Layer, YeyoError};

/// Smallest ICMP message: type, code, checksum and a 4-byte rest-of-header.
pub const V4_MIN_LEN: usize = 8;
/// Smallest ICMPv6 message: type, code and checksum.
pub const V6_MIN_LEN: usize = 4;
const ECHO_LEN: usize = 8;

const V4_ECHO_REPLY: u8 = 0;
const V4_ECHO_REQUEST: u8 = 8;
const V6_ECHO_REQUEST: u8 = 128;
const V6_ECHO_REPLY: u8 = 129;

const V4_NAMES: [(u8, &str); 6] = [
    (0, "echo reply"),
    (3, "destination unreachable"),
    (5, "redirect"),
    (8, "echo request"),
    (11, "time exceeded"),
    (12, "parameter problem"),
];
const V6_NAMES: [(u8, &str); 11] = [
    (1, "destination unreachable"),
    (2, "packet too big"),
    (3, "time exceeded"),
    (4, "parameter problem"),
    (128, "echo request"),
    (129, "echo reply"),
    (133, "router solicitation"),
    (134, "router advertisement"),
    (135, "neighbor solicitation"),
    (136, "neighbor advertisement"),
    (137, "redirect"),
];

/// Which ICMP a message belongs to; their type numbers differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// ICMP for IPv4 (protocol 1).
    V4,
    /// ICMPv6 (next header 58).
    V6,
}

/// Identifier and sequence number of an echo request or reply (ping).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo {
    /// Identifier, usually per ping process.
    pub id: u16,
    /// Sequence number, counting up per echo.
    pub seq: u16,
}

/// An ICMP or ICMPv6 message header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmp {
    /// ICMP for IPv4, or ICMPv6.
    pub version: Version,
    /// Message type, e.g. 8 for an IPv4 echo request.
    pub kind: u8,
    /// Subtype within the type.
    pub code: u8,
    /// Checksum as sent; not verified.
    pub checksum: u16,
    /// Echo fields, for echo requests and replies only.
    pub echo: Option<Echo>,
    /// Bytes this header uses; the rest is payload.
    pub header_len: usize,
}
```

One struct serves both protocols, with a `Version` field saying which. The
layouts are identical, so one parser can read both; only the numbers differ,
and `version` tells the code which numbers apply.

The type is stored as **`kind`**, because `type` is a **keyword** in Rust, a
word reserved by the language, and can't be used as a field name.

**`V4_NAMES`** and **`V6_NAMES`** are constant arrays of **tuples**: each
element is a pair of a type number and its name, `(u8, &str)`. They're small,
fixed lookup tables, stored in the program itself.

`echo` is an `Option<Echo>`: only echo messages have an identifier and
sequence number, and other types use those 4 bytes for something else.

### Parsing

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/icmp.rs#L73-L122"><code>src/packet/icmp.rs</code></a></p>

```rust
impl Icmp {
    /// Parses an ICMP or ICMPv6 header.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] under the minimum length, or under 8 bytes for an
    /// echo message.
    pub fn parse(version: Version, bytes: &[u8]) -> Result<Icmp, YeyoError> {
        let (layer, min) = match version {
            Version::V4 => (Layer::Icmp, V4_MIN_LEN),
            Version::V6 => (Layer::Icmpv6, V6_MIN_LEN),
        };
        if bytes.len() < min {
            return Err(YeyoError::Truncated {
                layer,
                needed: min,
                got: bytes.len(),
            });
        }

        let kind = bytes[0];
        let is_echo = match version {
            Version::V4 => matches!(kind, V4_ECHO_REQUEST | V4_ECHO_REPLY),
            Version::V6 => matches!(kind, V6_ECHO_REQUEST | V6_ECHO_REPLY),
        };
        let echo = if is_echo {
            if bytes.len() < ECHO_LEN {
                return Err(YeyoError::Truncated {
                    layer,
                    needed: ECHO_LEN,
                    got: bytes.len(),
                });
            }
            Some(Echo {
                id: u16::from_be_bytes([bytes[4], bytes[5]]),
                seq: u16::from_be_bytes([bytes[6], bytes[7]]),
            })
        } else {
            None
        };

        Ok(Icmp {
            version,
            kind,
            code: bytes[1],
            checksum: u16::from_be_bytes([bytes[2], bytes[3]]),
            echo,
            header_len: if echo.is_some() { ECHO_LEN } else { min },
        })
    }
```

**Two minimums.** Every ICMPv4 message has the 4-byte rest-of-header, so 8
bytes is the minimum. yeyo accepts ICMPv6 messages from 4 bytes, the type,
code and checksum that every message shares. For non-echo ICMPv6 messages,
the bytes after those 4 go into the payload.

**A second check for echo.** Only once the type is known does the parser know
it needs bytes 4–7 for the identifier and sequence. An echo message shorter
than 8 bytes is `Truncated`, even for ICMPv6, where 4 bytes would otherwise
do. So the parser checks lengths in two stages, the second depending on what
the first revealed, exactly as IPv4 checked 20 bytes and then `header_len`.

**`let echo = if is_echo { … } else { None };`** uses `if` as an expression:
the whole `if` produces a value, `Some(Echo { … })` or `None`, which is
assigned to `echo`. The early `return` inside works as anywhere else.

**`header_len`** tells `layers` where the payload starts: after 8 bytes for
echo messages, after the minimum otherwise. An echo request's payload is the
data `ping` sends, often a timestamp and a pattern of bytes.

The tuple `let (layer, min) = match version { … }` picks two values at once,
so the rest of the function is the same for both protocols.

### Names

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/icmp.rs#L139-L149"><code>src/packet/icmp.rs</code></a></p>

```rust
    /// Common name of the message type, e.g. `"echo request"`; `None` if unknown.
    pub fn name(&self) -> Option<&'static str> {
        let names: &[(u8, &str)] = match self.version {
            Version::V4 => &V4_NAMES,
            Version::V6 => &V6_NAMES,
        };
        names
            .iter()
            .find(|(kind, _)| *kind == self.kind)
            .map(|&(_, name)| name)
    }
```

The idea is a plain table lookup: find the pair whose number matches, and
return its name. The only wrinkle is a type one. The two arrays have
different types, `[(u8, &str); 6]` and `[(u8, &str); 11]`, because an
array's length is part of its type. A `match`
must give one type from every arm. Annotating `names` as **`&[(u8, &str)]`**,
a slice, solves it: a reference to an array of any length converts
automatically to a slice of the same elements. That conversion is called
**unsized coercion**, because a slice's length isn't part of its type.

The search:

- **`.iter()`** gives an iterator of references to each pair.
- **`.find(|(kind, _)| *kind == self.kind)`** returns the first pair whose
  number matches. `find` passes its closure a reference to each item, and the
  pattern `(kind, _)` reaches through the reference to the pair, binding
  `kind` to a *reference* to the number. **`*kind`** follows that reference to
  the number itself; `*` is the **dereference** operator.
- **`.map(|&(_, name)| name)`** turns the found pair into just its name.
  `&(_, name)` matches the reference and copies the `&str` out.

The result is `&'static str`: the names are string literals stored in the
program (chapter 5), so the caller can keep them as long as it likes.

A linear search through at most 11 entries is faster than any lookup structure
would be at this size, and simpler.

### Cut ICMP messages

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/icmp.rs#L124-L137"><code>src/packet/icmp.rs</code></a></p>

```rust
    // Type, code and checksum from a message the capture cut short; no echo fields.
    pub(crate) fn parse_fixed(version: Version, bytes: &[u8]) -> Option<Icmp> {
        if bytes.len() < V6_MIN_LEN {
            return None;
        }
        Some(Icmp {
            version,
            kind: bytes[0],
            code: bytes[1],
            checksum: u16::from_be_bytes([bytes[2], bytes[3]]),
            echo: None,
            header_len: bytes.len(),
        })
    }
```

This is what `fixed_transport` (chapter 8) salvages from an ICMP message the
snapshot length cut. It returns an `Option`, not a `Result`: with fewer than 4
bytes there's nothing worth keeping, and that isn't an error in partial mode.
`header_len: bytes.len()` marks the whole remainder as header, so the cut
packet's payload is empty.

### How `layers` chooses

```rust
        PROTO_ICMP => Icmp::parse(Version::V4, ip_payload).map(|icmp| {
            let payload = &ip_payload[icmp.header_len..];
            (Transport::Icmp(icmp), payload)
        }),
        PROTO_ICMPV6 => Icmp::parse(Version::V6, ip_payload).map(|icmp| {
            let payload = &ip_payload[icmp.header_len..];
            (Transport::Icmpv6(icmp), payload)
        }),
```

The **protocol number** decides, not the IP version. Protocol 1 inside an
IPv6 packet is unusual, but the number says ICMP, so it's parsed as ICMP. The
packet is reported as what it claims to be, and a strange combination stays
visible instead of being hidden.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/icmp.rs"><code>tests/packet/icmp.rs</code></a></p>

```rust
#[test]
fn test_icmp_echo_request_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::icmp(8, 0, [0x12, 0x34, 0x00, 0x05]);
    bytes[2..4].copy_from_slice(&0xbeefu16.to_be_bytes());

    let icmp = Icmp::parse(Version::V4, &bytes)?;

    assert_eq!(
        icmp,
        Icmp {
            version: Version::V4,
            kind: 8,
            code: 0,
            checksum: 0xbeef,
            echo: Some(Echo { id: 0x1234, seq: 5 }),
            header_len: 8,
        }
    );
    assert_eq!(icmp.name(), Some("echo request"));
    Ok(())
}

#[test]
fn test_icmp_unknown_type_has_no_name_ok() -> Result<(), Box<dyn Error>> {
    for kind in [1, 42, 128, 255] {
        let icmp = Icmp::parse(Version::V4, &common::icmp(kind, 0, [0; 4]))?;
        assert_eq!(icmp.name(), None, "type {kind}");
        assert_eq!(icmp.kind, kind);
    }
    Ok(())
}

#[test]
fn test_icmpv6_v4_numbers_are_not_echo_ok() -> Result<(), Box<dyn Error>> {
    let icmp = Icmp::parse(Version::V6, &common::icmp(8, 0, [0, 1, 0, 2]))?;

    assert_eq!(icmp.echo, None);
    assert_eq!(icmp.name(), None);
    Ok(())
}

#[test]
fn test_icmpv6_echo_truncated_err() {
    assert_eq!(
        Icmp::parse(Version::V6, &[128, 0, 0, 0, 0, 1]),
        Err(YeyoError::Truncated {
            layer: Layer::Icmpv6,
            needed: 8,
            got: 6,
        })
    );
}
```

The first test compares the whole struct, with a distinct value in every
field (`0xbeef` for the checksum, `0x1234` for the identifier), so reading
any field from the wrong bytes fails it.

The unknown-type test uses a `for` loop over an array of inputs, a compact
way to test several values with the same assertions. The extra
`"type {kind}"` argument to `assert_eq!` names the failing value. 128 is
included deliberately: it's an echo request in ICMPv6 but means nothing in
ICMPv4. `test_icmpv6_v4_numbers_are_not_echo_ok` checks the other direction:
type 8 under `Version::V6` is not an echo. Together they catch the two tables
or the two sets of echo numbers being mixed up.

The last test is the two-stage length check: 6 bytes is enough for any
ICMPv6 message, but not for an echo.

## ARP

Here's a puzzle. Your laptop wants to send a packet to `10.0.0.2` on the same
network. The Ethernet header needs a destination MAC address. Where does it
get one? On an Ethernet network, frames are addressed by MAC address, but
programs address each other by IP address. **ARP (Address Resolution Protocol)** finds
the MAC address for an IPv4 address on the local network. A machine that
wants to send to `10.0.0.2` broadcasts "who has 10.0.0.2? tell 10.0.0.1",
and the machine with that address replies "10.0.0.2 is at
`aa:bb:cc:dd:ee:ff`". ARP runs directly over Ethernet, with EtherType
`0x0806`: it's not inside IP at all.

For Ethernet and IPv4, an ARP message is 28 bytes:

```text
 offset  0        2        4    5    6        8              14           18             24          28
         ├────────┼────────┼────┼────┼────────┼──────────────┼────────────┼──────────────┼───────────┤
         │hardware│protocol│hlen│plen│  op    │ sender MAC   │ sender IP  │ target MAC   │ target IP │
         │ 1      │ 0x0800 │ 6  │ 4  │ 1 or 2 │              │            │ (0 in a request)         │
```

ARP was designed for any kind of hardware address and any kind of network
address, so the first four fields say which: hardware type 1 (Ethernet),
protocol `0x0800` (IPv4), and their lengths, 6 and 4. Only with those values
is the message 28 bytes laid out as above.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/arp.rs"><code>src/packet/arp.rs</code></a></p>

```rust
/// Size of an Ethernet/IPv4 ARP message.
pub const LEN: usize = 28;
const HARDWARE_ETHERNET: u16 = 1;
const PROTOCOL_IPV4: u16 = 0x0800;
const MAC_LEN: u8 = 6;
const IPV4_LEN: u8 = 4;

/// What an ARP message asks or answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Who has this IP address? (operation 1)
    Request,
    /// This IP address is at this MAC address. (operation 2)
    Reply,
    /// Any other operation code.
    Other(u16),
}

/// An Ethernet/IPv4 ARP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arp {
    /// Request, reply or other.
    pub operation: Operation,
    /// Hardware address of the sender.
    pub sender_mac: [u8; 6],
    /// IP address of the sender.
    pub sender_ip: Ipv4Addr,
    /// Hardware address asked about; zero in requests.
    pub target_mac: [u8; 6],
    /// IP address asked about.
    pub target_ip: Ipv4Addr,
}

impl Arp {
    /// Parses an ARP message.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Truncated`] under 28 bytes, [`YeyoError::Malformed`] for
    /// anything other than Ethernet/IPv4 ARP.
    pub fn parse(bytes: &[u8]) -> Result<Arp, YeyoError> {
        if bytes.len() < LEN {
            return Err(YeyoError::Truncated {
                layer: Layer::Arp,
                needed: LEN,
                got: bytes.len(),
            });
        }

        let hardware = u16::from_be_bytes([bytes[0], bytes[1]]);
        let protocol = u16::from_be_bytes([bytes[2], bytes[3]]);
        let (mac_len, ip_len) = (bytes[4], bytes[5]);
        // The fixed 28-byte layout only holds for Ethernet/IPv4 ARP.
        if hardware != HARDWARE_ETHERNET
            || protocol != PROTOCOL_IPV4
            || mac_len != MAC_LEN
            || ip_len != IPV4_LEN
        {
            return Err(YeyoError::Malformed {
                layer: Layer::Arp,
                reason: format!(
                    "hardware {hardware} protocol 0x{protocol:04x} lengths {mac_len}/{ip_len}, \
                     only Ethernet/IPv4 is supported"
                ),
            });
        }

        let operation = match u16::from_be_bytes([bytes[6], bytes[7]]) {
            1 => Operation::Request,
            2 => Operation::Reply,
            other => Operation::Other(other),
        };
        Ok(Arp {
            operation,
            sender_mac: mac(&bytes[8..14]),
            sender_ip: Ipv4Addr::new(bytes[14], bytes[15], bytes[16], bytes[17]),
            target_mac: mac(&bytes[18..24]),
            target_ip: Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]),
        })
    }
}

fn mac(bytes: &[u8]) -> [u8; 6] {
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
}
```

**All four layout fields are checked**, not just the hardware type. If any of
them differs, the addresses aren't where the code would read them, so the
message is `Malformed` rather than misread. That's the same reasoning as
checking IPv4's version before its IHL. `||` is "or", and stops at the first
`true`.

**`0x{protocol:04x}`** in the format string prints the protocol in
hexadecimal (`x`), padded with zeros (`0`) to 4 digits (`4`): `0x86dd`, not
`34525`. Format specifications go after a `:` inside the braces.

**`Operation`** has a variant for each common value and an `Other(u16)` that
keeps any other number. That's the same choice as `Transport::Other`: rare
values are shown, not discarded or rejected. A `match` on a number ending in
a binding pattern (`other => …`) handles every possible `u16`.

**`mac`** builds a 6-byte array from a slice. It's only called with slices of
exactly 6 bytes (`8..14` and `18..24`), all within the 28 bytes checked at the
top.

### ARP in a packet

ARP is handled in `layers`' network stage (chapter 8): it becomes
`Network::Arp`, with no transport layer and an **empty payload**. An ARP
frame is 14 + 28 = 42 bytes, so Ethernet pads it to 60, and the 18 padding
bytes are not ARP data. Since ARP has no length field of its own, the parser
reads exactly 28 bytes and ignores what follows.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/arp.rs"><code>tests/packet/arp.rs</code></a></p>

```rust
fn malformed(bytes: &[u8]) {
    match Arp::parse(bytes) {
        Err(YeyoError::Malformed {
            layer: Layer::Arp,
            reason,
        }) => assert!(reason.contains("only Ethernet/IPv4"), "reason: {reason}"),
        other => panic!("expected malformed ARP, got {other:?}"),
    }
}

#[test]
fn test_arp_trailing_bytes_ignored_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::arp(1, SENDER, TARGET);
    bytes.extend_from_slice(&[0xee; 18]);

    assert_eq!(Arp::parse(&bytes)?.target_ip, Ipv4Addr::from(TARGET));
    Ok(())
}

#[test]
fn test_arp_wrong_address_lengths_err() {
    let mut bytes = common::arp(1, SENDER, TARGET);
    bytes[4] = 8;
    malformed(&bytes);

    let mut bytes = common::arp(1, SENDER, TARGET);
    bytes[5] = 16;
    malformed(&bytes);
}

#[test]
fn test_arp_all_zero_err() {
    malformed(&[0; 28]);
}
```

The `malformed` helper checks the error and its reason, and **`panic!`**s
with the actual result otherwise. In a test, a panic is a failure, and
`{other:?}` prints whatever was returned, using `Debug`.

`test_arp_trailing_bytes_ignored_ok` appends exactly the 18 bytes of Ethernet
padding a real ARP frame carries. The address-length test changes each length
separately, so each comparison in the `||` chain is exercised on its own. And
28 zero bytes, a plausible result of a damaged frame, must be rejected, not
read as an ARP message from `0.0.0.0`.

## Every other protocol

The last arm of `layers`' transport `match` catches everything else:

```rust
        other => Ok((Transport::Other(other), ip_payload)),
```

The packet keeps its IP header, a `Transport::Other` with the protocol
number, and the whole IP payload as its payload:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/packet/packet.rs#L619-L628"><code>tests/packet/packet.rs</code></a></p>

```rust
#[test]
fn test_parse_other_protocol_over_ipv6_ok() -> Result<(), Box<dyn Error>> {
    let bytes = common::ipv6(132, Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &[9; 12]);

    let pkt = Packet::parse(LinkType::Raw, &bytes)?;

    assert!(matches!(pkt.transport, Some(Transport::Other(132))));
    assert_eq!(pkt.payload, &[9; 12]);
    Ok(())
}
```

132 is SCTP (Stream Control Transmission Protocol), which yeyo doesn't parse.
The pattern `Transport::Other(132)` matches a variant *and* the value inside
it. So the user sees an SCTP packet with its addresses and protocol number,
rather than an error or nothing at all.

## What to take away

- ICMP and ICMPv6 share one layout and one parser; a `Version` says which
  set of type numbers applies.
- Some length checks depend on what an earlier byte said: an echo message
  needs 8 bytes even where 4 would otherwise do.
- ARP's 28-byte layout only holds for Ethernet/IPv4, so all four layout
  fields are checked before reading addresses. If they don't match, the
  message is `Malformed`, never guessed at.
- Unknown values are kept, not dropped: `Operation::Other`,
  `Transport::Other`, and a `None` name for an unknown ICMP type.

That's the last protocol in Part III. One chapter left: how all of these
parsers are tested.

## Try it

1. An ICMP (IPv4) message is 6 bytes long. What does `Icmp::parse` return?
   And a 4-byte ICMPv6 neighbor solicitation (type 135)?
2. A 6-byte ICMPv6 message has type 128. What happens, and why does the type
   matter?
3. Why is the field called `kind` and not `type`?
4. `name()` annotates `names` as `&[(u8, &str)]`. What goes wrong without the
   annotation?
5. An ARP message has protocol `0x86dd`. What error does the user see?
6. A 60-byte Ethernet frame carries ARP. How long is `pkt.payload`?

<details>
<summary>Answers</summary>

1. ICMP: `Truncated { layer: Icmp, needed: 8, got: 6 }`; every ICMPv4 message
   has 8 bytes. ICMPv6 type 135: `Ok`, with `header_len` 4 and `echo: None`.
2. Type 128 is an echo request, so bytes 4–7 must hold the identifier and
   sequence: `Truncated { layer: Icmpv6, needed: 8, got: 6 }`. The second
   length check depends on the type.
3. `type` is a Rust keyword and can't be used as a field name.
4. The arms have different types, `&[(u8, &str); 6]` and
   `&[(u8, &str); 11]`, and a `match` must produce one type. The slice
   annotation lets both coerce to `&[(u8, &str)]`.
5. `malformed ARP header: hardware 1 protocol 0x86dd lengths 6/4, only
   Ethernet/IPv4 is supported` (with whatever hardware type and lengths the
   message has).
6. 0. ARP's payload is always empty; the 18 padding bytes are ignored.

</details>

<div class="next">

Next: [Testing a parser](testing.md): building packets by hand, testing
boundaries, and fuzzing.

</div>
