# Testing a parser

The `packet` module is about 1,200 lines of code and about 2,000 lines of
tests. That ratio is normal for a parser. Its input is untrusted bytes from
the network, and every check in it exists because some byte sequence would
otherwise produce a wrong answer or a crash. Each of those byte sequences
should be a test.

Testing can feel like a chore you do after the real work. For a parser, the
tests *are* a large part of the real work: they're the list of every hostile
input the parser was designed against, written down so it stays defended.
Most of them follow two short recipes, which this chapter names.

This chapter covers how yeyo's parser tests are built: the helpers that
construct packets byte by byte, the patterns the tests follow, the tests in
the documentation, and **property-based testing**, which feeds the parser
thousands of random inputs looking for a panic.

## Building packets by hand

The tests never use captured traffic. Every packet is built from bytes, by
small functions in
[`tests/common/mod.rs`](https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/common/mod.rs),
one per header:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/common/mod.rs#L38-L89"><code>tests/common/mod.rs</code></a> (some helpers left out)</p>

```rust
pub fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
    ];
    bytes.extend_from_slice(&ethertype.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

pub fn ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total_length = (20 + payload.len()) as u16;
    let mut bytes = vec![0x45, 0x00];
    bytes.extend_from_slice(&total_length.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
    bytes.extend_from_slice(&src);
    bytes.extend_from_slice(&dst);
    bytes.extend_from_slice(payload);
    bytes
}

pub fn tcp(src_port: u16, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&src_port.to_be_bytes());
    bytes.extend_from_slice(&dst_port.to_be_bytes());
    bytes.extend_from_slice(&1000u32.to_be_bytes());
    bytes.extend_from_slice(&2000u32.to_be_bytes());
    bytes.push(0x50);
    bytes.push(flags);
    bytes.extend_from_slice(&65535u16.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes.extend_from_slice(payload);
    bytes
}

pub fn udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let length = (8 + payload.len()) as u16;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&src_port.to_be_bytes());
    bytes.extend_from_slice(&dst_port.to_be_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(payload);
    bytes
}
```

**`vec![…]`** is a macro that creates a `Vec` with the listed elements.

The helpers share a design:

- **Each takes its payload as an argument**, so layers nest the way they do
  on the wire: `common::ethernet(0x0800, &common::ipv4(6, src, dst,
  &common::tcp(…)))` reads like the encapsulation diagram of chapter 1.
- **Each produces a valid header** with fixed, recognisable values in the
  fields the test doesn't choose: TTL 64, sequence 1000, acknowledgment 2000,
  window 65535. A test that expects `seq == 1000` knows where the value came
  from.
- **Lengths are computed from the payload.** `ipv4` writes
  `20 + payload.len()` as the total length, so the packet is consistent
  unless a test makes it inconsistent on purpose.

### Build valid, then break one thing

Almost every error test has the same shape: build a valid packet with the
helpers, then overwrite one field.

From `test_parse_header_length_too_small_err`, which sets the IHL to 4:

```rust
    let mut bytes = common::ipv4(17, SRC, DST, &[]);
    bytes[0] = 0x44;
```

From `test_payload_udp_length_longer_than_data_clamped_ok`, which sets the UDP
length to 65535:

```rust
    let mut udp_bytes = common::udp(12345, 53, b"query");
    udp_bytes[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
```

Because everything else is valid, the test proves that *this* field causes
*this* error. A test built from arbitrary bytes might fail for a different
reason than the one it claims to test, and still pass. Comparing the full
error, including the `reason` text and the `needed`/`got` numbers, closes
the remaining gap.

### `#![allow(dead_code)]`

`tests/common/mod.rs` starts with `#![allow(dead_code)]`. Each test crate
(chapter 3) includes the whole file, but uses only some of its helpers: the
`capture` tests need the `.pcap` builders, the `packet` tests the header
builders. Without the attribute, each crate would warn about the helpers it
doesn't call, and the CI treats warnings as errors. `allow` switches that one
warning off for the file.

## Boundaries

Each length check in a parser is a comparison, and each comparison can be off
by one. The tests put inputs exactly on each side of every boundary:

| Parser   | Boundary                         | Just inside            | Just outside                |
|----------|----------------------------------|------------------------|-----------------------------|
| Ethernet | 14-byte header                   | 14 bytes               | 13 bytes, 0 bytes           |
| VLAN     | 4-byte tag                       | complete tag           | 2 bytes of a tag            |
| IPv4     | 20-byte minimum                  | 20 bytes               | 19 bytes                    |
| IPv4     | IHL ≥ 5                          | IHL 5                  | IHL 4                       |
| IPv4     | IHL 15                           | 60 bytes               | 59 bytes                    |
| IPv4     | total length ≥ header length     | equal (empty payload)  | 16                          |
| IPv6     | extensions within payload length | exactly fill it        | 4 bytes too short           |
| TCP      | data offset 15                   | 60 bytes               | 59 bytes                    |
| UDP      | length ≥ 8                       | 8 (empty payload)      | 7, 0                        |
| ICMPv6   | 4-byte minimum, 8 for echo       | 4 bytes; 8 for echo    | 3 bytes; 6 for echo         |
| ARP      | 28 bytes                         | exactly 28             | 27                          |

A check written `<=` instead of `<` passes every test with typical packets.
It fails exactly one test in this table.

## End-to-end tests

The per-header tests in `ipv4.rs`, `tcp.rs` and the others call one parser
each. `tests/packet/packet.rs`, about 800 lines, tests `Packet::parse` and
`parse_partial` on whole frames. That's where the interactions between layers
are checked, because no single parser can test them:

| Behaviour                                    | Example test                                      |
|----------------------------------------------|---------------------------------------------------|
| Ethernet padding never reaches the payload   | `test_payload_ipv4_ethernet_padding_trimmed_ok`    |
| IP length overrides the captured length      | `test_payload_ip_length_cuts_tcp_header_err`       |
| UDP length overrides the IP payload length   | `test_payload_udp_length_shorter_than_ip_ok`       |
| later fragments have no transport            | `test_parse_ipv4_later_fragment_has_no_transport_ok` |
| ARP inside a VLAN                            | `test_parse_arp_in_vlan_ok`                        |
| ICMPv6 after extension headers               | `test_parse_icmpv6_after_extension_headers_ok`     |
| every link type                              | `test_parse_loopback_…`, `test_parse_raw_…`        |
| partial parsing keeps what it can            | `test_partial_…` (chapter 8)                       |

And one test in `tests/capture/capture.rs` goes further: it writes a frame
into a `.pcap` file, reads it with `Capture::file`, and parses it, covering
the hand-off between Part II and Part III.

## Tests in the documentation

Five public entry points have an example in their documentation, among them
`Packet::parse`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/mod.rs#L157-L173"><code>src/packet/mod.rs</code></a></p>

```rust
    /// # Examples
    ///
    /// ```
    /// use yeyo::packet::{Packet, Transport};
    /// use yeyo::packet::link::LinkType;
    ///
    /// // A raw IPv4 + UDP packet from 10.0.0.1:5353 to 10.0.0.2:53 carrying "hi".
    /// let mut bytes = vec![0x45, 0, 0, 30, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
    /// bytes.extend_from_slice(&[0x14, 0xe9, 0, 53, 0, 10, 0, 0, b'h', b'i']);
    ///
    /// let packet = Packet::parse(LinkType::Raw, &bytes)?;
    /// assert!(matches!(packet.transport, Some(Transport::Udp(_))));
    /// assert_eq!(packet.payload, b"hi");
    ///
    /// assert!(Packet::parse(LinkType::Raw, &bytes[..10]).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
```

`cargo test` compiles and runs this example as a **doc test**, so the example
in the documentation can't drift out of date: if `Packet::parse` changed in a
way that broke it, the tests would fail.

The example has no test helpers available, so it writes the packet out
byte by byte. Reading it is a good exercise in everything Part III covered:
`0x45` is version 4 with IHL 5; `0, 30` is a total length of 30; `64, 17` are
the TTL and protocol (UDP); `0x14, 0xe9` is port 5353.

The last line starts with `#`. In documentation examples, such lines are
compiled and run but **hidden** from the rendered documentation. This one
exists so the example can use `?`: a doc test is wrapped in a `main` function
that returns `()` by default, and `?` needs a function that returns a
`Result`. Ending the example with an `Ok` value of a stated type makes the
generated `main` return that `Result` instead.

## Property-based testing

All the tests above were written by someone thinking about what might go
wrong. That's their strength and their limit: they can only cover the
inputs someone thought of. The remedy is to let a program invent inputs
too. **Property-based testing** checks a *property* (a statement that must
hold for every input) against inputs a program generates, including inputs
nobody would think of. Generating random inputs to look for crashes is also
called **fuzzing**.

The property here is rule 5 of the parser contract (chapter 8): **no input
makes the parser panic.** yeyo uses the `proptest` crate, a dev-dependency
(chapter 3).

The test itself will be tiny: generate some bytes, call the parser, and
don't care what it returns, only that it returns. The only new idea is how
to say "some bytes". A **strategy** describes how to generate values of some
type.
`impl Strategy<Value = LinkType>` means "some strategy that produces
`LinkType`s". The building blocks used here:

| Expression                                      | Generates                                                  |
|-------------------------------------------------|------------------------------------------------------------|
| `Just(x)`                                       | always `x`                                                  |
| `prop_oneof![a, b, c]`                          | a value from one of the strategies, chosen at random        |
| `any::<u8>()`                                   | any `u8`                                                    |
| `prop::collection::vec(s, 0..1500)`             | a `Vec` of 0 to 1499 values from strategy `s`               |
| `any::<prop::sample::Index>()`                  | a position, turned into a valid index by `.index(len)`      |

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/fuzz.rs"><code>tests/packet/fuzz.rs</code></a></p>

```rust
use crate::common;

use proptest::prelude::*;
use yeyo::packet::Packet;
use yeyo::packet::link::LinkType;

fn link_type() -> impl Strategy<Value = LinkType> {
    prop_oneof![
        Just(LinkType::Ethernet),
        Just(LinkType::Loopback),
        Just(LinkType::Raw),
        Just(LinkType::Cooked),
        Just(LinkType::Cooked2),
    ]
}

fn valid_frame() -> Vec<u8> {
    let tcp = common::tcp(51000, 80, 0x18, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let ip = common::ipv4(6, [10, 0, 0, 1], [10, 0, 0, 2], &tcp);
    common::ethernet(0x0800, &ip)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn test_parse_random_bytes_never_panics_ok(
        link in link_type(),
        bytes in prop::collection::vec(any::<u8>(), 0..1500),
    ) {
        let _ = Packet::parse(link, &bytes);
        let _ = Packet::parse_partial(link, &bytes);
    }

    #[test]
    fn test_parse_mutated_frame_never_panics_ok(
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..16),
        cut in any::<prop::sample::Index>(),
    ) {
        let mut bytes = valid_frame();
        for (at, value) in edits {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        let len = cut.index(bytes.len() + 1);
        let _ = Packet::parse(LinkType::Ethernet, &bytes[..len]);
        let _ = Packet::parse_partial(LinkType::Ethernet, &bytes[..len]);
    }
}
```

### Reading the tests

The **`proptest!`** macro turns each function inside it into a test. The
parameters, written `name in strategy`, are generated fresh for each
**case**. `with_cases(256)` runs each test with 256 different inputs.

**`let _ = …;`** calls the parser and discards the result on purpose. The
test doesn't care whether parsing succeeded: `Ok` and `Err` are both fine. It
fails only if a call panics.

### Two tests, because random bytes aren't enough

`test_parse_random_bytes_never_panics_ok` feeds the parsers completely random
bytes, on every link type. That's good at finding crashes in the outermost
checks. But random bytes almost never get deep: an Ethernet frame only
reaches the IPv4 parser if bytes 12–13 happen to be `08 00` (a 1 in 65,536
chance), then only reaches TCP if the version, IHL, lengths and protocol
also happen to be valid. The TCP and UDP code would hardly ever run.

`test_parse_mutated_frame_never_panics_ok` starts from a **valid** frame,
Ethernet + IPv4 + TCP + an HTTP request, and damages it: 1 to 15 random
bytes are overwritten with random values, then the frame is cut at a random
length from 0 to its full size. Most of the frame stays valid, so the damaged
byte is often deep inside, where the interactions between layers live: a TCP
data offset that runs past the IP total length, a total length that runs past
the cut.

`Index` solves a practical problem: the strategy can't know how long the
frame is. `at.index(bytes.len())` maps the random `Index` to a position
within the actual length. `cut.index(bytes.len() + 1)` allows every length
from 0 to the full frame, inclusive.

### When a property fails

If a case panicked, proptest wouldn't just report the random input. It
**shrinks** it: it tries simpler versions of the failing input (shorter
vectors, smaller numbers, fewer edits) and reports the simplest one that
still fails. A 1,400-byte random frame that crashes the parser typically
shrinks to a handful of bytes that show the bug directly. proptest also saves
failing inputs in a `proptest-regressions/` directory beside the test file,
so later runs try them first.

These tests ran against the code in this book, and they pass: no input, out
of the thousands generated on each run, makes a parser panic. That doesn't
prove no such input exists, but it complements the hand-written tests well:
those check that each rule gives the right answer, and the fuzz tests check
that nothing, anywhere, crashes.

### Running them

```bash
cargo test --test packet                # all packet tests, fuzzing included
cargo test --test packet fuzz::         # only the fuzz tests
cargo test --test packet ipv4::         # only tests/packet/ipv4.rs
```

The number of cases is fixed in the test by `with_cases(256)`, which keeps
`cargo test` fast. proptest normally reads a `PROPTEST_CASES` environment
variable, but only when a test uses the default configuration; an explicit
`with_cases` takes precedence. To fuzz harder for a while, raise the number in
`with_cases` and run with `cargo test --release`, which makes each case much
faster.

## What to take away

- Build every test packet from small helpers that produce valid headers.
  Then break exactly one field, so the test proves *that* field causes
  *that* error.
- Put an input on each side of every boundary; an off-by-one fails exactly
  one test.
- Test whole frames too, because the interesting bugs live between layers.
- Doc tests keep the documentation's examples honest.
- Fuzzing checks the one property that must always hold, "never panic", on
  inputs nobody wrote. Start from a valid frame and damage it, so the random
  bytes reach deep layers.

You've now seen every parser in yeyo and how each is defended. Part IV
moves up a layer, to what's *inside* the payload.

## Try it

1. Write the "build valid, break one thing" lines for a test that sets a TCP
   header's data offset to 4.
2. A UDP length check is written `if (length as usize) <= HEADER_LEN`. Which
   row of the boundary table catches it?
3. In the doc test, what do the bytes `0, 10` at offset 24–25 of `bytes`
   mean?
4. Why would random bytes alone almost never test the TCP parser?
5. Why is the cut written `cut.index(bytes.len() + 1)` and not
   `cut.index(bytes.len())`?

<details>
<summary>Answers</summary>

1. `let mut bytes = common::tcp(1, 2, 0x10, &[]);` then `bytes[12] = 0x40;`.
   (Expect `Malformed`: "header length 16, minimum 20".)
2. UDP, "just inside": a length of exactly 8 (empty payload) would wrongly
   be rejected.
3. The UDP length: 10 bytes, 8 of header plus `hi`.
4. Each layer only hands on to the next if several fields happen to be
   valid: EtherType `08 00` alone is a 1-in-65,536 chance, before the IPv4
   version, IHL, lengths and protocol.
5. `index(n)` gives 0 to `n − 1`. The cut is a length, and every length from
   0 to the full frame (inclusive) should be possible.

</details>

<div class="next">

This is the end of Part III. Part IV, Reading the payload, starts with
[HTTP](../payload/http.md): finding requests and responses in
`Packet::payload`.

</div>
