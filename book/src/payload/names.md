# Names in encrypted traffic

Most traffic today is encrypted. Point yeyo at a phone or a laptop and nearly
every payload is TLS (Transport Layer Security) or QUIC: bytes that look
random, with nothing for Chapter 15's HTTP dissector to read. It's easy to
conclude that a capture like that tells us nothing.

It tells us a lot, because two things travel in the clear even when
everything else is encrypted:

- **The DNS lookup.** Before a device connects to `drive.google.com`, it asks
  a DNS (Domain Name System) server for that name's address. The question and
  the answer are plain bytes.
- **The TLS ClientHello.** The first message of every TLS connection names
  the server the client wants, before any encryption starts.

So the question this chapter answers is: **which hosts did this device talk
to, when we can't read what it said?** yeyo v0.3.0 answers it with two new
dissectors and one new piece of machinery:

```text
0.000000 10.0.0.1:40000 > 8.8.8.8:53 UDP DNS query A drive.google.com len 76
0.048211 10.0.0.1:51000 > 142.250.1.1:443 TCP [PA] TLS ClientHello drive.google.com len 1514
```

This chapter is the longest in Part IV, and its last third, on joining TCP
segments, is the hardest code in the book so far. It's also the most
rewarding: it is where yeyo stops looking at one packet at a time. Each
section builds on the one before, and every hard step comes with a worked
example by hand before the code.

> **Version note.** This chapter was written for yeyo v0.3.0 and quotes that
> release. The rest of the book quotes v0.2.1. Where v0.3.0 changed code that
> an earlier chapter showed, this chapter shows the new version.

## From a payload to a packet

In v0.2.1, `dissect` took a payload, a `&[u8]`, and looked at its first bytes.
That worked for HTTP, because an HTTP message announces itself: it starts with
`GET `, `POST ` or `HTTP/1.`. A TLS record announces itself too, as we'll see.

DNS doesn't. A DNS message starts with a 2-byte random ID and then some flags.
Any two bytes could be an ID, so there is no signature to look for. What
identifies DNS is where it travels: port 53 for ordinary DNS, 5353 for mDNS
(multicast DNS, which devices use to find each other on a local network), and
5355 for LLMNR (Link-Local Multicast Name Resolution, the Windows equivalent).

Ports live in the TCP or UDP header, not the payload. So `dissect` now takes
the whole packet:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/mod.rs#L22-L43"><code>src/dissect/mod.rs</code></a></p>

```rust
/// An application-layer message recognized in a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum App<'a> {
    /// An HTTP/1.x request or response.
    Http(Http<'a>),
    /// A DNS query or response.
    Dns(Dns),
    /// A TLS ClientHello.
    Tls(ClientHello),
}

/// Recognizes the application protocol of one packet, if yeyo knows it.
///
/// HTTP and TLS are recognized by content; DNS only on its ports (53, 5353, 5355),
/// since its bytes have no signature. A ClientHello that continues in later
/// segments is `None` here; use [`Dissector`] to join it.
pub fn dissect<'a>(packet: &Packet<'a>) -> Option<App<'a>> {
    single(packet).or_else(|| match packet.transport {
        Some(Transport::Tcp(_)) => ClientHello::parse(packet.payload).map(App::Tls),
        _ => None,
    })
}
```

`App` gains two variants. Unlike `Http<'a>`, which borrows its strings from
the payload, `Dns` and `ClientHello` own theirs. We'll see why when we decode
a DNS name: the text we produce doesn't exist anywhere in the payload, so
there's nothing to borrow, the same reason Chapter 16's `form` returns
`String`s.

`dissect` tries the protocols that fit in one packet first, then a TLS
ClientHello:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/mod.rs#L68-L87"><code>src/dissect/mod.rs</code></a></p>

```rust
/// The protocols that never span packets here: HTTP (no reassembly) and DNS.
fn single<'a>(packet: &Packet<'a>) -> Option<App<'a>> {
    if let Some(http) = Http::parse(packet.payload) {
        return Some(App::Http(http));
    }
    let payload = packet.payload;
    match &packet.transport {
        Some(Transport::Udp(udp)) if is_dns(udp.src_port, udp.dst_port) => {
            Dns::parse(payload).map(App::Dns)
        }
        Some(Transport::Tcp(tcp)) if is_dns(tcp.src_port, tcp.dst_port) => {
            Dns::parse_tcp(payload).map(App::Dns)
        }
        _ => None,
    }
}

fn is_dns(src: u16, dst: u16) -> bool {
    DNS_PORTS.contains(&src) || DNS_PORTS.contains(&dst)
}
```

The order matters. Content signatures come first, because they're reliable:
a payload that starts with `GET / HTTP/1.1` is HTTP whatever the port. Ports
come second, and only as a hint. Even on port 53, a payload is DNS only if it
parses as DNS.

`is_dns` checks both ports, because a query goes *to* port 53 and its answer
comes back *from* port 53.

## A DNS message, by hand

DNS has a reputation for being intricate, and its full specification is. The
part yeyo needs is small: a fixed header, then a list of questions, then a
list of answers. Here is a complete query for `example.com`, 29 bytes:

```text
12 34 01 00 00 01 00 00 00 00 00 00 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 00 01 00 01
```

| Bytes        | Field                 | Value                                      |
|--------------|-----------------------|--------------------------------------------|
| `12 34`      | ID                    | 0x1234; the answer will carry the same ID  |
| `01 00`      | flags                 | a query, "recursion desired"               |
| `00 01`      | question count        | 1                                          |
| `00 00`      | answer count          | 0                                          |
| `00 00 00 00`| two more counts       | records yeyo doesn't read                  |
| `07 65 … 6d 00` | name               | `example.com`, explained below             |
| `00 01`      | type                  | 1: A, an IPv4 address                      |
| `00 01`      | class                 | 1: Internet                                |

The first 12 bytes are the **header**. Everything after it is sections whose
length depends on their contents.

The flags pack several small fields into 16 bits. yeyo reads three of them:

```text
 bit 15      bits 14–11    ...    bits 3–0
┌────┬──────────────────┬──── ── ┬──────────┐
│ QR │      opcode      │  ...   │  rcode   │
└────┴──────────────────┴──── ── ┴──────────┘
 0 = query               0 = no error
 1 = response            3 = no such name
```

- **QR**, the top bit: 0 for a query, 1 for a response.
- **opcode**: the kind of message. 0 is a standard query; the others, such as
  5 (a dynamic update), give the sections different meanings, so yeyo leaves
  them alone.
- **rcode**, the response code: 0 for success, 3 (`NXDOMAIN`, "non-existent
  domain") when the name doesn't exist.

The answer to our query repeats the header and the question, then adds one
answer record. We'll take it apart after we've seen how names work.

### The types

yeyo turns a message into these:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/dns.rs#L22-L35"><code>src/dissect/dns.rs</code></a></p>

```rust
/// A DNS query or response (also mDNS and LLMNR, which share the format).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns {
    /// Transaction ID, shared by a query and its response.
    pub id: u16,
    /// Whether this is a response rather than a query.
    pub response: bool,
    /// Response code; 0 means no error.
    pub rcode: Rcode,
    /// The questions, at most 16.
    pub questions: Vec<Question>,
    /// The answer records that parsed, at most 32, in order.
    pub answers: Vec<Answer>,
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/dns.rs#L59-L78"><code>src/dissect/dns.rs</code></a></p>

```rust
/// The data of an answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// An IPv4 address (type A).
    A(Ipv4Addr),
    /// An IPv6 address (type AAAA).
    Aaaa(Ipv6Addr),
    /// The canonical name this name is an alias for (type CNAME).
    Cname(String),
    /// Any other type; its data isn't read.
    Other,
}

/// A DNS record type number, shown by name when it's a common one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordType(pub u16);

/// A DNS response code, shown by name when it's a common one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rcode(pub u8);
```

`RecordType` and `Rcode` are **newtypes**: a struct with one field, `pub
struct RecordType(pub u16)`, read as "a `u16` that is a DNS record type". The
number is still there, as `.0`, but the type tells a reader (and the
compiler) what the number means, and it gets its own `Display`, which turns 1
into `A` and 65 into `HTTPS`.

### The parser

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/dns.rs#L80-L145"><code>src/dissect/dns.rs</code></a></p>

```rust
impl Dns {
    /// Parses a DNS message as carried by UDP: no length prefix.
    ///
    /// Returns `None` unless the header and every question parse and the message
    /// holds at least one question or answer. Answers are read until the first
    /// one that doesn't parse. Only standard queries (opcode 0) are read.
    pub fn parse(message: &[u8]) -> Option<Dns> {
        let header = message.get(..HEADER_LEN)?;
        let flags = u16::from_be_bytes([header[2], header[3]]);
        if (flags >> 11) & 0xf != OPCODE_QUERY {
            return None;
        }
        let questions_count = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let answers_count = usize::from(u16::from_be_bytes([header[6], header[7]]));
        if questions_count == 0 && answers_count == 0 {
            return None;
        }

        let mut pos = HEADER_LEN;
        let mut questions = Vec::new();
        // Every question is read, even past the cap, to find where the answers start.
        // Each takes at least 5 bytes, so the loop is bounded by the message length.
        for _ in 0..questions_count {
            let (name, next) = name(message, pos)?;
            let kind = u16_at(message, next)?;
            u16_at(message, next + 2)?;
            pos = next + 4;
            if questions.len() < MAX_QUESTIONS {
                questions.push(Question {
                    name,
                    kind: RecordType(kind),
                });
            }
        }

        let mut answers = Vec::new();
        for _ in 0..answers_count.min(MAX_ANSWERS) {
            match answer(message, pos) {
                Some((answer, next)) => {
                    answers.push(answer);
                    pos = next;
                }
                None => break,
            }
        }
        if questions.is_empty() && answers.is_empty() {
            return None;
        }

        Some(Dns {
            id: u16::from_be_bytes([header[0], header[1]]),
            response: flags >> 15 == 1,
            rcode: Rcode((flags & 0xf) as u8),
            questions,
            answers,
        })
    }

    /// Parses a DNS message as carried by TCP: a 2-byte length, then the message.
    ///
    /// Returns `None` if the payload holds less than the length says.
    pub fn parse_tcp(payload: &[u8]) -> Option<Dns> {
        let len = usize::from(u16_at(payload, 0)?);
        Dns::parse(payload.get(2..2 + len)?)
    }
}
```

Read it as the table, top to bottom.

- **The header.** `message.get(..HEADER_LEN)?` checks that 12 bytes exist
  before any are read: Chapter 8's rule, a slice is checked before it's
  indexed. The opcode is bits 14–11 of the flags, so the code shifts them
  down by 11 and keeps four bits with `& 0xf`, the same shift-and-mask as
  the IPv4 header length in Chapter 10.
- **Questions.** Every question must parse, or the whole message is `None`.
  A message on port 53 whose questions don't parse isn't one we understand.
- **The cap, and why the loop keeps going past it.** yeyo keeps at most 16
  questions. But the answers start after the *last* question, so the loop
  walks all of them and only stops storing. That loop is still bounded: each
  question takes at least 5 bytes (a 1-byte name and two 2-byte fields), so it
  can't run more times than the message's length divided by 5, whatever the
  count field claims.
- **Answers are best-effort.** They're read until the first one that doesn't
  parse, and the good ones are kept. A response with a strange record at the
  end still shows the addresses before it.

`parse_tcp` handles DNS over TCP, which puts a 2-byte length in front of each
message so the receiver knows where it ends. yeyo reads the first message in
the segment.

## Names, and the one dangerous rule

A DNS name is not stored as `example.com`. It's stored as **labels**: each
piece of the name, with its length in front, ending with a zero.

```text
07 65 78 61 6d 70 6c 65 03 63 6f 6d 00
│  e  x  a  m  p  l  e  │  c  o  m  │
7 bytes follow          3 follow    end of name
```

So reading a name is a loop: read a length, read that many bytes, add a dot,
repeat until the length is zero.

Now the answer to our query. Its record begins with the name it's about,
which is `example.com` again. Rather than repeat those 13 bytes, DNS allows a
**pointer**: two bytes that say "the rest of this name is at offset N in the
message". Here is the whole 45-byte response, with the answer record after
the question:

```text
12 34 81 80 00 01 00 01 00 00 00 00                header: response, 1 question, 1 answer
07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 00 01 00 01  question, as before
c0 0c                                               name: pointer to offset 12
00 01 00 01                                         type A, class Internet
00 00 0e 10                                         TTL (time to live): 3600 seconds
00 04 5d b8 d7 0e                                   4 bytes of data: 93.184.215.14
```

How does a reader tell `c0` (a pointer) from `07` (a length)? By the top two
bits. A label length is at most 63, so its top two bits are always `00`. A
pointer sets both:

```text
c0 0c  =  1100 0000  0000 1100
          ││└─────────────────┘
          ││  14-bit offset = 12
          └┴─ top bits 11: a pointer
```

`10` and `01` are reserved, and a message that uses them is malformed.

**Here is the danger.** A pointer can point anywhere, including at itself.
`c0 0c` sitting *at* offset 12 says "the name at 12 continues at 12", and a
naive loop follows it forever. A hostile packet of 14 bytes would freeze the
program. Pointers can also form longer cycles: a label, then a pointer back
to that label.

The rule that stops this is small. Legitimate compression only ever points
*backward*, to a name already written earlier in the message. So yeyo
requires each pointer to point before everything it has read so far for this
name. Every jump then lands strictly earlier than the last, the position
can't go below zero, and the loop must end.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/dns.rs#L176-L229"><code>src/dissect/dns.rs</code></a></p>

```rust
/// Reads a possibly compressed name at `start`; returns it and the position after it.
fn name(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut pos = start;
    // A pointer must point before everything read so far, so every jump goes
    // further back and a loop of pointers can't run forever.
    let mut limit = start;
    let mut after = None;
    let mut wire = 1;
    loop {
        let len = *message.get(pos)?;
        match len >> 6 {
            LABEL if len == 0 => {
                pos += 1;
                break;
            }
            LABEL => {
                let len = usize::from(len);
                wire += len + 1;
                if wire > MAX_NAME_WIRE {
                    return None;
                }
                let label = message.get(pos + 1..pos + 1 + len)?;
                if !text.is_empty() {
                    text.push('.');
                }
                for &byte in label {
                    if byte == b'.' {
                        text.push_str("\\.");
                    } else {
                        escape_byte(&mut text, byte);
                    }
                }
                pos += 1 + len;
            }
            POINTER => {
                let low = *message.get(pos + 1)?;
                let target = usize::from(len & 0x3f) << 8 | usize::from(low);
                if target >= limit {
                    return None;
                }
                after.get_or_insert(pos + 2);
                limit = target;
                pos = target;
            }
            // 0b01 and 0b10 are reserved label types.
            _ => return None,
        }
    }
    if text.is_empty() {
        text.push('.');
    }
    Some((text, after.unwrap_or(pos)))
}
```

- **`match len >> 6`** looks at the top two bits only: `0b00` (`LABEL`) or
  `0b11` (`POINTER`). `0b` writes a number in binary.
- **`limit`** is "everything read so far starts here". It begins at `start`
  and moves down to each pointer's target. A target at or past `limit` is
  rejected.
- **`target`** puts the pointer's two bytes together: the low 6 bits of the
  first (`len & 0x3f`), shifted up 8, then the second byte joined in with
  `|`, bitwise OR.
- **`wire`** counts the name's size on the wire, starting at 1 for the final
  zero. A name may be at most 255 bytes, so a longer one is rejected even if
  every label is valid.
- **`after`** remembers where the name ended *in the message*: right after the
  first pointer, not wherever the pointers led. The caller continues reading
  from there. `get_or_insert` sets it only the first time.

The tests try both kinds of loop. This one is the subtler: a pointer that
points backward, but not far enough.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/tests/dissect/dns.rs#L139-L146"><code>tests/dissect/dns.rs</code></a></p>

```rust
fn test_dns_pointer_loop_through_labels_err() {
    // Question at 12: label "a", then a pointer at 14 back to 12, which is
    // earlier than the pointer but not earlier than where this name started.
    let mut bytes = common::dns_header(1, 0x0100, [1, 0, 0, 0]);
    bytes.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);

    assert_eq!(Dns::parse(&bytes), None);
}
```

The pointer at offset 14 points to 12, which is earlier than 14. A rule that
only said "pointers point backward" would accept it, and loop. yeyo's rule
says "before everything read so far", and 12 is where this name started, so
it's rejected.

### Escaping

A label is just bytes. Nothing stops a hostile server from putting a space, a
newline or a terminal escape code in one. yeyo shows names on screen and in
piped output, where a space would split one name into two words and an escape
code could repaint the terminal (Chapter 22's `printable` exists for the same
reason). So every byte that isn't printable ASCII becomes `\` and its decimal
value, the way DNS tools write it:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/mod.rs#L89-L97"><code>src/dissect/mod.rs</code></a></p>

```rust
/// Appends `byte` to a name, escaped as `\DDD` unless it's printable ASCII, so a
/// name can't carry spaces or terminal control codes.
fn escape_byte(text: &mut String, byte: u8) {
    if byte.is_ascii_graphic() && byte != b'\\' {
        text.push(char::from(byte));
    } else {
        text.push_str(&format!("\\{byte:03}"));
    }
}
```

`format!("\\{byte:03}")` writes a backslash and the number padded to three
digits: a space, byte 32, becomes `\032`. A backslash is escaped too, so
`\032` in the output always means byte 32 and never a backslash typed by
someone. Inside a DNS label, `name` also escapes a dot as `\.`, because an
unescaped dot would look like a label boundary.

This is why `Dns` owns its strings: the escaped text is new text.

### Answers

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/dns.rs#L147-L174"><code>src/dissect/dns.rs</code></a></p>

```rust
fn answer(message: &[u8], pos: usize) -> Option<(Answer, usize)> {
    let (name, next) = name(message, pos)?;
    let kind = u16_at(message, next)?;
    let ttl = u32::from_be_bytes(message.get(next + 4..next + 8)?.try_into().ok()?);
    let data_len = usize::from(u16_at(message, next + 8)?);
    let start = next + 10;
    let end = start + data_len;
    let bytes = message.get(start..end)?;
    let data = match kind {
        TYPE_A => Data::A(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        TYPE_AAAA => Data::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        TYPE_CNAME => {
            let (cname, after) = self::name(message, start)?;
            if after != end {
                return None;
            }
            Data::Cname(cname)
        }
        _ => Data::Other,
    };
    let answer = Answer {
        name,
        kind: RecordType(kind),
        ttl,
        data,
    };
    Some((answer, end))
}
```

Each record is a name, then 10 fixed bytes (type, class, TTL, data length),
then the data. yeyo reads three types of data:

- **A**: exactly 4 bytes, an IPv4 address.
- **AAAA**: exactly 16 bytes, an IPv6 address.
- **CNAME**: a name ("canonical name"): `drive.google.com` may be an alias for
  some other name, which then has the address.

Two pieces of syntax are new.

- **`<[u8; 4]>::try_from(bytes)`** converts a slice into a fixed-size array,
  and fails if the length isn't exactly 4. The angle brackets are needed
  because `[u8; 4]::try_from` isn't valid syntax on its own; `<…>` says "the
  type in here". A wrong-length A record makes the conversion fail, and `?`
  returns `None`.
- **`self::name(…)`** calls the module's `name` function. Inside `answer`,
  `name` is already a local variable, the record's name, so plain `name(…)`
  would mean that `String`. `self::` means "the item in this module", which is
  the function.

A CNAME's name must end exactly where its data ends (`after != end`), so a
record can't claim 10 bytes of data and hide something after its name.

## The ClientHello

DNS was one layer. A ClientHello is three, one inside the other:

```text
┌ record ──────────────────────────────────────────────────────────────┐
│ 16 03 01 00 43                                                        │
│ ┌ handshake ────────────────────────────────────────────────────────┐ │
│ │ 01 00 00 3f                                                        │ │
│ │ ┌ ClientHello body ──────────────────────────────────────────────┐ │ │
│ │ │ version, random, session ID, cipher suites, compression,        │ │ │
│ │ │ extensions: … server_name: "example.com" …                       │ │ │
│ │ └─────────────────────────────────────────────────────────────────┘ │ │
│ └────────────────────────────────────────────────────────────────────┘ │
└───────────────────────────────────────────────────────────────────────┘
```

- **The record** is TLS's packaging: content type 22 (handshake), a version,
  and a 2-byte length.
- **The handshake message** inside it: type 1 (ClientHello) and a 3-byte
  length.
- **The ClientHello body**: a list of fields, each sized by a length in front.
  The server name is in an **extension**, an optional field identified by
  number. Extension 0 is `server_name`, and the name in it is the SNI (Server
  Name Indication).

Here is a minimal ClientHello with a server name: 72 bytes.

| Offset | Bytes                    | Field                                       |
|--------|--------------------------|---------------------------------------------|
| 0      | `16 03 01 00 43`         | record: handshake, version 3.1, 67 bytes    |
| 5      | `01 00 00 3f`            | handshake: ClientHello, 63 bytes            |
| 9      | `03 03`                  | version 3.3 (TLS 1.2; TLS 1.3 says the same here) |
| 11     | 32 bytes                 | random                                      |
| 43     | `00`                     | session ID: 0 bytes                         |
| 44     | `00 02 13 01`            | cipher suites: 2 bytes, one suite           |
| 48     | `01 00`                  | compression: 1 byte, "none"                 |
| 50     | `00 14`                  | extensions: 20 bytes                        |
| 52     | `00 00 00 10`            | extension 0 (`server_name`), 16 bytes       |
| 56     | `00 0e`                  | the list of names: 14 bytes                 |
| 58     | `00 00 0b`               | name type 0 (a host name), 11 bytes         |
| 61     | `65 78 … 6d`             | `example.com`                               |

Notice the pattern: almost every field says how long it is, and every length
sits inside another length. The record says 67, the handshake inside it says
63, the extensions say 20, the extension inside says 16, the list inside that
says 14, and the name says 11. Each must fit inside the one around it. A
parser that trusts any one of them without checking it against its container
can be walked off the end of the buffer, which is how real TLS bugs have
happened.

## Done, more, or not

There is a twist that DNS didn't have. A ClientHello may not fit in one TCP
segment, so the parser will often see only its start. Given 60 of those 72
bytes, it shouldn't say "malformed". Everything up to byte 60 is fine; the
answer is in bytes it hasn't seen yet.

So a ClientHello parser needs three answers, not two:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/tls.rs#L44-L58"><code>src/dissect/tls.rs</code></a></p>

```rust
/// What the bytes of a stream so far say about a ClientHello at its start.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scan {
    /// The server name was found, or the whole message has no server name.
    Done(ClientHello),
    /// A ClientHello so far; the answer is in bytes not yet seen.
    More,
    /// Not a ClientHello, or a malformed one.
    Not,
}

enum Stop {
    More,
    Not,
}
```

- **`Done`**: the server name was found, or the whole message was read and it
  has none.
- **`More`**: everything so far is a valid ClientHello, but the answer is
  further on.
- **`Not`**: it isn't a ClientHello, or a length doesn't fit inside its
  container.

`Option` can't say this: `None` would have to mean both "wait" and "give up".
Chapter 15 chose `Option` for HTTP because HTTP has no "wait". Here the third
answer is the whole point, so it gets an enum.

How does the parser know which kind of "ran out" it hit? Every read is given
two limits: where the bytes seen so far end, and where the structure it's
reading ends, as declared by the length around it.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/tls.rs#L216-L249"><code>src/dissect/tls.rs</code></a></p>

```rust
/// The bytes of a message seen so far.
///
/// Every read names the end of the structure it's in: reading past that end
/// means the message is malformed, while reading past the bytes seen so far
/// means more are needed.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl Reader<'_> {
    fn need(&self, pos: usize, n: usize, end: usize) -> Result<(), Stop> {
        if pos + n > end {
            Err(Stop::Not)
        } else if pos + n > self.bytes.len() {
            Err(Stop::More)
        } else {
            Ok(())
        }
    }

    fn bytes(&self, pos: usize, n: usize, end: usize) -> Result<&[u8], Stop> {
        self.need(pos, n, end)?;
        Ok(&self.bytes[pos..pos + n])
    }

    fn u8(&self, pos: usize, end: usize) -> Result<u8, Stop> {
        Ok(self.bytes(pos, 1, end)?[0])
    }

    fn u16(&self, pos: usize, end: usize) -> Result<u16, Stop> {
        let pair = self.bytes(pos, 2, end)?;
        Ok(u16::from_be_bytes([pair[0], pair[1]]))
    }
}
```

`need(pos, n, end)` asks for `n` bytes at `pos`:

- past `end`, the structure's own declared end: the message contradicts
  itself. `Not`.
- within `end` but past the bytes we have: fine so far. `More`.
- otherwise the bytes are there.

The order of the two checks matters. A field that overruns its container is
malformed however many more bytes arrive, so that's checked first.

`Reader` doesn't handle `Done`; it only stops early. `Stop` is its private
"why I stopped", and `impl From<Stop> for Scan` (Chapter 4's `From`, used for
errors there) converts one into the other, so `?` can carry a `Stop` out and
`stop.into()` turns it into a `Scan`.

### Peeling the layers

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/tls.rs#L60-L84"><code>src/dissect/tls.rs</code></a></p>

```rust
/// Reads a ClientHello from `stream`, which may be only a prefix of what the client sent.
pub(super) fn scan(stream: &[u8]) -> Scan {
    let handshake = match handshake(stream) {
        Ok(handshake) => handshake,
        Err(stop) => return stop.into(),
    };
    let Some(header) = handshake.get(..HANDSHAKE_HEADER_LEN) else {
        return Scan::More;
    };
    if header[0] != HANDSHAKE_CLIENT_HELLO {
        return Scan::Not;
    }
    let len = declared(header);
    if len > MAX_HELLO_LEN {
        return Scan::Not;
    }
    let body = &handshake[HANDSHAKE_HEADER_LEN..];
    let reader = Reader {
        bytes: &body[..body.len().min(len)],
    };
    match hello(&reader, len) {
        Ok(sni) => Scan::Done(ClientHello { sni }),
        Err(stop) => stop.into(),
    }
}
```

`scan` peels the record and handshake layers, then hands the body to `hello`.
`handshake` joins the records first:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/tls.rs#L86-L136"><code>src/dissect/tls.rs</code></a></p>

```rust
/// Joins the handshake bytes of the records at the start of `stream`, stopping
/// once they hold the whole message or the stream runs out.
fn handshake(stream: &[u8]) -> Result<Vec<u8>, Stop> {
    let mut joined = Vec::new();
    let mut pos = 0;
    loop {
        let Some(header) = stream.get(pos..pos + RECORD_HEADER_LEN) else {
            // A partial record header is checked as far as it goes.
            let rest = &stream[pos.min(stream.len())..];
            if rest
                .first()
                .is_some_and(|&content| content != CONTENT_HANDSHAKE)
                || rest.get(1).is_some_and(|&major| major != VERSION_MAJOR)
                || rest.get(2).is_some_and(|&minor| minor > MAX_VERSION_MINOR)
            {
                return Err(Stop::Not);
            }
            return Ok(joined);
        };
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != CONTENT_HANDSHAKE
            || header[1] != VERSION_MAJOR
            || header[2] > MAX_VERSION_MINOR
            || len == 0
            || len > MAX_RECORD_LEN
        {
            return Err(Stop::Not);
        }
        let start = pos + RECORD_HEADER_LEN;
        let end = start + len;
        let Some(fragment) = stream.get(start..end) else {
            joined.extend_from_slice(&stream[start.min(stream.len())..]);
            return Ok(joined);
        };
        joined.extend_from_slice(fragment);
        if joined.len() > MAX_HELLO_LEN + HANDSHAKE_HEADER_LEN {
            return Err(Stop::Not);
        }
        if let Some(header) = joined.get(..HANDSHAKE_HEADER_LEN)
            && joined.len() >= HANDSHAKE_HEADER_LEN + declared(header)
        {
            return Ok(joined);
        }
        pos = end;
    }
}

/// The length a 4-byte handshake header declares for its message body.
fn declared(header: &[u8]) -> usize {
    usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3])
}
```

A handshake message is allowed to span several records, so `handshake` copies
each record's contents into `joined` until it holds the whole message (the
`if let … &&` at the end) or the bytes run out. Two details:

- **A partial record header** is still checked. If the stream is 2 bytes
  long, `16 03` is "a handshake record so far" and `17 03` is "not a
  handshake". Waiting for byte 5 to reject the second would keep junk
  buffered for nothing.
- **`MAX_RECORD_LEN`** is 16 KiB, the largest unencrypted record TLS
  allows, and **`MAX_HELLO_LEN`** caps the whole message at the same size.
  Real ClientHellos are a few KiB. The handshake length field has 3 bytes, so
  without the cap a hostile stream could claim a 16 MiB message
  and make yeyo wait to buffer it.

### The body

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/tls.rs#L138-L214"><code>src/dissect/tls.rs</code></a></p>

```rust
/// Walks the ClientHello body, `len` bytes long, of which `reader` holds a prefix.
fn hello(reader: &Reader, len: usize) -> Result<Option<String>, Stop> {
    let mut pos = 2 + RANDOM_LEN;
    reader.need(0, pos, len)?;

    let session_id = usize::from(reader.u8(pos, len)?);
    if session_id > MAX_SESSION_ID_LEN {
        return Err(Stop::Not);
    }
    pos += 1 + session_id;

    let suites = usize::from(reader.u16(pos, len)?);
    if suites == 0 || suites % 2 != 0 {
        return Err(Stop::Not);
    }
    pos += 2 + suites;

    let compression = usize::from(reader.u8(pos, len)?);
    if compression == 0 {
        return Err(Stop::Not);
    }
    pos += 1 + compression;
    // A hello may end here, with no extensions at all.
    if pos == len {
        return Ok(None);
    }

    let extensions = usize::from(reader.u16(pos, len)?);
    pos += 2;
    // Extensions are the last field and must fill the rest of the message.
    if pos + extensions != len {
        return Err(Stop::Not);
    }
    while pos < len {
        let kind = reader.u16(pos, len)?;
        let size = usize::from(reader.u16(pos + 2, len)?);
        let start = pos + 4;
        let end = start + size;
        if end > len {
            return Err(Stop::Not);
        }
        if kind == EXTENSION_SERVER_NAME
            && let Some(name) = server_name(reader, start, end)?
        {
            return Ok(Some(name));
        }
        pos = end;
    }
    Ok(None)
}

/// Reads the `server_name` extension between `start` and `end`.
fn server_name(reader: &Reader, start: usize, end: usize) -> Result<Option<String>, Stop> {
    let list = usize::from(reader.u16(start, end)?);
    let mut pos = start + 2;
    if pos + list != end {
        return Err(Stop::Not);
    }
    while pos < end {
        let kind = reader.u8(pos, end)?;
        let size = usize::from(reader.u16(pos + 1, end)?);
        let name_start = pos + 3;
        let name = reader.bytes(name_start, size, end)?;
        if kind == NAME_TYPE_HOST {
            if size == 0 || size > MAX_HOST_LEN {
                return Err(Stop::Not);
            }
            let mut text = String::with_capacity(size);
            for &byte in name {
                escape_byte(&mut text, byte);
            }
            return Ok(Some(text));
        }
        pos = name_start + size;
    }
    Ok(None)
}
```

The walk is the table from the previous section. Each field is read through
the `Reader`, and every jump forward (`pos += 1 + session_id`) is checked by
the next read, so a session ID that claims 200 bytes simply makes the next
`need` fail.

Three checks enforce TLS's own rules, and reject junk that happens to start
with the right bytes:

- the session ID is at most 32 bytes;
- the cipher-suite list is non-empty and even-sized, because every suite is 2
  bytes;
- the extensions must fill the message exactly (`pos + extensions != len`).

`server_name` repeats the pattern one level down. A host name must be 1 to
255 bytes, the size of a DNS name, and is escaped like one.

Look at the order of the extension loop: as soon as extension 0 is found,
`hello` returns `Done` with the name, even if the rest of the message hasn't
arrived. That will matter in a moment.

## Why a ClientHello gets split

A few years ago this section wouldn't have been needed. ClientHellos were
around 500 bytes and always fitted in one segment. Then browsers started
preparing for quantum computers.

Current Chrome and Firefox include a **post-quantum key share**: material for
a key exchange designed to survive a future quantum computer. The common one
is 1,216 bytes on its own. Add the usual extensions and a browser's
ClientHello is usually over 1,700 bytes.

A TCP segment on an Ethernet network carries at most 1,460 bytes of payload:
the 1,500-byte Ethernet limit minus 20 bytes of IPv4 header and 20 of TCP
header. That limit is the MSS (Maximum Segment Size). So the ClientHello is
sent as two segments.

Is the server name in the first? Sometimes. Chrome shuffles the order of its
extensions on every connection, so `server_name` lands in the first segment
on some connections and the second on others. A dissector that reads one
segment at a time misses the name on a large share of connections. To find
it reliably, yeyo has to put the segments back together.

## Placing a segment

A ClientHello that doesn't fit in one segment arrives in pieces, and the
network doesn't promise to deliver them tidily. A piece can arrive twice. It
can arrive late, after the piece that follows it. A resent piece can overlap
bytes we already hold. Before we can read the server name, we have to put the
pieces back in order, keep each byte once, and wait for any that are missing.

This sounds like the kind of code that is full of off-by-one bugs, and it can
be. But the whole job rests on one fact, and once that fact is clear the rest
is bookkeeping.

### Every byte has a number

TCP numbers the bytes it sends. Each segment's header carries a **sequence
number**: the number of the first byte of its payload. The second byte is that
number plus 1, the third plus 2, and so on. Chapter 12 read this field into
`TcpHeader::seq`; here we finally use it.

So if we know the number of the first byte of the ClientHello, we can say
exactly where any segment's bytes belong. We call that first number the
**base**, and a segment's distance from it its **offset**:

```text
offset = segment's sequence number − base
```

Let's work one connection by hand. The ClientHello starts at byte 5000, so
the base is 5000, and we hold nothing yet.

| Segment arrives       | Offset | What we do                                       | Bytes held |
|-----------------------|--------|--------------------------------------------------|-----------:|
| seq 5000, 1400 bytes  | 0      | Starts where our bytes end: append all 1400      | 1400       |
| seq 6300, 300 bytes   | 1300   | First 100 bytes we already have; append last 200 | 1600       |
| seq 7000, 500 bytes   | 2000   | Starts after our bytes end: a gap. Set it aside  | 1600       |
| seq 6600, 400 bytes   | 1600   | Fills the gap; append, then the set-aside 500 fits | 2500     |

Every row is the same question: where does this segment start, compared with
where our bytes end? Three answers are possible:

- **At or before the end:** append whatever part we don't have yet. A pure
  duplicate adds nothing.
- **After the end:** there's a gap. Keep the segment aside until the gap fills.
- **Before the base:** most of it is old; keep only the part from the base on.

That's the entire algorithm. The code below is those three answers, plus
limits so a hostile stream can't make us hold too much.

### Sequence numbers wrap

There is one catch. A sequence number is a 32-bit unsigned number, a `u32`,
so it runs from 0 to 4,294,967,295. A connection doesn't start at 0. It
starts at a random number, so it can start near the top and go past it. After
4,294,967,295 the next byte is numbered 0.

Take a base just below the top: 4,294,967,195, which is `u32::MAX - 100`. The
byte 1401 places later is numbered 1300, because the count passed the top and
started again. Now compute its offset with ordinary subtraction:

```text
1300 − 4,294,967,195
```

The true answer is negative, and a `u32` can't hold a negative number. Rust
refuses to guess. In a debug build, which is what `cargo test` uses, the
program stops:

```text
attempt to subtract with overflow
```

In a release build the check is switched off, and the result silently wraps
around instead. That gives a debug build and a release build different
behaviour, which is why Rust gives us a way to say what we mean.

`wrapping_sub` is that way. `a.wrapping_sub(b)` means "subtract, and if the
result goes below 0, carry on counting down from the top". It never panics,
in either build:

```text
1300.wrapping_sub(4,294,967,195) = 1401
```

1401 is the right offset: counting 1401 bytes on from the base passes the top
and lands on 1300. Wrapping subtraction gives the distance *forward* from the
base, even across the top.

### Ahead or behind?

Wrapping answers one question and raises another. A segment that starts 100
bytes *before* the base also gets a huge offset:

```text
4900.wrapping_sub(5000) = 4,294,967,196
```

Read forward, that's "4,294,967,196 bytes ahead". Read backward, it's "100
bytes behind". Both are true of a circle of numbers, so which one do we
believe?

We take the shorter way round. TCP can never have more than about 2³⁰ bytes
(1 GiB) in flight on a connection: the largest window it can advertise is
65,535 × 2¹⁴ = 1,073,725,440 bytes. So a real segment is never more than half
the circle, 2³¹, away from the base. An offset of 2³¹ or more can only mean
"behind". yeyo names that dividing line:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/hellos.rs#L12-L13"><code>src/dissect/hellos.rs</code></a></p>

```rust
// Half the sequence space: a segment further ahead than this is really behind.
const HALF_SEQ: u32 = 1 << 31;
```

`1 << 31` means "1 shifted left 31 places": a 1 bit followed by 31 zero bits,
which is 2³¹, or 2,147,483,648.

### The code

`Pending` holds one connection's bytes while they're being joined:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/hellos.rs#L22-L33"><code>src/dissect/hellos.rs</code></a></p>

```rust
/// The start of one direction's stream, held until it holds a ClientHello.
#[derive(Debug)]
struct Pending {
    /// Sequence number of `data[0]`.
    base: u32,
    /// Bytes from `base` with no gaps.
    data: Vec<u8>,
    /// Segments that arrived ahead of a gap, by offset from `base`.
    ahead: Vec<(usize, Vec<u8>)>,
    segments: u8,
    born: u64,
}
```

`base` is the sequence number of `data[0]`, `data` holds the bytes from the
base with no gaps, and `ahead` holds the set-aside segments, each with its
offset. Here are the three answers in Rust:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/hellos.rs#L129-L182"><code>src/dissect/hellos.rs</code></a></p>

```rust
    /// Places a segment; false once the stream is too long or too scattered to be a hello.
    fn add(&mut self, seq: u32, payload: &[u8]) -> bool {
        self.segments += 1;
        if self.segments > MAX_SEGMENTS {
            return false;
        }
        let offset = seq.wrapping_sub(self.base);
        let placed = if offset >= HALF_SEQ {
            // Starts before `base`: keep only the part from `base` on, if any.
            let behind = self.base.wrapping_sub(seq) as usize;
            behind >= payload.len() || self.place(0, &payload[behind..])
        } else {
            self.place(offset as usize, payload)
        };
        placed
            && self.data.len()
                + self
                    .ahead
                    .iter()
                    .map(|(_, bytes)| bytes.len())
                    .sum::<usize>()
                <= MAX_BUFFERED
    }

    /// Places bytes that start `offset` bytes after `base`; false if they're too far
    /// ahead to ever join.
    fn place(&mut self, offset: usize, bytes: &[u8]) -> bool {
        if offset > MAX_BUFFERED {
            return false;
        }
        if offset > self.data.len() {
            self.ahead.push((offset, bytes.to_vec()));
            return true;
        }
        self.extend(offset, bytes);
        // Segments that were waiting on this gap may now join, in any order.
        while let Some(i) = self
            .ahead
            .iter()
            .position(|(offset, _)| *offset <= self.data.len())
        {
            let (offset, bytes) = self.ahead.swap_remove(i);
            self.extend(offset, &bytes);
        }
        true
    }

    /// Appends the part of `bytes`, which start at `offset`, beyond what's held.
    fn extend(&mut self, offset: usize, bytes: &[u8]) {
        let held = self.data.len() - offset;
        if held < bytes.len() {
            self.data.extend_from_slice(&bytes[held..]);
        }
    }
```

Two pieces of syntax are new here.

- `as usize` converts a number to `usize`, the type Rust uses for lengths and
  indexes. On a 64-bit machine, which all six yeyo builds are, a `usize` holds
  every `u32`, so nothing is lost.
- `swap_remove(i)` takes element `i` out of a vector by moving the last
  element into its slot. It's fast, and it reorders the vector, which is fine
  for `ahead`: the loop searches it again each time round.

### What to notice

**`add` is the three answers.** It computes the offset with `wrapping_sub`,
checks it against `HALF_SEQ`, and either trims a segment that starts behind or
passes the offset on to `place`. `place` then sorts "after the end" (into
`ahead`) from "at or before the end" (into `extend`).

**`extend` can't underflow, and it's worth seeing why.** `self.data.len() -
offset` is ordinary subtraction on `usize`, which would panic if `offset` were
larger. It never is, because `place` only calls `extend` after checking
`offset > self.data.len()` was false, and the loop only takes segments whose
offset is `<= self.data.len()`. The check one call up makes the subtraction
safe.

Run the table from the start of the section through it. The third segment,
seq 7000, has offset 2000, past our 1600 bytes, so it goes into `ahead`. When
seq 6600 arrives, `extend` appends its 400 bytes, giving 2000. The loop then
finds the set-aside segment at offset 2000, which is no longer past the end,
and appends it: 2500 bytes, no gap.

**The limits end the connection, not the program.** Every `false` means "this
isn't a ClientHello we should keep buffering", and the caller drops the
connection's bytes. A segment more than `MAX_BUFFERED` bytes ahead, more than
`MAX_SEGMENTS` pieces, or more than `MAX_BUFFERED` bytes held: each is a
stream we stop paying for. It's the rule from every parser in Part III,
applied to state instead of bytes: when input decides how much work we do,
the work needs a ceiling.

**What breaks if we change it.** Replace `seq.wrapping_sub(self.base)` with
`seq - self.base` and the code still works for most connections. The test
`test_hellos_sequence_wraps_ok`, which starts at `u32::MAX - 100`, then fails:

```text
thread 'hellos::test_hellos_sequence_wraps_ok' panicked at src/dissect/hellos.rs:135:22:
attempt to subtract with overflow
```

Run the same test with `cargo test --release` and it passes, because the
result wraps the same way. Only the debug check tells us the code relied on
wrapping without saying so.

## Many connections at once

`Pending` joins one connection. A capture holds hundreds, interleaved, so
yeyo keeps one `Pending` per connection, in a `HashMap` (Chapter 25 used one
for conversations), keyed by the packet's `Endpoints`: protocol, source and
destination.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/hellos.rs#L6-L20"><code>src/dissect/hellos.rs</code></a></p>

```rust
// Bounds memory when traffic opens many connections at once.
const MAX_FLOWS: usize = 256;
// The largest hello plus room for the record headers of a hello split into records.
const MAX_BUFFERED: usize = MAX_HELLO_LEN + 2 * 1024;
// A hello of a few KiB takes two or three segments; many more means it isn't one.
const MAX_SEGMENTS: u8 = 16;
// Half the sequence space: a segment further ahead than this is really behind.
const HALF_SEQ: u32 = 1 << 31;

/// Joins ClientHellos split across TCP segments, one per client-to-server direction.
#[derive(Debug, Default)]
pub(super) struct Hellos {
    flows: HashMap<Endpoints, Pending>,
    clock: u64,
}
```

The key is *directional*: `10.0.0.1:51000 > 10.0.0.2:443` and its reverse are
different keys. Only the client sends a ClientHello, so only the client's
direction matters, and the server's replies never touch the client's bytes.
(Chapter 25's conversations sorted the endpoints to make both directions one
key. Here we want the opposite.)

Each packet goes through `segment`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/hellos.rs#L35-L100"><code>src/dissect/hellos.rs</code></a></p>

```rust
impl Hellos {
    /// Feeds one packet; returns a ClientHello when this packet completes one.
    pub(super) fn segment(&mut self, packet: &Packet<'_>) -> Option<ClientHello> {
        let (Some(Transport::Tcp(tcp)), Some(endpoints)) = (&packet.transport, packet.endpoints())
        else {
            return None;
        };
        self.clock += 1;
        let found = self.data(endpoints, tcp, packet.payload);
        if tcp.flags.contains(TcpFlags::FIN) || tcp.flags.contains(TcpFlags::RST) {
            self.flows.remove(&endpoints);
        }
        found
    }

    fn data(
        &mut self,
        endpoints: Endpoints,
        tcp: &TcpHeader,
        payload: &[u8],
    ) -> Option<ClientHello> {
        let syn = tcp.flags.contains(TcpFlags::SYN);
        // A SYN takes one sequence number; data on it (TCP Fast Open) starts after.
        let seq = if syn {
            tcp.seq.wrapping_add(1)
        } else {
            tcp.seq
        };
        if syn && !tcp.flags.contains(TcpFlags::ACK) {
            // Knowing where the client's data starts lets segments that arrive out
            // of order be placed, even before the first one.
            self.insert(endpoints, Pending::new(seq));
        }
        if payload.is_empty() {
            return None;
        }

        let Some(pending) = self.flows.get_mut(&endpoints) else {
            return match scan(payload) {
                Scan::Done(hello) => Some(hello),
                Scan::More => {
                    let mut pending = Pending::new(seq);
                    pending.add(seq, payload);
                    self.insert(endpoints, pending);
                    None
                }
                Scan::Not => None,
            };
        };
        let result = if pending.add(seq, payload) {
            scan(&pending.data)
        } else {
            Scan::Not
        };
        match result {
            Scan::More => None,
            Scan::Done(hello) => {
                self.flows.remove(&endpoints);
                Some(hello)
            }
            Scan::Not => {
                self.flows.remove(&endpoints);
                None
            }
        }
    }
```

When does a connection start being tracked? Two ways.

- **On the client's SYN.** The SYN, the first packet of a connection, carries
  the client's starting sequence number. The first data byte is that number
  plus 1, because the SYN itself uses one number. Knowing the base before any
  data arrives means even a second segment that overtakes the first can be
  placed.
- **On a segment that scans as `More`.** If the capture started after the
  SYN, the first segment that looks like the start of a ClientHello becomes
  the base.

`wrapping_add(1)` is `wrapping_sub`'s partner: a SYN sent at 4,294,967,295
makes the next byte 0.

When does tracking stop? As soon as there's an answer: `Done` reports the
name and drops the bytes, and `Not` just drops them. A FIN or RST (the
connection closing or being reset) drops them too, since no more bytes are
coming.

A connection that is tracked but never finishes, such as a SYN that's never
followed by data, would stay forever. So the map has a size limit, and adding
past it removes the oldest entry:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/hellos.rs#L102-L115"><code>src/dissect/hellos.rs</code></a></p>

```rust
    fn insert(&mut self, endpoints: Endpoints, mut pending: Pending) {
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&endpoints) {
            let oldest = self
                .flows
                .iter()
                .min_by_key(|(_, pending)| pending.born)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.flows.remove(&oldest);
            }
        }
        pending.born = self.clock;
        self.flows.insert(endpoints, pending);
    }
```

`clock` counts packets, and each `Pending` remembers the count when it was
added (`born`), so "oldest" needs no real time. `min_by_key` finds the
smallest, as it did for Chapter 25's quietest conversation.

Adding up the limits gives the most memory this can ever take: 256
connections × about 18 KiB each, a little under 5 MiB, whatever traffic
arrives.

## The `Dissector`, and its callers

`Hellos` is private. What the rest of yeyo sees is `Dissector`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/dissect/mod.rs#L45-L66"><code>src/dissect/mod.rs</code></a></p>

```rust
/// Dissects packets in capture order, joining ClientHellos split across segments.
///
/// It holds the start of up to 256 TCP streams that may still become a
/// ClientHello, each at most 18 KiB, so memory stays bounded whatever the traffic.
#[derive(Debug, Default)]
pub struct Dissector {
    hellos: Hellos,
}

impl Dissector {
    /// A dissector that has seen no packets.
    pub fn new() -> Self {
        Dissector::default()
    }

    /// Like [`dissect`], but a ClientHello is reported on the packet that completes it.
    ///
    /// Every packet must be passed, in order, for split hellos to be found.
    pub fn dissect<'a>(&mut self, packet: &Packet<'a>) -> Option<App<'a>> {
        single(packet).or_else(|| self.hellos.segment(packet).map(App::Tls))
    }
}
```

It does what `dissect` does, plus the joining. There are now two ways in, and
the difference is state:

| | `dissect(&packet)` | `Dissector::dissect(&mut self, &packet)` |
|-|--------------------|------------------------------------------|
| Remembers earlier packets | no | yes |
| Split ClientHello | `None` | reported on the packet that completes it |
| Needs every packet, in order | no | yes |

`&mut self` is the visible sign of the difference. A function that takes `&mut
self` can change what it remembers, so calling it twice with the same packet
can give different answers.

"Needs every packet" changes the render loops. In v0.2.1 they parsed a frame,
checked the filter, and only then looked at the payload, if at all. Now the
dissector must see every packet, including ones the filter will hide,
because the first half of a ClientHello may not match `tls.sni`, while the
second half does:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/lines.rs#L74-L104"><code>src/render/lines.rs</code></a></p>

```rust
pub fn print_lines(
    feed: &Feed,
    link_type: LinkType,
    filter: Option<&Filter>,
) -> Result<(), YeyoError> {
    let mut lines = Lines::new(io::stdout().lock());
    let mut dissector = Dissector::new();
    while let Some(frame) = feed.recv() {
        let parsed = super::parse(link_type, &frame);
        // Every packet goes through the dissector, shown or not, so hellos split
        // across segments are joined.
        let app = parsed
            .as_ref()
            .ok()
            .and_then(|packet| dissector.dissect(packet));
        let written = match (parsed, filter) {
            (Ok(packet), Some(filter)) if !filter.matches_app(&packet, app.as_ref()) => continue,
            (Ok(packet), _) => lines.packet(frame.time, frame.len, &packet, app.as_ref()),
            // A packet that couldn't be parsed can't match a filter.
            (Err(_), Some(_)) => continue,
            (Err(e), None) => lines.bad(frame.time, frame.len, &e),
        };
        match written {
            Ok(()) => {}
            // The reader went away (`yeyo | head`); stop quietly.
            Err(e) if e.kind() == ErrorKind::BrokenPipe => break,
            Err(e) => return Err(YeyoError::Output(e.to_string())),
        }
    }
    Ok(())
}
```

The dissector runs first, on every packet that parses, and its result goes
both to the filter and to the line. The filter can't call `dissect` itself
any more, because it would see only the single packet. So it gained a
second entry point that takes the result:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/filter/eval.rs#L17-L36"><code>src/filter/eval.rs</code></a></p>

```rust
impl Filter {
    /// Whether `packet` passes this filter.
    ///
    /// The payload is only dissected, one packet at a time, when the filter uses
    /// an application field (`http`, `dns`, `tls`). A field the packet doesn't
    /// have makes its comparison false.
    pub fn matches(&self, packet: &Packet<'_>) -> bool {
        // Dissecting is the costly part, so it only runs when the filter needs it.
        let app = if self.uses_app { dissect(packet) } else { None };
        self.matches_app(packet, app.as_ref())
    }

    /// Whether `packet` passes, given what was already dissected from it.
    ///
    /// For callers that run a [`Dissector`](crate::dissect::Dissector), so that a
    /// ClientHello joined from several segments is seen.
    pub fn matches_app(&self, packet: &Packet<'_>, app: Option<&App<'_>>) -> bool {
        eval(&self.expr, &Context { packet, app })
    }
}
```

`matches` is still there for callers that check single packets, such as
tests; `matches_app` is what the renderers use. The live view's loop changed
the same way.

Finally, the summary line shows what was found. For DNS:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/src/render/summary.rs#L78-L110"><code>src/render/summary.rs</code></a></p>

```rust
// On a query line the name asked about comes right before `len N`, so
// `awk '{print $(NF-2)}'` picks it out of piped output.
fn dns_text(dns: &Dns) -> String {
    let mut text = String::from(if dns.response {
        "DNS response"
    } else {
        "DNS query"
    });
    for question in &dns.questions {
        text.push_str(&format!(" {} {}", question.kind, question.name));
    }
    if !dns.response {
        return text;
    }
    text.push(':');
    if dns.rcode.0 != 0 {
        text.push_str(&format!(" {}", dns.rcode));
    }
    for answer in &dns.answers {
        // Without questions (mDNS announcements) the answer's own name says what it's for.
        if dns.questions.is_empty() {
            text.push_str(&format!(" {} {}", answer.kind, answer.name));
        }
        match &answer.data {
            Data::Other if !dns.questions.is_empty() => {
                text.push_str(&format!(" {}", answer.kind));
            }
            Data::Other => {}
            data => text.push_str(&format!(" {data}")),
        }
    }
    text
}
```

A query line ends with the name, then `len N`, so the name is always the
third word from the end. That's what makes the one-line answer to this
chapter's question work:

```bash
yeyo -r capture.pcap -Y 'dns.flags.response == 0 || tls.sni' \
  | awk '!seen[$(NF-2)]++ {print $1, $(NF-2)}'
```

`$(NF-2)` is awk for "the field two before the last", and `!seen[x]++` is
true only the first time `x` appears. The result is every host the device
looked up or connected to, once each, with the time it first appeared.

## Tests

The tests build their bytes with helpers in `tests/common`, like the packet
tests in Chapter 14: `dns_query`, `dns_answer` and `client_hello` assemble
messages field by field, so each test can break exactly one field.

For joining, a helper feeds one client segment and reports what came out:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/tests/dissect/hellos.rs#L18-L39"><code>tests/dissect/hellos.rs</code></a></p>

```rust
fn feed(
    dissector: &mut Dissector,
    port: u16,
    flags: u8,
    seq: u32,
    payload: &[u8],
) -> Result<Option<Option<String>>, Box<dyn Error>> {
    let tcp = common::tcp_seq(port, 443, flags, seq, payload);
    let ip = common::ipv4(6, CLIENT, SERVER, &tcp);
    let packet = Packet::parse(LinkType::Raw, &ip)?;
    Ok(match dissector.dissect(&packet) {
        Some(App::Tls(ClientHello { sni })) => Some(sni),
        _ => None,
    })
}

/// A hello whose server name is in its second half, split there into two segments.
fn halves() -> (Vec<u8>, Vec<u8>) {
    let hello = common::client_hello(Some("late.example"), 1600);
    let (first, second) = hello.split_at(1400);
    (first.to_vec(), second.to_vec())
}
```

`halves` builds a ClientHello with 1600 bytes of padding before the server
name and splits it at 1400, like a browser's two segments. A typical test then
plays segments in an awkward order:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.3.0/tests/dissect/hellos.rs#L87-L98"><code>tests/dissect/hellos.rs</code></a></p>

```rust
fn test_hellos_out_of_order_after_syn_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();
    let (first, second) = halves();

    feed(&mut d, 50000, SYN, ISN - 1, &[])?;
    let two = feed(&mut d, 50000, PSH_ACK, ISN + first.len() as u32, &second)?;
    let one = feed(&mut d, 50000, ACK, ISN, &first)?;

    assert_eq!(two, None);
    assert_eq!(one, late());
    Ok(())
}
```

The SYN fixes the base, the second half arrives first and is set aside, and
the first half completes the message. The other tests cover a duplicate, an
overlap, sequence numbers that wrap, a FIN or RST in the middle, more than 16
segments, a segment a megabyte ahead, the 257th connection evicting the
first, and two connections interleaved.

Finally, `proptest` (Chapter 14) feeds all three parsers random bytes and
mutated real messages, and feeds the `Dissector` random pieces of a real
ClientHello at random sequence numbers, ports and flags. None of those tests
check an answer. They check that nothing panics, whatever arrives.

## What to take away

- Encrypted traffic still names its hosts twice in the clear: in the DNS
  lookup before a connection, and in the server name (SNI) of the TLS
  ClientHello that opens it.
- DNS has no signature, so yeyo reads it only on its ports (53, 5353, 5355),
  and only if it parses. Compression pointers must point before everything
  read so far, which makes pointer loops impossible.
- Names are escaped as `\DDD`, so a hostile name can't split a line or
  control the terminal.
- A parser that may see only part of a message needs three answers: done,
  more, or not. Each read checks two limits: the declared end of its
  structure (malformed if passed) and the bytes seen so far (wait if passed).
- A segment's place is its sequence number minus the base, computed with
  `wrapping_sub`; anything more than halfway round the number range is behind.
- Joining needs state across packets, so `Dissector` takes `&mut self`, sees
  every packet in order, and is bounded: 256 connections, 18 KiB and 16
  segments each.

## Try it

1. Decode the name in `03 77 77 77 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00`.
2. A message has a question at offset 12. Its answer's name is
   `03 63 64 6e c0 0c`, starting at offset 29. What name is it?
3. Why does yeyo reject a pointer at offset 14 that points to offset 12, when
   12 is earlier than 14?
4. `ClientHello::parse` is given the first 60 bytes of the 72-byte example.
   What does `scan` return, and why not `Not`?
5. The base is 1000. Segments arrive: seq 1000 (500 bytes), seq 2000 (300
   bytes), seq 1500 (500 bytes). How many bytes are held after each?
6. What is `10u32.wrapping_sub(4_294_967_290)`, and is that segment ahead of
   or behind the base 4,294,967,290?
7. Why must the render loops call the dissector before the filter, even for
   packets the filter will hide?

<details>
<summary>Answers</summary>

1. `www.example.com`: three labels, `www`, `example` and `com`, then the zero
   that ends the name.
2. `cdn.example.com`, assuming the question at 12 is `example.com`. The label
   `cdn` comes first, then the pointer `c0 0c` says the rest of the name is at
   offset 12. Offset 12 is before 29, where this name started, so the pointer
   is allowed.
3. The rule isn't "earlier than the pointer" but "earlier than everything read
   for this name". If this name started at 12, reading from 12 again would
   loop: label, pointer back, label, pointer back.
4. `More`. The cut falls inside the 2-byte length of the server name (offsets
   59 and 60), and every length read so far fits inside its container. Only
   bytes are missing; nothing contradicts itself.
5. 500; still 500, because seq 2000 is offset 1000, past the end, so it's set
   aside; then 1300: the 500 bytes at offset 500 are appended, and the
   set-aside 300 at offset 1000 now fits.
6. 16, so the segment is 16 bytes ahead: the base is 6 below the top, and 16
   bytes on is 10.
7. A ClientHello's first segment may not contain the server name, so it may
   not match `tls.sni`. If the filter ran first and hid it, the dissector
   would never see those bytes, and the second segment couldn't complete the
   message.

</details>

<div class="next">

This is the end of Part IV. Part V, A tiny language, starts with
[Designing a display filter](../language/design.md): the `-Y` filter that uses
`dissect` to match `http.request.method == POST`.

</div>
