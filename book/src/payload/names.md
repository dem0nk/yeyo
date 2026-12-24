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
to, when we can't read what it said?** yeyo answers it with two more
dissectors, and a piece of machinery that puts TCP streams back together:

```text
0.000000 10.0.0.1:40000 > 8.8.8.8:53 UDP DNS query A drive.google.com len 76
0.048211 10.0.0.1:51000 > 142.250.1.1:443 TCP [PA] TLS ClientHello drive.google.com len 1514
```

This chapter is the longest in Part IV, and its second half, on putting TCP
streams back in order, is the hardest code in the book so far. It's also the most
rewarding: it is where yeyo stops looking at one packet at a time. Each
section builds on the one before, and every hard step comes with a worked
example by hand before the code.

## From a payload to a packet

Chapter 15 recognised HTTP from a payload alone, a `&[u8]`, by its first
bytes. That works for HTTP, because an HTTP message announces itself: it starts with
`GET `, `POST ` or `HTTP/1.`. A TLS record announces itself too, as we'll see.

DNS doesn't. A DNS message starts with a 2-byte random ID and then some flags.
Any two bytes could be an ID, so there is no signature to look for. What
identifies DNS is where it travels: port 53 for ordinary DNS, 5353 for mDNS
(multicast DNS, which devices use to find each other on a local network), and
5355 for LLMNR (Link-Local Multicast Name Resolution, the Windows equivalent).

Ports live in the TCP or UDP header, not the payload. So `dissect`, the
module's entry point, takes the whole packet:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/mod.rs#L26-L47"><code>src/dissect/mod.rs</code></a></p>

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
/// since its bytes have no signature. A message that continues in later segments is
/// cut off or `None` here; use [`Dissector`] to join it.
pub fn dissect<'a>(packet: &Packet<'a>) -> Option<App<'a>> {
    single(packet).or_else(|| match packet.transport {
        Some(Transport::Tcp(_)) => ClientHello::parse(packet.payload).map(App::Tls),
        _ => None,
    })
}
```

`App` has one variant per protocol. Unlike `Http<'a>`, which borrows its strings from
the payload, `Dns` and `ClientHello` own theirs. We'll see why when we decode
a DNS name: the text we produce doesn't exist anywhere in the payload, so
there's nothing to borrow, the same reason Chapter 16's `form` returns
`String`s.

`dissect` tries the protocols that fit in one packet first, then a TLS
ClientHello:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/mod.rs#L187-L206"><code>src/dissect/mod.rs</code></a></p>

```rust
/// HTTP and DNS, read from one packet.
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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/dns.rs#L26-L39"><code>src/dissect/dns.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/dns.rs#L63-L82"><code>src/dissect/dns.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/dns.rs#L84-L149"><code>src/dissect/dns.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/dns.rs#L200-L253"><code>src/dissect/dns.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/dissect/dns.rs#L139-L146"><code>tests/dissect/dns.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/mod.rs#L208-L216"><code>src/dissect/mod.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/dns.rs#L171-L198"><code>src/dissect/dns.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/head.rs#L4-L13"><code>src/dissect/head.rs</code></a></p>

```rust
/// What the bytes of a stream so far say about a message at its start.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scan<T> {
    /// The part yeyo reads is all there.
    Done(T),
    /// Such a message so far; the answer is in bytes not yet seen.
    More,
    /// Not such a message, or a malformed one.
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
Chapter 15's `Http::parse` could use `Option` because it answers for the bytes
it's given and nobody asks whether to wait. Here the third answer is the whole
point, so it gets an enum. It's generic, `Scan<T>`, because we'll soon ask the
same question about HTTP and DNS messages too. For a ClientHello, `Done`
carries the parsed message: `Scan<ClientHello>`.

How does the parser know which kind of "ran out" it hit? Every read is given
two limits: where the bytes seen so far end, and where the structure it's
reading ends, as declared by the length around it.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/tls.rs#L208-L241"><code>src/dissect/tls.rs</code></a></p>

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

`Reader` doesn't handle `Done`; it only stops early. `Stop`, a private enum with
the variants `More` and `Not`, is its "why I stopped", and `impl From<Stop> for Scan` (Chapter 4's `From`, used for
errors there) converts one into the other, so `?` can carry a `Stop` out and
`stop.into()` turns it into a `Scan`.

### Peeling the layers

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/tls.rs#L50-L76"><code>src/dissect/tls.rs</code></a></p>

```rust
/// Reads a ClientHello from `stream`, which may be only a prefix of what the client sent.
///
/// It is done once the server name was found, or the whole message has none.
pub(super) fn scan(stream: &[u8]) -> Scan<ClientHello> {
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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/tls.rs#L78-L128"><code>src/dissect/tls.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/tls.rs#L130-L206"><code>src/dissect/tls.rs</code></a></p>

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

## Putting a stream back in order

A message that doesn't fit in one segment arrives in pieces, and the network
doesn't promise to deliver them tidily. A piece can arrive twice. It can arrive
late, after the piece that follows it. A resent piece can overlap bytes we
already hold. ClientHellos aren't the only victims: an HTTP request with a long
cookie is split the same way, and anyone reading a followed conversation in the
live view (chapter 25) wants its text once and in order.

So yeyo solves the general problem. For each direction of each connection, it
turns segments, in whatever order they come, into the stream of bytes the
sender wrote. This sounds like the kind of code that is full of off-by-one
bugs, and it can be. But the whole job rests on one fact, and once that fact is
clear the rest is bookkeeping.

### Every byte has a number

TCP numbers the bytes it sends. Each segment's header carries a **sequence
number**: the number of the first byte of its payload. The second byte is that
number plus 1, the third plus 2, and so on. Chapter 12 read this field into
`TcpHeader::seq`; here we finally use it.

So one number is enough to remember where we are: the number of the next byte
we haven't passed on yet. Call it **`next`**. Every segment is then a matter of
comparing its start with `next`.

Let's work one connection by hand. The stream starts at byte 5000.

| Segment arrives      | Compared with `next`   | What we do                                       | `next` after |
|----------------------|------------------------|--------------------------------------------------|-------------:|
| seq 5000, 1400 bytes | exactly at `next`      | pass on all 1400                                 | 6400         |
| seq 6300, 300 bytes  | 100 before             | the first 100 are old; pass on the last 200      | 6600         |
| seq 7000, 500 bytes  | 400 after: a gap       | hold it back                                     | 6600         |
| seq 6600, 400 bytes  | exactly at `next`      | pass on all 400; the held 500 now fit, so pass them on too | 7500 |

Three cases, and that's the entire algorithm:

- **At or before `next`:** pass on whatever part is new. A pure duplicate adds
  nothing.
- **After `next`:** bytes are missing in between. Hold the segment until they
  arrive.
- **When bytes are passed on,** look at what's held: the gap in front of it may
  have just closed.

### Sequence numbers wrap

There is one catch. A sequence number is a 32-bit unsigned number, a `u32`,
so it runs from 0 to 4,294,967,295. A connection doesn't start at 0. It
starts at a random number, so it can start near the top and go past it. After
4,294,967,295 the next byte is numbered 0.

Suppose `next` is just below the top: 4,294,967,195, which is `u32::MAX - 100`.
The byte 1401 places later is numbered 1300, because the count passed the top
and started again. Now ask how far apart they are, with ordinary subtraction:

```text
1300 − 4,294,967,195
```

The answer is negative, and a `u32` can't hold a negative number. Rust refuses
to guess. In a debug build, which is what `cargo test` uses, the program stops:

```text
attempt to subtract with overflow
```

In a release build the check is switched off, and the result silently wraps
around instead. That gives the two builds different behaviour, which is why
Rust gives us a way to say what we mean.

`wrapping_sub` is that way. `a.wrapping_sub(b)` means "subtract, and if the
result goes below 0, carry on counting down from the top". It never panics, in
either build:

```text
1300.wrapping_sub(4,294,967,195) = 1401
```

1401 is right: counting 1401 bytes on passes the top and lands on 1300.

### Ahead or behind?

Wrapping answers one question and raises another. A segment that starts 100
bytes *before* `next` also gets a huge result:

```text
4900.wrapping_sub(5000) = 4,294,967,196
```

Read forward, that's "4,294,967,196 bytes ahead". Read backward, it's "100
bytes behind". Both are true of a circle of numbers, so which one do we
believe? The shorter way round. TCP can never have more than about 2³⁰ bytes
(1 GiB) in flight on a connection, so a real segment is never as much as half
the circle, 2³¹, away.

There's a neat way to ask for the shorter way round: read the same 32 bits as a
*signed* number, an `i32`. Signed numbers use the top half of the range for
negatives, so everything past halfway comes out negative:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/order.rs#L228-L231"><code>src/dissect/order.rs</code></a></p>

```rust
/// How far `to` is after `from`, negative if before; sequence numbers wrap around.
pub(super) fn distance(from: u32, to: u32) -> i32 {
    to.wrapping_sub(from) as i32
}
```

`as i32` keeps the bits and changes how they're read. `distance(5000, 4900)` is
−100, and `distance(4_294_967_195, 1300)` is 1401. From here on, "is this
segment ahead of `next`?" is written `distance(self.next, segment.seq) > 0`, and
nothing else in the file has to think about wrapping. Comparing two sequence
numbers with `<` would be a bug, so the code never does.

### The code

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/order.rs#L20-L45"><code>src/dissect/order.rs</code></a></p>

```rust
/// One segment: its data may hold fewer bytes than its length on the wire.
#[derive(Debug, Clone, Copy)]
pub(super) struct Segment<'a> {
    pub(super) seq: u32,
    pub(super) len: u32,
    pub(super) bytes: &'a [u8],
}

#[derive(Debug)]
struct Held {
    seq: u32,
    len: u32,
    bytes: Vec<u8>,
}

/// Puts one direction's segments in sequence order, dropping repeated bytes.
#[derive(Debug)]
pub(super) struct Order {
    /// Sequence number of the next byte to deliver.
    next: u32,
    /// The latest range skipped as missing; data that shows up for it is still delivered.
    hole: Option<(u32, u32)>,
    /// Segments ahead of `next`, nearest first.
    held: VecDeque<Held>,
    held_bytes: usize,
}
```

`Order` is one direction of one connection. `held` is a `VecDeque`, a queue
that can remove from the front cheaply, kept sorted so the segment nearest to
`next` is always first. A `Segment` has a `len` as well as its `bytes`, because
the capture may have kept only the start of it (`missing()`, chapter 12): the
lost bytes still have numbers.

Here are the three cases in Rust. A `Run` is what comes out: either `Data`, the
next bytes, or `Gap(n)`, meaning `n` bytes are missing here.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/order.rs#L79-L193"><code>src/dissect/order.rs</code></a></p>

```rust
    /// Adds a segment, appending whatever can now be delivered to `out`.
    pub(super) fn add<'a>(&mut self, segment: Segment<'a>, out: &mut Vec<Run<'a>>) {
        if segment.len == 0 {
            return;
        }
        if distance(self.next, segment.seq) > 0 {
            self.hold(segment);
            if self.held_bytes > MAX_HELD_BYTES || self.held.len() > MAX_HELD_SEGMENTS {
                self.flush(out);
            }
            return;
        }
        if distance(self.next, segment.seq.wrapping_add(segment.len)) > 0 {
            let bytes = Cow::Borrowed(segment.bytes);
            self.deliver(segment.seq, segment.len, bytes, out);
            self.release(out);
        } else {
            self.late(segment, out);
        }
    }

    fn release<'a>(&mut self, out: &mut Vec<Run<'a>>) {
        while let Some(held) = self
            .held
            .pop_front_if(|held| distance(self.next, held.seq) <= 0)
        {
            self.held_bytes -= held.bytes.len();
            if distance(self.next, held.seq.wrapping_add(held.len)) > 0 {
                self.deliver(held.seq, held.len, Cow::Owned(held.bytes), out);
            }
        }
    }

    /// Delivers the part of a segment from `next` on; it starts at or before `next`.
    fn deliver<'a>(&mut self, seq: u32, len: u32, bytes: Cow<'a, [u8]>, out: &mut Vec<Run<'a>>) {
        let skip = self.next.wrapping_sub(seq);
        let fresh = slice(bytes, skip as usize);
        let missing = (len - skip).saturating_sub(u32::try_from(fresh.len()).unwrap_or(u32::MAX));
        let end = seq.wrapping_add(len);
        if !fresh.is_empty() {
            out.push(Run::Data {
                seq: self.next,
                bytes: fresh,
            });
        }
        // The capture kept only the start of this segment.
        if missing > 0 {
            self.hole = Some((end.wrapping_sub(missing), end));
            out.push(Run::Gap(missing));
        }
        self.next = end;
    }
```

Some syntax is new here:

- **`Cow`** (chapter 16) lets one type hold either kind of bytes. A segment
  that arrives in order is passed on as a borrow of the packet, with no copy. A
  held one had to be copied, so it's passed on owned.
- **`pop_front_if(…)`** removes the first element only if the closure says yes,
  and returns it. In a `while let`, it means "take held segments for as long as
  they fit".
- **`skip as usize`** converts to the type Rust uses for lengths and indexes.
  On a 64-bit machine, which all six yeyo builds are, a `usize` holds every
  `u32`, so nothing is lost.

### What to notice

**`add` is the table.** A segment after `next` is held. One that reaches past
`next` is delivered, and `release` then checks what was waiting. One that ends
at or before `next` is old, and goes to `late`, which we'll come to.

**`deliver` can't underflow.** `self.next.wrapping_sub(seq)` is how many of the
segment's bytes are old, and `len - skip` is an ordinary subtraction that would
panic if `skip` were larger. It never is: both callers check first that the
segment ends after `next`.

Run the table through it. Segment 7000 is 400 ahead, so it's held. When 6600
arrives, `deliver` passes on its 400 bytes and sets `next` to 7000. `release`
finds the held segment at distance 0 and passes it on: `next` is 7500.

**What breaks if we change it.** Replace `to.wrapping_sub(from)` with
`to - from` and most connections still work. The test
`test_hello_sequence_wraps_ok`, which starts just below the top, then fails:

```text
thread 'streams::test_hello_sequence_wraps_ok' panicked at src/dissect/order.rs:230:5:
attempt to subtract with overflow
```

A release build would pass, because the result wraps the same way there. Only
the debug check tells us the code relied on wrapping without saying so.

### When to stop waiting

A held segment waits for the bytes before it. Usually they come. But a capture
can miss a packet that the receiver got, on a busy machine for instance, and
then the sender has no reason to send it again. Waiting forever would freeze
the stream at that point.

The receiver tells us. Every packet it sends back carries an **acknowledgment
number**, meaning "I have everything before this byte". If it has the bytes and
we don't, they aren't coming, and the honest thing is to say so and move on:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/order.rs#L107-L199"><code>src/dissect/order.rs</code></a></p>

```rust
    /// Notes that the receiver has everything before `ack`: what's missing from the
    /// capture up to there won't be sent again.
    pub(super) fn acked<'a>(&mut self, ack: u32, out: &mut Vec<Run<'a>>) {
        if self.is_far(ack) {
            return;
        }
        while distance(self.next, ack) > 0 {
            match self.held.front() {
                Some(first) if distance(first.seq, ack) >= 0 => {
                    self.skip_to(first.seq, out);
                    self.release(out);
                }
                Some(_) => return,
                None => {
                    // A lone extra byte is the FIN of a segment that was delivered late.
                    if distance(self.next, ack) == 1 {
                        self.hole = Some((self.next, ack));
                        self.next = ack;
                    } else {
                        self.skip_to(ack, out);
                    }
                }
            }
        }
    }

    fn skip_to<'a>(&mut self, seq: u32, out: &mut Vec<Run<'a>>) {
        self.hole = Some((self.next, seq));
        out.push(Run::Gap(seq.wrapping_sub(self.next)));
        self.next = seq;
    }
```

Suppose we passed on bytes 100 and 101, and hold a segment at 110. An
acknowledgment of 102 says nothing new. An acknowledgment of 112 says bytes 102
to 109 arrived there and not here, so `skip_to` reports `Gap(8)`, and the held
segment follows. In the live view the reader sees `[8 bytes missing]` at the
right place, not two halves joined as if nothing were wrong.

yeyo also stops waiting when the connection is reset, when the capture ends,
and when one direction holds more than 256 KiB or 1024 segments. That last rule
is the one from every parser in Part III, applied to memory: when input decides
how much we keep, there must be a ceiling.

**Late after all.** Sometimes the missing bytes do turn up after we gave up on
them, because the network card delivered packets slightly out of order.
Dropping them would lose text we have. So `hole` remembers the latest range that
was skipped, and `late` passes on old data that falls inside it. The text is
then out of place, but it's there. The details are in
[`order.rs`](https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/order.rs),
and nothing later depends on them.

## Finding messages in the stream

Now that bytes come out in order, finding a split message is easy to state:
look at the bytes where a segment starts. If they begin a message, keep adding
what follows until it's complete.

"Complete" needs care. An HTTP response can carry a gigabyte of video, and we
don't want to hold that. What yeyo reads is the start line and the headers, so
an HTTP message is `Done` at its empty line. A ClientHello is `Done` as soon as
the server name is found, and a DNS message when all of it is there. Each
protocol has a `scan` function that answers with the three-way `Scan` from
earlier, and `Kind` picks the right one along with its limits:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/head.rs#L22-L54"><code>src/dissect/head.rs</code></a></p>

```rust
impl Kind {
    // Bounds how much of a stream that never completes a message is kept.
    fn max_len(self) -> usize {
        match self {
            // More than servers accept: nginx stops at 32 KiB, Apache lower.
            Kind::Http => 64 * 1024,
            // The largest hello plus room for its record headers.
            Kind::Tls => tls::MAX_HELLO_LEN + 2 * 1024,
            Kind::Dns => dns::MAX_TCP_LEN,
        }
    }

    // The message is scanned again for each segment, so tiny ones are limited too.
    fn max_segments(self) -> u16 {
        match self {
            Kind::Http | Kind::Dns => 256,
            // A hello takes two or three segments; many more means it isn't one.
            Kind::Tls => 16,
        }
    }

    fn scan(self, bytes: &[u8]) -> Scan<()> {
        match self {
            Kind::Http => http::scan(bytes),
            Kind::Dns => dns::scan_tcp(bytes),
            Kind::Tls => match tls::scan(bytes) {
                Scan::Done(_) => Scan::Done(()),
                Scan::More => Scan::More,
                Scan::Not => Scan::Not,
            },
        }
    }
}
```

A message that is still `More` is kept as a `Partial`: its kind, the bytes so
far, and the sequence number it continues at. This is what happens where a
segment starts and nothing is pending:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/head.rs#L145-L174"><code>src/dissect/head.rs</code></a></p>

```rust
    fn begin(&mut self, seq: u32, bytes: &[u8], whole: bool) -> Option<Message> {
        let kinds: &[Kind] = if self.is_dns {
            &[Kind::Http, Kind::Dns, Kind::Tls]
        } else {
            &[Kind::Http, Kind::Tls]
        };
        for &kind in kinds {
            match kind.scan(bytes) {
                Scan::Done(()) if whole => return Some(Message::Payload),
                Scan::Done(()) => {
                    return Some(Message::Joined {
                        bytes: bytes.into(),
                        earlier: 0,
                    });
                }
                Scan::More => {
                    self.partial = Some(Partial {
                        kind,
                        bytes: bytes.to_vec(),
                        next: seq.wrapping_add(bytes.len() as u32),
                        segments: 1,
                        earlier: 0,
                    });
                    return None;
                }
                Scan::Not => {}
            }
        }
        None
    }
```

- **`for &kind in kinds`** tries each protocol in turn. DNS is only in the list
  on DNS ports, for the reason at the start of this chapter: its bytes have no
  signature.
- **`Message::Payload`** is the common case, a message that fits in the packet
  being read. It's returned as a note, "it's in the payload", with no bytes
  copied. `Message::Joined` carries its own bytes.
- **`Scan::Not`** moves on to the next protocol, and after the last one the
  answer is `None`: this segment is the middle of something, or a protocol yeyo
  doesn't know.

`Head::data` handles the segments after that. It appends the new bytes and
scans again, and each answer has a consequence: `Done` hands over the message,
`More` keeps waiting up to the limits, and `Not` means the start was a false
one, so this segment is tried as a start itself.

If the stream ends or has a gap while an HTTP message is pending, `give_up`
reports it with the headers that did arrive. A request with half its headers
still says what was asked for. Half a ClientHello without a server name says
nothing, so it's dropped.

## Many connections at once

`Order` and `Head` handle one direction of one connection. A capture holds
hundreds, interleaved, so `Streams` keeps one `Flow` per direction in a
`HashMap`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/streams.rs#L9-L31"><code>src/dissect/streams.rs</code></a></p>

```rust
// Each connection has two directions. Bounds memory when a scan opens thousands.
const MAX_FLOWS: usize = 1024;
// Held segments and unfinished messages of all directions together.
const MAX_BUFFERED: usize = 16 * 1024 * 1024;

/// Reassembles TCP streams, one [`Flow`] per direction.
#[derive(Debug, Default)]
pub(super) struct Streams {
    flows: HashMap<Endpoints, Flow>,
    buffered: usize,
    clock: u64,
}

#[derive(Debug)]
struct Flow {
    order: Order,
    head: Head,
    /// Start given by the last SYN, to tell a repeated SYN from a new connection.
    syn: Option<u32>,
    /// A message completed while the other side was sending, for this side's next packet.
    ready: Option<Message>,
    last_active: u64,
}
```

The key is *directional*: `10.0.0.1:51000 > 10.0.0.2:443` and its reverse are
different keys, because each side numbers its own bytes. (Chapter 25's
conversations sort the endpoints to make both directions one key. Here we want
the opposite.)

Each packet touches both directions, and the order matters:

1. **Its acknowledgment is about the other side's bytes,** so it goes to the
   *reversed* flow first. That can close a gap there and complete a message.
   The packet in hand isn't from that side, though, so the message is kept in
   `ready` and reported on that side's next packet.
2. **Its payload belongs to its own flow:** `Order` puts it in place, and `Head`
   looks for messages in whatever comes out.

When does a flow start? Two ways.

- **On a SYN,** the first packet of a connection, which carries the starting
  sequence number. The first data byte is that number plus 1, because the SYN
  itself uses one. Knowing it before any data arrives means even a second
  segment that overtakes the first can be placed.
- **On the first segment with data,** if the capture started after the SYN.
  `next` is then wherever that segment starts.

A connection's ports can also be used again later by a new one. A SYN with a
different number, or a jump of more than 64 MiB in the sequence numbers, says
that has happened, and the flow starts over.

A SYN that's never followed by data would stay in the map forever, and a port
scan sends thousands. So the map holds at most 1024 flows, and adding one more
removes the one that has been quiet longest. All flows together may hold back
at most 16 MiB. `with` in `streams.rs` keeps that count: it subtracts a flow's
bytes before changing it and adds them again after, so no code path can forget.

## The `Dissector`, and its callers

All of that is private. What the rest of yeyo sees is `Dissector`, and what it
returns for each packet:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/dissect/mod.rs#L49-L106"><code>src/dissect/mod.rs</code></a></p>

```rust
/// Dissects packets in capture order, reassembling TCP streams.
///
/// Memory stays bounded whatever the traffic: at most 1024 stream directions are
/// tracked, holding back at most 16 MiB between them. Past that, a gap in a stream
/// is given up on early and marked.
#[derive(Debug, Default)]
pub struct Dissector {
    streams: Streams,
}

/// What one packet added: a message it completed, and stream bytes it released.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dissected<'a> {
    /// The message, if this packet completed one; see [`Message::app`].
    pub message: Message,
    /// UDP payload, or TCP stream bytes in sequence order.
    ///
    /// Repeated bytes are left out and early ones held back until the bytes before
    /// them arrive. Mostly from the packet's sender, but an acknowledgment can show
    /// that the other side's missing bytes won't come, which releases what waited
    /// behind them.
    pub chunks: Vec<Chunk<'a>>,
}

/// Consecutive bytes of one sender's stream, or a gap in them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk<'a> {
    /// Protocol and addresses, with the sender as the source.
    pub sender: Endpoints,
    /// The bytes or gap.
    pub piece: Piece<'a>,
}

/// Stream bytes, or how many are missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece<'a> {
    /// The next bytes of the stream.
    Data(Cow<'a, [u8]>),
    /// This many bytes were sent but not captured.
    Gap(u32),
}

/// Where the bytes of a packet's application message are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Message {
    /// The packet didn't complete a message.
    #[default]
    None,
    /// The packet's own payload.
    Payload,
    /// Joined from several segments.
    Joined {
        /// The message from its start.
        bytes: Box<[u8]>,
        /// How many of the bytes came with earlier packets.
        earlier: usize,
    },
}
```

`Dissected` answers two questions at once. **`message`** is for the filter and
the summary: did this packet complete a message? **`chunks`** is for the
followed stream: which bytes can be shown now? They're separate because they
come at different times. A segment in the middle of a download completes no
message, but its bytes belong in the stream.

Each chunk names its own `sender`. Usually that's the packet's, but an
acknowledgment can release the other side's bytes.

`message.app(&packet)` turns the note into an `App`, parsing the packet's
payload or the joined bytes. It borrows from one or the other, which is why it's
a method called later and not a field: a struct can't hold bytes and also
borrow from them.

There are now two ways in, and the difference is state:

| | `dissect(&packet)` | `Dissector::dissect(&mut self, &packet)` |
|-|--------------------|------------------------------------------|
| Remembers earlier packets | no | yes |
| Split message | cut off, or `None` | reported on the packet that completes it |
| Needs every packet, in order | no | yes |

`&mut self` is the visible sign of the difference. A function that takes `&mut
self` can change what it remembers, so calling it twice with the same packet
can give different answers.

"Needs every packet" shapes the render loops. Without a dissector, a loop could
parse a frame, check the filter, and only then look at the payload, if at all.
With one, the dissector must see every packet, including ones the filter will
hide, because the first half of a ClientHello may not match `tls.sni`, while the
second half does. This is the middle of the loop that prints plain lines:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/lines.rs#L106-L128"><code>src/render/lines.rs</code></a></p>

```rust
        let written = match super::parse(link_type, &frame) {
            Ok(packet) => {
                // Every packet goes through the dissector, shown or not, so messages
                // split across segments are joined.
                let message = dissector.dissect(&packet).message;
                let app = message.app(&packet);
                if filter.is_some_and(|filter| !filter.matches_app(&packet, app.as_ref())) {
                    continue;
                }
                match &mut writer {
                    Writer::Text(lines) => {
                        lines.packet(frame.time, frame.len, &packet, app.as_ref())
                    }
                    Writer::Json(json) => json.packet(&meta, &packet, app.as_ref()),
                }
            }
            // A packet that couldn't be parsed can't match a filter.
            Err(_) if filter.is_some() => continue,
            Err(e) => match &mut writer {
                Writer::Text(lines) => lines.bad(frame.time, frame.len, &e),
                Writer::Json(json) => json.bad(&meta, &e),
            },
        };
```

The dissector runs first, on every packet that parses, and its result goes
both to the filter and to the line. The filter can't call `dissect` itself
any more, because it would see only the single packet. So it has a second
entry point that takes the result:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/eval.rs#L18-L37"><code>src/filter/eval.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/summary.rs#L82-L114"><code>src/render/summary.rs</code></a></p>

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/dissect/streams.rs#L18-L40"><code>tests/dissect/streams.rs</code></a></p>

```rust
/// Feeds one client-to-server segment; returns the server name if a hello completed.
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
    Ok(match dissector.dissect(&packet).message.app(&packet) {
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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/dissect/streams.rs#L88-L99"><code>tests/dissect/streams.rs</code></a></p>

```rust
fn test_hello_out_of_order_after_syn_ok() -> Result<(), Box<dyn Error>> {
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

The SYN fixes where the stream starts, the second half arrives first and is held
back, and the first half completes the message.

The stream itself is tested with a few letters, so a wrong order is easy to see.
`text` writes a gap as `<n>`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/dissect/streams.rs#L346-L363"><code>tests/dissect/streams.rs</code></a></p>

```rust
fn test_stream_reorders_and_drops_repeats_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let got = feed_all(
        &mut d,
        &[
            client(100, b"ab"),
            client(104, b"ef"),
            client(104, b"ef"),
            client(102, b"cd"),
            client(100, b"abcdefgh"),
            client(102, b"cd"),
        ],
    )?;

    assert_eq!(got, "abcdefgh");
    Ok(())
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/dissect/streams.rs#L366-L377"><code>tests/dissect/streams.rs</code></a></p>

```rust
fn test_stream_gap_marked_once_receiver_acknowledges_ok() -> Result<(), Box<dyn Error>> {
    let mut d = Dissector::new();

    let held = feed_all(&mut d, &[client(100, b"ab"), client(110, b"kl")])?;
    let early = feed_all(&mut d, &[server_ack(102)])?;
    let released = feed_all(&mut d, &[server_ack(112)])?;

    assert_eq!(held, "ab");
    assert_eq!(early, "");
    assert_eq!(released, "<8>kl");
    Ok(())
}
```

The second test is the example from "When to stop waiting", number for number.

Finally, `proptest` (Chapter 14) does two jobs here. It feeds the three parsers
and the `Dissector` random bytes, mutated messages and random packets, and
checks only that nothing panics. And it checks a real answer: it cuts random
bytes into overlapping pieces, shuffles them, starts at a random sequence
number, and expects the original bytes back, exactly once and in order. That
one property covers more orderings than anyone would write by hand.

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
- Every TCP byte has a number, so a stream can be put back in order by
  remembering one: the next byte wanted. Earlier bytes are repeats, later ones
  are held.
- Sequence numbers wrap, so they're compared by signed distance, never with
  `<`.
- When the receiver acknowledges bytes the capture never saw, they won't come.
  yeyo marks the gap and moves on.
- Reassembly needs state across packets, so `Dissector` takes `&mut self`, sees
  every packet in order, and is bounded: 1024 directions, 256 KiB held for
  each, 16 MiB for all of them.

## Try it

1. Decode the name in `03 77 77 77 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00`.
2. A message has a question at offset 12. Its answer's name is
   `03 63 64 6e c0 0c`, starting at offset 29. What name is it?
3. Why does yeyo reject a pointer at offset 14 that points to offset 12, when
   12 is earlier than 14?
4. `ClientHello::parse` is given the first 60 bytes of the 72-byte example.
   What does `scan` return, and why not `Not`?
5. `next` is 1000. Segments arrive: seq 1000 (500 bytes), seq 2000 (300
   bytes), seq 1500 (500 bytes). What is `next` after each?
6. What is `distance(4_294_967_290, 10)`? Is a segment at 10 ahead of or
   behind `next` = 4,294,967,290?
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
5. 1500; still 1500, because seq 2000 is 500 bytes ahead, so it's held; then
   2300: the segment at 1500 takes `next` to 2000, and the held one now fits.
6. 16, so it's 16 bytes ahead: `next` is 6 below the top, and 16 bytes on is
   10.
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
