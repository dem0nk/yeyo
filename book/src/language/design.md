# Designing a display filter

A capture filter (chapter 6) decides which frames reach yeyo, and it can only
test bytes at fixed offsets. A **display filter** decides which of the parsed
packets the user sees, and it can test anything yeyo understands: addresses in
either IP version, ports after IPv6 extension headers, the method of an HTTP
request. It's given with `-Y`:

```bash
sudo yeyo -Y 'ip.addr == 10.0.0.0/8 && tcp.port == 443'
yeyo -r capture.pcap -Y 'http.request.method == POST'
```

This is a small programming language, and yeyo has to implement it: read the
text, check it, and run it against every packet.

"Implement a language" sounds like a semester of compiler theory. It isn't,
for a language this size. The whole of `filter/` is about 900 lines, built
from three ideas you already have: enums, `match`, and functions that call
themselves. This part of the book does it in three chapters, one per stage.
This chapter defines the language and the types that represent a filter in
memory.

## What the language looks like

The syntax follows Wireshark's display filters, so people who know Wireshark
can use yeyo without learning anything new.

```text
tcp                                     the packet is TCP
tcp.port == 443                         either port is 443
ip.src == 10.0.0.0/8                    the source is in that network
http.request.method == POST             an HTTP request using POST
http.request.uri contains login         a request whose path or query has "login" in it
!arp                                    anything except ARP
udp && udp.dstport == 53                DNS queries
(tcp.port == 80 || tcp.port == 443) && ip.dst == 93.184.215.14
```

A filter is made of:

| Part              | Written                                       | Example                          |
|-------------------|-----------------------------------------------|----------------------------------|
| **field**         | a dotted name                                 | `ip.src`, `tcp.port`             |
| **comparison**    | field, operator, value                        | `tcp.port == 443`                |
| **presence test** | a field on its own                            | `tcp`, `http.host`               |
| **logic**         | `&&` / `and`, `\|\|` / `or`, `!` / `not`      | `!arp && ip`                     |
| **grouping**      | parentheses                                   | `(a \|\| b) && c`                |

The operators are `==`, `!=`, `>`, `<`, `>=`, `<=` and the word `contains`.
The values have types, decided by the field:

| Type     | Fields                                                     | Values                              | Operators           |
|----------|------------------------------------------------------------|-------------------------------------|---------------------|
| address  | `ip.src`, `ip.dst`, `ip.addr`, `dns.a`, `dns.aaaa`         | an IPv4 or IPv6 address, or a network such as `10.0.0.0/8` | `==` `!=` |
| port     | `tcp.port`, `tcp.srcport`, `tcp.dstport`, and the same for `udp` | 0 to 65535                     | the six symbols     |
| protocol | `ip.proto`                                                 | 0 to 255, or `tcp`, `udp`, `icmp`, `icmpv6` | the six symbols |
| byte     | `icmp.type`, `icmpv6.type`, `dns.flags.response`           | 0 to 255                            | the six symbols     |
| flag     | `tcp.flags.syn`, `.ack`, `.fin`, `.reset`, `.push`                      | 0 or 1                | the six symbols     |
| number   | `frame.len`, `http.response.code`                          | 0 to 4294967295                     | the six symbols     |
| text     | `http.request.method`, `http.request.uri`, `http.host`, `dns.qry.name`, `tls.sni` | a word, or a `"quoted string"` | `==` `!=` `contains` |
| presence | `ip`, `tcp`, `udp`, `arp`, `icmp`, `icmpv6`, `http`, `dns`, `tls` | none: used alone             | none                |

The network notation `10.0.0.0/8` is **CIDR (Classless Inter-Domain
Routing)** notation: an address, a slash, and a **prefix length**, the number
of leading bits that identify the network. `10.0.0.0/8` is every address whose
first 8 bits match `10`: `10.0.0.0` to `10.255.255.255`. A plain address is a
network with a full-length prefix, `/32` for IPv4 and `/128` for IPv6.

### Two rules about missing and two-sided fields

Two rules decide what a filter means in cases that aren't obvious. They're
yeyo's own choices; Wireshark's handling of `!=` has changed between versions,
so its behaviour isn't a fixed reference here.

**A field the packet doesn't have never matches.** `tcp.port == 80` is false
for a UDP packet, and so is `tcp.port != 80`. That surprises people at first,
but the alternative is worse: `tcp.port != 80` would then match every ARP,
ICMP and UDP packet, which is almost never what was meant. To match packets
*without* the field, write `!(tcp.port == 80)`.

**Two-sided fields mean "either side".** `ip.addr` stands for both the source
and destination address, and `tcp.port` for both ports. `ip.addr == X`
matches when either address is `X`. `ip.addr != X` matches when *neither* is:
the opposite of `==`, which is what users expect from `!=`.

## How a language is implemented

Programs that read a language, from compilers to this filter, are usually
built as a pipeline of three stages:

```text
 "tcp.port == 443 && !arp"
            │
            ▼
 ┌─────────────────────┐   characters → tokens
 │ lexer   (chapter 19)│   [word "tcp.port"] [==] [word "443"] [&&] [!] [word "arp"]
 └──────────┬──────────┘
            ▼
 ┌─────────────────────┐   tokens → tree, checked
 │ parser  (chapter 20)│          And
 └──────────┬──────────┘         /   \
            │       Cmp(TcpPort, Eq, Num(443))   Not
            │                                     │
            │                                Has(Arp)
            ▼
 ┌─────────────────────┐   tree + packet → true / false
 │ evaluator (ch. 20)  │
 └─────────────────────┘
```

- The **lexer** groups characters into **tokens**: the words, operators and
  punctuation of the language. It knows that `==` is one operator and that
  `tcp.port` is one word, but nothing about what they mean together.
- The **parser** checks that the tokens form a valid filter and builds a
  **tree** that represents its structure. It knows grammar: which operators
  bind more tightly, what a comparison looks like, which values each field
  accepts.
- The **evaluator** walks the tree for one packet and returns `true` or
  `false`.

The first two run **once** per filter. Only the evaluator runs for every
packet. All the work of understanding the text, and every error message,
happens before the filter sees a packet. Chapter 4 showed the consequence in
`main`: a typo in `-Y` is reported immediately, without root, before any
capture is opened. The live view benefits too. Pressing `/` there edits the
filter while packets arrive (chapter 23), and a typo leaves the old filter
running, because no new one was ever built.

## The types

The tree the parser builds is defined in `filter/mod.rs`. It's public, so the
tests can compare a parsed filter with an expected tree.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/mod.rs#L1-L37"><code>src/filter/mod.rs</code></a></p>

```rust
//! The `-Y` display-filter language: lexing, parsing and matching.
//!
//! [`Filter::parse`] turns an expression like
//! `ip.addr == 10.0.0.0/8 && tcp.port == 443` into an [`Expr`] tree, and
//! [`Filter::matches`] tests it against a [`Packet`](crate::packet::Packet).

mod eval;
mod lexer;
mod parser;

pub use lexer::MAX_LEN;

use crate::error::YeyoError;
use std::net::IpAddr;

/// A parsed `-Y` display filter, ready to match packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    text: String,
    expr: Expr,
    uses_app: bool,
}

/// A display-filter expression tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// The packet has this field or protocol, e.g. `tcp`.
    Has(Field),
    /// A field compared with a value, e.g. `tcp.port == 80`.
    Cmp(Field, Op, Value),
    /// Negation: `!expr`.
    Not(Box<Expr>),
    /// Both sides match: `a && b`.
    And(Box<Expr>, Box<Expr>),
    /// Either side matches: `a || b`.
    Or(Box<Expr>, Box<Expr>),
}
```

The three stages are private modules. Only the finished `Filter` and the tree
types are public, so code outside can parse and match filters but can't reach
into a half-finished stage. The one extra is `MAX_LEN`, the longest filter
accepted: the live view's filter prompt stops taking characters there.

### `Expr`: a recursive enum

`Expr` describes the tree. Its variants are the five kinds of node:

| Variant               | Node                                  | Written as          |
|-----------------------|---------------------------------------|---------------------|
| `Has(Field)`          | leaf: presence test                   | `tcp`               |
| `Cmp(Field, Op, Value)` | leaf: comparison                    | `tcp.port == 80`    |
| `Not(Box<Expr>)`      | one child                             | `!x`                |
| `And(Box<Expr>, Box<Expr>)` | two children                    | `a && b`            |
| `Or(Box<Expr>, Box<Expr>)`  | two children                    | `a \|\| b`          |

Take `!arp`. It's a `Not` holding a `Has(Arp)`. And `!!arp` is a `Not`
holding a `Not` holding a `Has(Arp)`. So `Not`, `And` and `Or` contain other
`Expr`s: the type is **recursive**. That needs a **`Box`**. Rust must know the size of every type at compile time. An
`Expr` that contained an `Expr` directly would contain one that contains
another, without end, so its size would be infinite. A `Box<Expr>` is a
pointer to an `Expr` stored on the heap; a pointer has a fixed size, so the
enum does too.

```text
 Expr::And( Box ─┐, Box ─┐ )            each Box is a pointer;
                 │       │              the nodes it points to
                 ▼       ▼              live on the heap
     Expr::Cmp(…)       Expr::Not( Box ─┐ )
                                        ▼
                                  Expr::Has(Arp)
```

The structure of a filter lives in this tree, not in the text: there are no
parentheses in it. `(a || b) && c` and `a || b && c` produce different trees,
and once built, the tree says unambiguously which operation applies to what.

### `Filter`

`Filter` wraps the tree with two more things:

- **`text`**, the filter exactly as typed. The live view shows it in its
  filter bar, and error messages repeat it.
- **`uses_app`**, computed once at parse time: whether any node mentions an
  application field, one of `http`, `dns` or `tls`. Dissecting the payload
  is the most expensive part of evaluating a filter, and chapter 21 shows how
  this flag skips it for filters that don't need it.

The fields are private, so a `Filter` can only be made by parsing. Every
`Filter` that exists has passed the parser's checks, and its `uses_app`
always agrees with its tree. This is often summarised as "parse, don't
validate": turn unchecked input into a type that can only hold checked
values, once, at the edge of the program.

### `Field`, `Op`, `Value` and `Net`

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/mod.rs#L39-L153"><code>src/filter/mod.rs</code></a> (the remaining <code>Field</code> variants left out)</p>

```rust
/// A field a filter can test, named as in the filter text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// `frame.len`: length of the whole frame on the wire.
    FrameLen,
    /// `ip`: an IPv4 or IPv6 packet.
    Ip,
    /// `ip.src`: source address.
    IpSrc,
    /// `ip.dst`: destination address.
    IpDst,
    /// `ip.addr`: source or destination address.
    IpAddr,
    /// `ip.proto`: protocol after the IP header, e.g. 6 for TCP.
    IpProto,
    /// `tcp`: a TCP segment.
    Tcp,
    /// `tcp.port`: source or destination port.
    TcpPort,
    // ...
}

/// A comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `==`; on two-sided fields, either side equals the value.
    Eq,
    /// `!=`; on two-sided fields, neither side equals the value.
    Ne,
    /// `>`
    Gt,
    /// `<`
    Lt,
    /// `>=`
    Ge,
    /// `<=`
    Le,
    /// `contains`: the text has the value somewhere in it.
    Contains,
}

/// The right-hand side of a comparison, already checked against the field's type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An address or CIDR network.
    Net(Net),
    /// A port, length, flag or other number.
    Num(u32),
    /// An HTTP method or URI, host name, DNS name or server name.
    Text(String),
}

/// An IP network: an address and a prefix length, e.g. `10.0.0.0/8`.
///
/// A single address has a full-length prefix (`/32` or `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}
```

**`Field`** has one variant for each field, 36 in all. The text
`"tcp.port"` exists only in the filter string and in the parser's lookup
table; everywhere after the parser, it's `Field::TcpPort`, and the evaluator
`match`es on it. A misspelt field is a compile error, not a filter that
silently never matches.

**`Value`** holds the right-hand side, **already converted** to the type the
field needs. `"443"` became `Num(443)`, and `"10.0.0.0/8"` became a `Net`,
during parsing. The evaluator never parses text, and so can never fail: every
`Value` it sees is valid for its field. The doc comment says it: "already
checked against the field's type".

A port, a flag, a status code and a frame length all fit in a `u32`, so one
`Num` variant serves every numeric field; the parser enforces each one's own
range (0 to 65535 for a port, 0 or 1 for a flag).

**`Net`** has private fields and a checked constructor:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/mod.rs#L245-L274"><code>src/filter/mod.rs</code></a></p>

```rust
impl Net {
    /// Builds a network, or `None` if `prefix` is longer than the address (32 or 128 bits).
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Net> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        (prefix <= max).then_some(Net { addr, prefix })
    }

    /// Whether `ip` is in this network; IPv4 and IPv6 never match each other.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    // Shifting by the full width overflows; a /0 prefix matches everything.
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}
```

**`(prefix <= max).then_some(…)`**: `bool::then_some(x)` gives `Some(x)` for
`true` and `None` for `false`. A `/33` IPv4 network can't be built, so every
`Net` that exists has a valid prefix, and `contains` can rely on it.

### How `contains` works

In plain words: an address is in `10.0.0.0/8` if its first 8 bits are the
same as `10.0.0.0`'s. The code just says that with numbers. An IPv4 address
is 32 bits, so it can be treated as a `u32`:
`u32::from(Ipv4Addr)` gives that number. A prefix of length `p` corresponds to
a **mask** with the top `p` bits set. Two addresses are in the same network
when they agree on those bits, that is, when they're equal after ANDing both
with the mask.

```text
 network 10.0.0.0/8     prefix 8
 mask = u32::MAX << (32 − 8)  =  11111111 00000000 00000000 00000000

 10.0.0.0      00001010 00000000 00000000 00000000   & mask = 00001010 0… 0
 10.20.30.40   00001010 00010100 00011110 00101000   & mask = 00001010 0… 0   equal ✓
 11.0.0.1      00001011 00000000 00000000 00000001   & mask = 00001011 0… 0   differ ✗
```

`u32::MAX` is all 32 bits set; shifting it left by `32 − p` pushes `32 − p`
zeros in from the right, leaving `p` ones at the top.

**The `/0` edge case.** A prefix of 0 means "every address", so the mask
should be 0. But it would need a shift by 32, the full width of a `u32`, and
in Rust shifting a value by its full width or more is an overflow: a panic in
debug builds. **`checked_shl`** returns `None` for such a shift instead of
panicking, and `.unwrap_or(0)` turns that into the correct mask, 0. The
comment in the code records why.

IPv6 works the same way with `u128`, the 128-bit integer type, which holds an
IPv6 address exactly.

The `match` on the pair `(self.addr, ip)` handles the families: IPv4 network
and IPv4 address, IPv6 and IPv6, and `_ => false` for any mix. An IPv4
network never contains an IPv6 address, even `0.0.0.0/0`.

## `Filter::parse`

The public entry point runs the lexer and the parser, and turns their errors
into a `YeyoError`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/mod.rs#L155-L243"><code>src/filter/mod.rs</code></a> (example left out)</p>

```rust
impl Filter {
    /// Parses a display-filter expression.
    ///
    /// # Errors
    ///
    /// [`YeyoError::DisplayFilter`] with the 1-based column and the reason, e.g. for
    /// an unknown field, a value of the wrong type, an expression longer than 1024
    /// characters or nesting deeper than 32 levels.
    pub fn parse(expr: &str) -> Result<Filter, YeyoError> {
        let parsed = lexer::tokenize(expr).and_then(|tokens| parser::parse(&tokens, expr));
        match parsed {
            Ok(tree) => Ok(Filter {
                text: expr.to_string(),
                uses_app: tree.uses_app(),
                expr: tree,
            }),
            Err((column, reason)) => Err(YeyoError::DisplayFilter {
                expr: expr.to_string(),
                column,
                reason,
            }),
        }
    }

    /// The expression exactly as given.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The parsed expression tree.
    pub fn expr(&self) -> &Expr {
        &self.expr
    }
}

impl Expr {
    fn uses_app(&self) -> bool {
        match self {
            Expr::Has(field) | Expr::Cmp(field, ..) => field.is_app(),
            Expr::Not(inner) => inner.uses_app(),
            Expr::And(left, right) | Expr::Or(left, right) => left.uses_app() || right.uses_app(),
        }
    }
}

impl Field {
    fn is_app(self) -> bool {
        matches!(
            self,
            Field::Http
                | Field::HttpMethod
                | Field::HttpUri
                | Field::HttpCode
                | Field::HttpHost
                | Field::Dns
                | Field::DnsQryName
                | Field::DnsResponse
                | Field::DnsA
                | Field::DnsAaaa
                | Field::Tls
                | Field::TlsSni
        )
    }

    /// Names compare without regard to case; everything else exactly.
    fn is_name(self) -> bool {
        matches!(self, Field::HttpHost | Field::DnsQryName | Field::TlsSni)
    }
}
```

**`.and_then(...)`** on a `Result` runs the next step only if the previous one
succeeded: tokenize, then parse the tokens. The two stages share an internal
error type, `(usize, String)`: a column and a reason. Only here, at the edge
of the module, does it become the public `YeyoError::DisplayFilter`, carrying
the expression too, so the message can show it (chapter 4):

```text
yeyo: invalid display filter 'tcp.port == 99999': column 13: '99999' is not a port (0-65535)
```

The `Ok` arm uses `tree` twice: `tree.uses_app()` first, then `expr: tree`,
which moves it into the struct. Fields are evaluated in the order they're
written, so the method call borrows `tree` before it's moved.

**`uses_app`** is a **recursive function**: it calls itself on each child
node, and so visits the whole tree. Its shape mirrors the type's: one arm per
kind of node. `Expr::Cmp(field, ..)` uses `..` to ignore the remaining fields
of a tuple variant. `||` stops as soon as one side is true, so it stops at the
first application field it finds.

`is_app` names those fields: the ones that need the payload dissected.
`is_name` names the ones that hold a host name, which the evaluator compares
without regard to case (chapter 21), since `Example.COM` and `example.com`
are the same host.

`text()` and `expr()` are read-only accessors for the private fields:
`&self.text` lends out the `String` as a `&str`.

## Tests

The tests for this chapter's types are spread over the next three chapters'
test files, but two show the design decisions directly:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/filter/eval.rs#L87-L98"><code>tests/filter/eval.rs</code></a></p>

```rust
#[test]
fn test_eval_cidr_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(1, 2, &[]);

    check("ip.src == 10.0.0.0/8", &packet, true)?;
    check("ip.src == 11.0.0.0/8", &packet, false)?;
    check("ip.src == 0.0.0.0/0", &packet, true)?;
    check("ip.src == 10.0.0.1/32", &packet, true)?;
    check("ip.src == 10.0.0.0/32", &packet, false)?;
    check("ip.src == 10.0.0.0/31", &packet, true)?;
    check("ip.dst == 192.168.0.0/16", &packet, true)
}
```

```rust
#[test]
fn test_eval_families_never_mix_ok() -> Result<(), Box<dyn Error>> {
    check("ip.addr == ::/0", &tcp(1, 2, &[]), false)?;
    check("ip.addr == 0.0.0.0/0", &v6_tcp()?, false)
}
```

The packet's source is `10.0.0.1`. The CIDR test covers both ends of the
prefix range (`/0`, the `checked_shl` case, and `/32`, an exact address) and
the boundary in between: `10.0.0.0/32` must miss `10.0.0.1`, while
`10.0.0.0/31`, which covers `.0` and `.1`, must hit it. The second test pins
down the family rule: even the networks that contain *every* address of one
family contain none of the other.

## What to take away

- The display filter is a small language: fields, comparisons, presence
  tests, `&&`, `||`, `!` and parentheses.
- Two rules settle the unclear cases: a missing field never matches, and a
  two-sided field means "either side" (and `!=` means "neither").
- Lexer, parser, evaluator. The first two run once per filter and produce
  every error; only the evaluator runs per packet.
- The filter becomes an `Expr` tree. It's recursive, so children are boxed.
- Values are converted and checked while parsing, so the evaluator can never
  fail. "Parse, don't validate."
- A CIDR match is "equal after masking the top `p` bits", with
  `checked_shl` covering `/0`.

## Try it

1. For an ARP packet, what do `ip.src == 10.0.0.1` and
   `ip.src != 10.0.0.1` evaluate to?
2. A packet goes from `10.0.0.1` to `10.0.0.2`. What do `ip.addr == 10.0.0.1`
   and `ip.addr != 10.0.0.1` evaluate to?
3. Does `192.168.1.0/24` contain `192.168.2.5`? Write out the mask.
4. Why can't `Expr::Not` hold an `Expr` directly instead of a `Box<Expr>`?
5. Why does `contains` use `checked_shl` instead of `<<`?
6. What is `uses_app` for `tcp && !(http.host == "a.com")`? And for
   `tcp.port == 80`?

<details>
<summary>Answers</summary>

1. Both `false`. A field the packet doesn't have never matches, for `!=` too.
2. `==`: `true`, one side is `10.0.0.1`. `!=`: `false`; it means *neither*
   side equals it.
3. No. The mask is the top 24 bits:
   `11111111 11111111 11111111 00000000`. The third bytes, 1 and 2, differ.
4. An `Expr` containing an `Expr` would have infinite size. A `Box` is a
   fixed-size pointer to a node on the heap.
5. A `/0` prefix needs a shift by 32 (or 128), the full width, which is an
   overflow: a panic in debug builds. `checked_shl` returns `None` and the
   mask becomes 0.
6. `true`: the `Not` arm recurses and finds `HttpHost`. `false` for
   `tcp.port == 80`.

</details>

<div class="next">

Next: [The lexer](lexer.md), turning the filter text into tokens.

</div>
