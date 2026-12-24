# The evaluator

The evaluator is the only part of the filter that runs for every packet. It
takes the tree the parser built and one `Packet`, and answers `true` or
`false`. Because the parser already checked every field, operator and value,
the evaluator has nothing left that can fail: it only looks things up and
compares them.

This is the payoff for the work in the last two chapters. Every hard
decision was made at parse time, so what's left is a recursive function of
five lines, a lookup per field, and two rules about lists of values.

This chapter covers `Filter::matches`, how each field is read from a packet,
the comparison rules from chapter 18 in code, and where the renderers call
it.

## The entry point

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/eval.rs#L1-L47"><code>src/filter/eval.rs</code></a></p>

```rust
use super::{Expr, Field, Filter, Op, Value};
use crate::dissect::{App, Data, dissect};
use crate::packet::tcp::TcpFlags;
use crate::packet::{Packet, Transport};
use std::net::IpAddr;

enum Got<'a> {
    Ip(IpAddr),
    Num(u32),
    Text(&'a str),
}

struct Context<'c> {
    packet: &'c Packet<'c>,
    app: Option<&'c App<'c>>,
}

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

fn eval(expr: &Expr, context: &Context) -> bool {
    match expr {
        Expr::Has(field) => has(*field, context),
        Expr::Cmp(field, op, value) => compare(*field, *op, value, &values(*field, context)),
        Expr::Not(inner) => !eval(inner, context),
        Expr::And(left, right) => eval(left, context) && eval(right, context),
        Expr::Or(left, right) => eval(left, context) || eval(right, context),
    }
}
```

`matches` is implemented in `eval.rs` although `Filter` is defined in
`mod.rs`. A type's methods can be spread over several `impl` blocks, in any
module of the same crate. Keeping `matches` beside the code it calls keeps
each file about one stage.

### Dissecting, at most once

`matches` decides up front whether to dissect the payload, using the
`uses_app` flag the parser computed (chapter 18). For a filter like
`tcp.port == 443`, dissection never runs, however many packets pass through.
For a filter that mentions an application field, `dissect` runs **once** per
packet, even if the filter mentions `http.host` three times: the result is
stored in the context and every application field reads from there.

`matches_app` is the same evaluation with the dissecting already done. The
renderers use it, as the end of this chapter shows. They run a `Dissector`
(chapter 17) on every packet anyway, to join messages split across TCP
segments, so they hand the filter what it found instead of dissecting a
second time. `matches` is for a caller that looks at one packet on its own,
as the tests do.

### One lifetime in the context

`Context` bundles what the evaluator reads: the packet, and what was
dissected from it, if anything. Both are borrowed, and both borrows get the
same lifetime name, `'c`:

```text
 Context<'c>
   packet: &'c Packet<'c>        the packet, borrowed for 'c
   app:    Option<&'c App<'c>>   what was dissected, borrowed for 'c
```

You may wonder whether one name is enough. The `Packet` value lives briefly
in the renderer's loop, while the payload bytes it points into live in the
frame, which lasts longer. One name works anyway because the compiler may
treat a longer-lived borrow as a shorter one. When `matches_app` builds a
`Context`, it picks `'c` as a span that both borrows outlive. Text that
`values` reads from the payload is then only usable for `'c`. That's
enough, because the evaluator compares the text and never keeps it.

`eval` and the helpers below take `&Context` without naming its lifetime:
elision fills it in.

### Walking the tree

`eval` is recursive, like `uses_app`: one arm per kind of node.

- `Has` and `Cmp` are leaves; they ask the packet.
- `Not` negates its child.
- `And` and `Or` use Rust's `&&` and `||`, which **short-circuit**: the right
  side is evaluated only if the left side doesn't already decide the answer.
  In `tcp && http.request.method == POST`, a UDP packet fails `tcp` and the
  comparison is never evaluated.

`*field` and `*op` copy the values out of the references the `match` binds;
`Field` and `Op` are `Copy`, so that's cheap.

## Reading fields

The evaluator separates two questions: does the packet have this thing
(`has`), and what values does this field have in this packet (`values`).

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/eval.rs#L49-L180"><code>src/filter/eval.rs</code></a></p>

```rust
fn has(field: Field, context: &Context) -> bool {
    let packet = context.packet;
    match field {
        Field::Ip => packet.ip().is_some(),
        Field::Tcp => matches!(packet.transport, Some(Transport::Tcp(_))),
        Field::Udp => matches!(packet.transport, Some(Transport::Udp(_))),
        Field::Arp => packet.arp().is_some(),
        Field::Icmp => matches!(packet.transport, Some(Transport::Icmp(_))),
        Field::Icmpv6 => matches!(packet.transport, Some(Transport::Icmpv6(_))),
        Field::Http => matches!(context.app, Some(App::Http(_))),
        Field::Dns => matches!(context.app, Some(App::Dns(_))),
        Field::Tls => matches!(context.app, Some(App::Tls(_))),
        _ => !values(field, context).is_empty(),
    }
}

fn values<'c>(field: Field, context: &Context<'c>) -> Vec<Got<'c>> {
    let packet = context.packet;
    let ip = packet.ip();
    let ports = |want_tcp: bool| match (&packet.transport, want_tcp) {
        (Some(Transport::Tcp(tcp)), true) => Some((tcp.src_port.into(), tcp.dst_port.into())),
        (Some(Transport::Udp(udp)), false) => Some((udp.src_port.into(), udp.dst_port.into())),
        _ => None,
    };
    let flag = |flag: TcpFlags| match &packet.transport {
        Some(Transport::Tcp(tcp)) => vec![Got::Num(tcp.flags.contains(flag).into())],
        _ => Vec::new(),
    };
    let app = context.app;
    let http = match app {
        Some(App::Http(http)) => Some(http),
        _ => None,
    };
    let dns = match app {
        Some(App::Dns(dns)) => Some(dns),
        _ => None,
    };
    match field {
        // A length past u32 can't come from a capture; saturate rather than wrap.
        Field::FrameLen => vec![Got::Num(u32::try_from(packet.wire_len).unwrap_or(u32::MAX))],
        Field::TcpSyn => flag(TcpFlags::SYN),
        Field::TcpAck => flag(TcpFlags::ACK),
        Field::TcpFin => flag(TcpFlags::FIN),
        Field::TcpReset => flag(TcpFlags::RST),
        Field::TcpPush => flag(TcpFlags::PSH),
        Field::IpSrc => ip.map(|ip| Got::Ip(ip.src())).into_iter().collect(),
        Field::IpDst => ip.map(|ip| Got::Ip(ip.dst())).into_iter().collect(),
        Field::IpAddr => ip
            .map(|ip| vec![Got::Ip(ip.src()), Got::Ip(ip.dst())])
            .unwrap_or_default(),
        Field::IpProto => ip
            .map(|ip| Got::Num(ip.protocol().into()))
            .into_iter()
            .collect(),
        Field::TcpPort | Field::UdpPort => ports(field == Field::TcpPort)
            .map(|(src, dst)| vec![Got::Num(src), Got::Num(dst)])
            .unwrap_or_default(),
        Field::TcpSrcPort | Field::UdpSrcPort => ports(field == Field::TcpSrcPort)
            .map(|(src, _)| Got::Num(src))
            .into_iter()
            .collect(),
        Field::TcpDstPort | Field::UdpDstPort => ports(field == Field::TcpDstPort)
            .map(|(_, dst)| Got::Num(dst))
            .into_iter()
            .collect(),
        Field::IcmpType => match &packet.transport {
            Some(Transport::Icmp(icmp)) => vec![Got::Num(icmp.kind.into())],
            _ => Vec::new(),
        },
        Field::Icmpv6Type => match &packet.transport {
            Some(Transport::Icmpv6(icmp)) => vec![Got::Num(icmp.kind.into())],
            _ => Vec::new(),
        },
        Field::HttpMethod => http
            .and_then(|http| http.method())
            .map(Got::Text)
            .into_iter()
            .collect(),
        Field::HttpUri => http
            .and_then(|http| http.path())
            .map(Got::Text)
            .into_iter()
            .collect(),
        Field::HttpCode => http
            .and_then(|http| http.status())
            .map(|status| Got::Num(status.into()))
            .into_iter()
            .collect(),
        Field::HttpHost => http
            .and_then(|http| http.host())
            .map(Got::Text)
            .into_iter()
            .collect(),
        Field::DnsQryName => dns
            .map(|dns| {
                dns.questions
                    .iter()
                    .map(|question| Got::Text(&question.name))
                    .collect()
            })
            .unwrap_or_default(),
        Field::DnsResponse => dns
            .map(|dns| Got::Num(dns.response.into()))
            .into_iter()
            .collect(),
        Field::DnsA | Field::DnsAaaa => dns
            .map(|dns| {
                dns.answers
                    .iter()
                    .filter_map(|answer| match (field, &answer.data) {
                        (Field::DnsA, Data::A(ip)) => Some(Got::Ip(IpAddr::V4(*ip))),
                        (Field::DnsAaaa, Data::Aaaa(ip)) => Some(Got::Ip(IpAddr::V6(*ip))),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        Field::TlsSni => match app {
            Some(App::Tls(hello)) => hello.sni.as_deref().map(Got::Text).into_iter().collect(),
            _ => Vec::new(),
        },
        Field::Ip
        | Field::Tcp
        | Field::Udp
        | Field::Arp
        | Field::Icmp
        | Field::Icmpv6
        | Field::Http
        | Field::Dns
        | Field::Tls => Vec::new(),
    }
}
```

### `has`

Protocol names are answered from the packet's structure: is there an IP
header, which `Transport` variant is it, which protocol did dissection
recognise. Every
other field, used alone, means "the packet has a value for it":
`http.host` alone matches requests that have a `Host` header. The `_` arm
handles all of those by asking `values` and checking the list isn't empty.

### `values` returns a list

Why a list, and not a single value? Ask what `tcp.port` is on a packet from
port 51000 to port 80. It isn't one number; it's two. And on a UDP packet
it's none. A field can have **zero, one or more** values in a packet:

| Field                   | Values                                  |
|-------------------------|-----------------------------------------|
| `tcp.port` on UDP       | none                                    |
| `tcp.dstport` on TCP    | one                                     |
| `tcp.port` on TCP       | two: source and destination             |
| `ip.addr` on IP         | two: source and destination             |
| `http.host` without a `Host` header | none                        |
| `dns.a` in a response with three A records | three                |

Returning a `Vec` of values covers all of these with one shape, and the
comparison rules then become rules about lists. `Got` is the value type:
like `Value`, but holding what was **found** in the packet, with text borrowed
from the payload (`&'a str`) instead of owned.

The signature `fn values<'c>(field: Field, context: &Context<'c>) -> Vec<Got<'c>>`
says the returned text can be used as long as the context's borrows, `'c`.

Some idioms in it:

- **`.into_iter().collect()` on an `Option`** turns `Some(x)` into a
  one-element `Vec` and `None` into an empty one. An `Option` is iterable: it
  yields its value, if any.
- **`.unwrap_or_default()`** gives the type's default value on `None`; for a
  `Vec`, that's empty. It's used where the `Some` already holds a two-element
  `vec!`.
- **The `ports` closure** captures `packet` and is called with `true` for TCP
  fields and `false` for UDP ones, so the six port fields share one piece of
  code. `field == Field::TcpPort` computes the flag; `Field` derives
  `PartialEq`, so variants can be compared with `==`.
- **`let http = match app { … }`** picks the HTTP message out of `app`, or
  `None` if `app` holds something else; `dns` is picked the same way. The
  arms below then use them like any other `Option`.
- **`filter_map`** keeps only the answers of the wanted type: `dns.a` skips
  AAAA and CNAME answers, and `dns.aaaa` skips A answers.
- **`as_deref()`** turns the ClientHello's `Option<String>` into an
  `Option<&str>`, borrowing the name instead of copying it.
- **The `flag` closure** gives a TCP packet one value, 1 or 0, and any other
  packet none. So `tcp.flags.syn == 0` matches TCP packets without SYN, not
  every UDP packet too.
- **Widening:** `.into()` turns the `u8` and `u16` header fields, and the
  `bool` a flag gives, into the `u32` that `Value::Num` holds. `From` and
  `Into` are only implemented for lossless conversions (chapter 10); `true`
  becomes 1.
- **`frame.len`** is the packet's length on the wire, `wire_len`, not the
  number of bytes captured, so a short snapshot length doesn't change what
  the filter matches.

The match lists the presence fields explicitly at the end rather than using
`_`, so a new `Field` variant must be handled here before the code compiles.

## Comparing

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/eval.rs#L182-L216"><code>src/filter/eval.rs</code></a></p>

```rust
fn compare(field: Field, op: Op, want: &Value, got: &[Got]) -> bool {
    // A field the packet doesn't have never matches, for '!=' too.
    if got.is_empty() {
        return false;
    }
    match op {
        // Two-sided fields like ip.addr: '!=' means neither side equals the value.
        Op::Ne => got.iter().all(|got| !test(field, Op::Eq, want, got)),
        _ => got.iter().any(|got| test(field, op, want, got)),
    }
}

fn test(field: Field, op: Op, want: &Value, got: &Got) -> bool {
    match (want, got) {
        (Value::Net(net), Got::Ip(ip)) => net.contains(*ip),
        (Value::Num(want), Got::Num(got)) => match op {
            Op::Eq | Op::Ne => got == want,
            Op::Contains => false,
            Op::Gt => got > want,
            Op::Lt => got < want,
            Op::Ge => got >= want,
            Op::Le => got <= want,
        },
        // Host names are case-insensitive; methods and URIs are not.
        (Value::Text(want), Got::Text(got)) => match (op, field.is_name()) {
            (Op::Contains, true) => got
                .to_ascii_lowercase()
                .contains(&want.to_ascii_lowercase()),
            (Op::Contains, false) => got.contains(want.as_str()),
            (_, true) => got.eq_ignore_ascii_case(want),
            (_, false) => got == want,
        },
        _ => false,
    }
}
```

`compare` implements chapter 18's two rules on the list of values:

| Values found | `==`, `>`, `<`, `>=`, `<=`          | `!=`                              |
|--------------|-------------------------------------|-----------------------------------|
| none         | false                               | false                             |
| one          | that value satisfies the operator   | that value isn't equal            |
| two          | **any** value satisfies it          | **all** values aren't equal       |

- **`got.iter().any(…)`** is true if the test holds for at least one value:
  "either side".
- **`got.iter().all(…)`** is true if it holds for every value: "neither side
  equals". `!=` is computed as "not `==`" for each value, which gives exactly
  the opposite of `==` whenever the field is present.

`test` compares one found value with the wanted one. It matches on the
**pair** of types:

- an address against a network: `Net::contains` (chapter 18);
- a number against a number: the operator, using the ordering of `u32`;
- text against text: host names ignore case, since DNS names are
  case-insensitive; methods and URIs compare exactly, since HTTP treats them
  as case-sensitive. `contains` follows the same split: for a name, both sides
  are lowercased before the search.

`contains` on a number answers `false`. The parser rejects that filter, but
`match` has to cover every operator.

The last arm, `_ => false`, covers mismatched pairs such as a `Net` against a
`Num`. The parser makes those impossible, since `value` converted the text to
the field's type, but `match` must still cover every combination of the two
enums. Answering `false` is the safe default if that ever changed.

### Trace

Filter `ip.addr != 10.0.0.1 && tcp.port > 1024`, on a packet from
`10.0.0.1:51000` to `192.168.1.2:80`:

```text
node                          values found                         result
────────────────────────────  ───────────────────────────────────  ──────────────────────────
And
├─ Cmp(IpAddr, Ne, 10.0.0.1)  [10.0.0.1, 192.168.1.2]               all not equal?
│                                                                    10.0.0.1 is equal → false
└─ (not evaluated: && short-circuits)
result                                                               false
```

The same packet with `ip.addr == 10.0.0.1 && tcp.port > 1024`:

```text
And
├─ Cmp(IpAddr, Eq, 10.0.0.1)  [10.0.0.1, 192.168.1.2]               any equal? 10.0.0.1 → true
└─ Cmp(TcpPort, Gt, 1024)     [51000, 80]                           any > 1024? 51000 → true
result                                                               true
```

## Where filters are applied

`main` parses the filter once, before opening the capture (chapter 4), and
passes it to whichever renderer runs. The renderer for pipes and files applies
it like this:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/lines.rs#L77-L137"><code>src/render/lines.rs</code></a></p>

```rust
/// Prints a line for each frame from `feed` to stdout until the capture ends.
///
/// With a filter, only matching packets are printed and unparseable frames are
/// skipped. A closed pipe (`yeyo | head`) ends it quietly.
///
/// # Errors
///
/// [`YeyoError::Output`] if stdout can't be written.
pub fn print_lines(
    feed: &Feed,
    link_type: LinkType,
    filter: Option<&Filter>,
    format: Format,
) -> Result<(), YeyoError> {
    let out = io::stdout().lock();
    let mut writer = match format {
        Format::Text => Writer::Text(Lines::new(out)),
        Format::Json => Writer::Json(Json::new(out)),
    };
    let mut dissector = Dissector::new();
    let mut number = 0;
    while let Some(frame) = feed.recv() {
        number += 1;
        let meta = Meta {
            number,
            time: frame.time,
            len: frame.len,
            captured: frame.data.len(),
        };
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

Four cases come out of it:

| Parsed? | Filter?       | Action                                              |
|---------|---------------|-----------------------------------------------------|
| yes     | yes, no match | skip (`continue`)                                   |
| yes     | matches, or none given | print the packet                           |
| no      | yes           | skip: a frame that couldn't be parsed has no fields |
| no      | no            | print the error, so the user sees the bad frame     |

A packet that parsed goes through `dissector` first, shown or not, so that a
message split across TCP segments is joined (chapter 17). Only then does the
filter look, and it reuses what the dissector found.
**`filter.is_some_and(…)`** is true when there is a filter *and* the closure
returns true for it, so with no filter nothing is skipped. The guard on
`Err(_) if filter.is_some()` separates the last two rows of the table.

`Writer` picks text or JSON, and `meta` is what a JSON line says about the
frame itself. Chapter 22 covers both, and the rest of this function. The live
view applies the same rules (chapter 23).

## Tests

The evaluator tests parse a filter and a hand-built packet and check the
answer, using two helpers:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/filter/eval.rs#L53-L62"><code>tests/filter/eval.rs</code></a></p>

```rust
fn matches(expr: &str, bytes: &[u8]) -> Result<bool, Box<dyn Error>> {
    let filter = Filter::parse(expr)?;
    let packet = Packet::parse(LinkType::Raw, bytes)?;
    Ok(filter.matches(&packet))
}

fn check(expr: &str, bytes: &[u8], want: bool) -> Result<(), Box<dyn Error>> {
    assert_eq!(matches(expr, bytes)?, want, "filter {expr:?}");
    Ok(())
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/filter/eval.rs#L157-L177"><code>tests/filter/eval.rs</code></a> (some tests left out)</p>

```rust
#[test]
fn test_eval_not_equal_means_neither_side_ok() -> Result<(), Box<dyn Error>> {
    let packet = tcp(51000, 80, &[]);

    check("tcp.port != 80", &packet, false)?;
    check("tcp.port != 443", &packet, true)?;
    check("ip.addr != 10.0.0.1", &packet, false)?;
    check("ip.addr != 8.8.8.8", &packet, true)
}

#[test]
fn test_eval_absent_field_is_false_ok() -> Result<(), Box<dyn Error>> {
    let packet = udp(1, 2);

    check("tcp.port == 1", &packet, false)?;
    check("tcp.port != 80", &packet, false)?;
    check("!(tcp.port == 80)", &packet, true)?;
    check("tcp.port", &packet, false)?;
    check("udp.port", &packet, true)?;
    check("udp.port == 1", &tcp(1, 2, &[]), false)
}
```

```rust
#[test]
fn test_eval_http_fields_absent_ok() -> Result<(), Box<dyn Error>> {
    let response = tcp(80, 51000, b"HTTP/1.1 200 OK\r\n\r\n");
    let plain = tcp(51000, 80, b"hello");
    let no_host = tcp(51000, 80, b"GET / HTTP/1.1\r\n\r\n");

    check("http.request.method == GET", &response, false)?;
    check("http.request.method != GET", &response, false)?;
    check("http.request.method", &response, false)?;
    check("http", &response, true)?;
    check("http.host == a.com", &plain, false)?;
    check("http.host", &no_host, false)?;
    check("http.request.method == GET", &no_host, true)
}
```

- **"Neither side"**: the packet's ports are 51000 and 80. `tcp.port != 80`
  is false because one side is 80, even though the other isn't.
- **Absent fields**: on a UDP packet, both `tcp.port == 1` and
  `tcp.port != 80` are false, and `!(tcp.port == 80)` is the way to say "not
  port 80, or no TCP at all". The last line checks the port fields don't mix
  protocols: `udp.port` on a TCP packet has no values.
- **HTTP presence versus fields**: a response is HTTP (`http` is true), but
  has no method, so every `http.request.method` comparison is false, `!=`
  included. A request without a `Host` header still has a method.

The file also covers each field on IPv4, IPv6, ARP and ICMP packets,
ordering operators at their boundaries (`< 80` false and `<= 80` true for
port 80), HTTP inside a UDP payload, a later IPv4 fragment (no ports, but
`ip.proto == tcp` still true), and the combined filter
`ip.src == 10.0.0.0/8 && (tcp.port == 443 || http.request.method == POST)`.

## What to take away

- The evaluator can't fail: the parser already checked everything. It only
  looks things up and compares.
- `eval` mirrors the tree, one arm per node, and `&&`/`||` short-circuit.
- The payload is dissected at most once per packet, and only if the filter
  mentions an application field.
- Every field yields a list of zero, one or more values. The two rules then
  become list rules: none never matches; `==` and friends need *any* value;
  `!=` needs *all* values to differ.
- A frame that couldn't be parsed never matches a filter, but is still
  shown when there's no filter.

That completes the language: about 900 lines that read, check and run a
filter. Part VI puts the result on screen.

## Try it

1. A TCP packet goes from port 51000 to port 80. Evaluate `tcp.port != 80`,
   `tcp.port > 1024` and `tcp.dstport > 1024`.
2. Evaluate `tcp.port != 80` on a UDP packet.
3. A request has `Host: example.com` and method `POST`. Evaluate
   `http.host == "EXAMPLE.com"` and `http.request.method == "post"`.
4. With the filter `udp && http.host == "a"`, a TCP packet arrives. Does
   `dissect` run? Does the HTTP comparison run?
5. With `-Y tcp`, the renderer gets a frame that fails to parse. What does
   `print_lines` do? And without `-Y`?

<details>
<summary>Answers</summary>

1. `!=`: `false`, because one port equals 80, and `!=` means neither does.
   `tcp.port > 1024`: `true` (51000). `tcp.dstport > 1024`: `false` (80).
2. `false`. A field the packet doesn't have never matches.
3. `true`: host names ignore case. `false`: methods are case-sensitive.
4. `dissect` runs: `uses_app` is true, and `matches` dissects before
   evaluating. The comparison doesn't run: `udp` is false, and `&&`
   short-circuits.
5. With `-Y`: it skips the frame, since an unparsed frame has no fields to
   match. Without `-Y`: it prints the error line for that frame.

</details>

<div class="next">

This is the end of Part V. Part VI, On screen, covers the two renderers that
show what the filter lets through, starting with
[Plain lines and pipes](../screen/lines.md).

</div>
