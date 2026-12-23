# The parser

The parser takes the lexer's tokens and does two jobs at once: it checks that
they form a valid filter, and it builds the `Expr` tree from chapter 18. It
also checks **types**: that each field exists, that each value suits its
field, and that each operator makes sense for it. When `parse` returns `Ok`,
the filter can be evaluated on any packet without another error being
possible.

Parsers have a reputation as the dark heart of compiler courses, full of
tables and automata. The technique here needs none of that: write the grammar
as a few lines of rules, then write one ordinary function per rule. Operator
precedence, the part that seems to need cleverness, falls out of which
function calls which.

This chapter covers that technique, **recursive descent**, how it encodes
operator precedence, how it stays safe against deeply nested input, and how
comparisons are checked.

## Grammar and precedence

A language's **grammar** is the set of rules for which token sequences are
valid. Written informally, this one is:

```text
filter      =  or
or          =  and  ( "||"  and )*
and         =  not  ( "&&"  not )*
not         =  "!" not
            |  "(" or ")"
            |  comparison
comparison  =  field  [ operator  value ]
```

Read `( … )*` as "zero or more times" and `[ … ]` as "optional". Each rule
says what one kind of expression is made of:

- an `or` is one or more `and`s separated by `||`;
- an `and` is one or more `not`s separated by `&&`;
- a `not` is a `!` before another `not`, a parenthesised `or`, or a
  comparison;
- a comparison is a field, optionally followed by an operator and a value.

The rules are layered, and the layering *is* the **precedence**: how tightly
each operator binds. Because an `or` is built out of `and`s, every `&&` is
grouped before any `||` is considered. In `a || b && c`, the `and` rule
consumes `b && c` as a single unit, which the `or` rule then joins with `a`:

```text
 a || b && c               a && b || c              !a && b
      Or                        Or                     And
     /  \                      /  \                   /   \
    a    And                 And   c                Not    b
         / \                 / \                     |
        b   c               a   b                    a
```

So `!` binds tightest, then `&&`, then `||`: the same order as in Rust and C. Parentheses restart at the top rule, `or`, so they can group
anything.

## Recursive descent

**Recursive descent** turns such a grammar into code directly: one function
per rule, each calling the functions for the rules it's built from. The call
structure of the parser follows the grammar.

So before reading the code, you can already predict it. There'll be a
function `or` that calls `and` in a loop, a function `and` that calls `not`
in a loop, and a function `not` that handles `!`, `(` or a comparison. The
code below is exactly that, plus three tiny helpers for looking at tokens.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/parser.rs#L1-L61"><code>src/filter/parser.rs</code></a></p>

```rust
use super::lexer::{Error, Kind, Token};
use super::{Expr, Field, Net, Op, Value};
use std::net::IpAddr;

// The parser recurses per '(' and '!'; the cap keeps deep input from overflowing the stack.
pub(super) const MAX_DEPTH: usize = 32;

// An operator only after a field, so it can still be a value: `http.host == contains`.
const CONTAINS: &str = "contains";
const PROTOCOLS: [(&str, u32); 4] = [("icmp", 1), ("tcp", 6), ("udp", 17), ("icmpv6", 58)];

enum Type {
    Presence,
    Address,
    Port,
    Protocol,
    Byte,
    Flag,
    Number,
    Text,
}

struct Parser<'t> {
    tokens: &'t [Token],
    pos: usize,
    end: usize,
    depth: usize,
}

pub(super) fn parse(tokens: &[Token], src: &str) -> Result<Expr, Error> {
    let mut parser = Parser {
        tokens,
        pos: 0,
        end: src.chars().count() + 1,
        depth: 0,
    };
    let expr = parser.or()?;
    match parser.peek() {
        None => Ok(expr),
        Some(token) => Err((
            token.column,
            "expected '&&', '||' or end of filter".to_string(),
        )),
    }
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn column(&self) -> usize {
        self.peek().map_or(self.end, |token| token.column)
    }

    fn eat(&mut self, kind: &Kind) -> Option<usize> {
        let token = self.peek().filter(|token| token.kind == *kind)?;
        let column = token.column;
        self.pos += 1;
        Some(column)
    }
```

### The parser's state

`Parser<'t>` borrows the token slice for lifetime `'t` and keeps a position in
it:

| Field    | Holds                                                               |
|----------|---------------------------------------------------------------------|
| `tokens` | the tokens, borrowed from the caller                                |
| `pos`    | the index of the next unread token                                  |
| `end`    | the column just past the input, for errors at the very end          |
| `depth`  | how deeply nested the current position is (below)                   |

Three small helpers do all the token handling:

- **`peek`** returns the next token without consuming it, or `None` at the
  end.
- **`column`** gives the column to blame in an error: the next token's, or
  `end` if there are no tokens left. `tcp.port ==` is reported at column 12,
  just past the input, where the value should have been.
- **`eat(kind)`** consumes the next token if it's of the given kind, returning
  its column, and otherwise consumes nothing and returns `None`.
  `.filter(|token| token.kind == *kind)` keeps the `Some` only if the kinds
  are equal (`Kind` derives `PartialEq`); `?` returns `None` otherwise.

### The entry point

`parse` creates a parser, parses one `or`, and then requires that **every**
token was used. Leftover tokens mean the user wrote two expressions with
nothing joining them, like `tcp udp`, and the error points at the first
unused token: "expected '&&', '||' or end of filter".

### One function per level

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/parser.rs#L63-L108"><code>src/filter/parser.rs</code></a></p>

```rust
    // Precedence, loosest first: '||', then '&&', then '!' and parentheses.
    fn or(&mut self) -> Result<Expr, Error> {
        let mut left = self.and()?;
        while self.eat(&Kind::Or).is_some() {
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, Error> {
        let mut left = self.not()?;
        while self.eat(&Kind::And).is_some() {
            left = Expr::And(Box::new(left), Box::new(self.not()?));
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<Expr, Error> {
        if let Some(column) = self.eat(&Kind::Not) {
            self.enter(column)?;
            let inner = self.not()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if let Some(column) = self.eat(&Kind::Open) {
            self.enter(column)?;
            let inner = self.or()?;
            if self.eat(&Kind::Close).is_none() {
                return Err((self.column(), "expected ')'".to_string()));
            }
            self.depth -= 1;
            return Ok(inner);
        }
        self.comparison()
    }

    fn enter(&mut self, column: usize) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err((
                column,
                format!("filter is nested more than {MAX_DEPTH} levels deep"),
            ));
        }
        Ok(())
    }
```

**`or` and `and`** have the same shape: parse one operand, then, for as long
as the next token is the operator, parse another and combine the two. The
`while` loop builds the tree **left-grouped**: `a && b && c` becomes
`And(And(a, b), c)`. For `&&` and `||` the grouping doesn't change the result,
but it does decide the order the evaluator visits the parts in: left to right,
as written.

`Box::new(left)` moves the tree built so far onto the heap and makes it the
left child of a new node. `left` is reassigned to that new node, which becomes
the left child next time round.

**`not`** handles three cases:

- A `!` is followed by another `not`, so `!!tcp` is `Not(Not(Has(Tcp)))`.
  This is where the recursion is direct: `not` calls itself.
- A `(` is followed by a whole `or`, then a required `)`. A missing `)` is
  reported where it should have been.
- Otherwise, the next thing must be a comparison.

The parentheses don't appear in the tree. Their only effect is which function
parsed the inside, and therefore how the nodes were joined.

### Bounding the recursion

There's one danger in a parser that calls itself: the input decides how
deep the calls go. Each function call uses some memory on the thread's
**stack**, the memory
that holds function calls' local variables, and the stack is limited, often
8 MiB (mebibytes) for the main thread. Every `!` and every `(` makes the
parser call itself once more. A filter of a million `(`s would make a million
nested calls, run out of stack, and crash the program with a **stack
overflow**.

`enter` prevents that. It's called on every `!` and `(`, increments `depth`,
and fails once the depth passes 32. `self.depth -= 1` undoes it when the
nested part is finished. 32 levels is far more than any real filter needs.
Together with the 1024-character limit from the lexer, it means no input can
make the parser do unbounded work.

Note where `depth` is **not** decremented: on the error paths. Once an error
occurs, `?` returns all the way out of `parse` and the parser is discarded, so
its depth no longer matters.

### Trace: `!arp && (tcp.port == 80 || tcp.port == 443)`

```text
call stack                         next token      action
─────────────────────────────────  ──────────────  ──────────────────────────────────
or → and → not                     !               eat Not, depth 1
  not                              arp             comparison: Has(Arp)
                                                   ← Not(Has(Arp)), depth 0
and: loop                          &&              eat And
  not                              (               eat Open, depth 1
    or → and → not → comparison    tcp.port ==80   Cmp(TcpPort, Eq, 80)
    or: loop                       ||              eat Or
      and → not → comparison       tcp.port ==443  Cmp(TcpPort, Eq, 443)
    or returns                     )               Or(Cmp 80, Cmp 443)
  not: eat Close                                   depth 0
and returns                        (end)           And(Not(Has(Arp)), Or(…))
parse: no tokens left                              Ok
```

## Comparisons

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/parser.rs#L110-L173"><code>src/filter/parser.rs</code></a></p>

```rust
    fn comparison(&mut self) -> Result<Expr, Error> {
        let column = self.column();
        let Some(Token {
            kind: Kind::Word(name),
            ..
        }) = self.peek()
        else {
            return Err((column, "expected a field".to_string()));
        };
        let field = field(name).ok_or_else(|| (column, format!("unknown field '{name}'")))?;
        self.pos += 1;

        let op_column = self.column();
        let op = match self.peek().map(|token| &token.kind) {
            Some(Kind::Op(op)) => *op,
            Some(Kind::Word(word)) if word == CONTAINS => Op::Contains,
            _ => return Ok(Expr::Has(field)),
        };
        self.pos += 1;

        let kind = kind(field);
        let ordered = matches!(op, Op::Gt | Op::Lt | Op::Ge | Op::Le);
        match kind {
            Type::Presence => {
                return Err((
                    op_column,
                    format!("'{}' can't be compared; use it alone", name_of(field)),
                ));
            }
            Type::Address if ordered => {
                return Err((
                    op_column,
                    format!("'{}' only supports '==' and '!='", name_of(field)),
                ));
            }
            Type::Text if ordered => {
                return Err((
                    op_column,
                    format!(
                        "'{}' only supports '==', '!=' and 'contains'",
                        name_of(field)
                    ),
                ));
            }
            Type::Text => {}
            _ if op == Op::Contains => {
                return Err((
                    op_column,
                    format!("'contains' only works on text, not '{}'", name_of(field)),
                ));
            }
            _ => {}
        }

        let column = self.column();
        let text = match self.peek().map(|token| &token.kind) {
            Some(Kind::Word(text) | Kind::Quoted(text)) => text.clone(),
            _ => return Err((column, "expected a value".to_string())),
        };
        self.pos += 1;
        let value = value(&kind, &text).ok_or_else(|| (column, invalid(&kind, &text)))?;
        Ok(Expr::Cmp(field, op, value))
    }
}
```

A comparison is read in four steps, each with its own error.

**1. The field.** The next token must be a `Word`. The let-else pattern
(chapter 8) reaches into the token: `Some(Token { kind: Kind::Word(name), .. })`
matches only a word token, and binds its text to `name`. A quoted string, an
operator or the end of input gets "expected a field". Then the name is looked
up; an unknown name gets "unknown field 'tcp.prot'", pointing at the name.

**2. The operator, if any.** An `Op` token is an operator, and so is the word
`contains` in this position. If the next token is neither, the field stands
alone: a presence test, `Has(field)`. This is how `tcp && udp` parses:
after `tcp`, the next token is `&&`, not an operator, so `tcp` is a presence
test and the `and` function sees the `&&`.

`contains` is decided here and not in the lexer because only its position says
what it is. In `http.host contains contains`, the first one follows a field
and is an operator; the second one follows an operator and is a value.

`*op` copies the operator out: `peek` returns a reference, and `Op` is a
`Copy` type.

**3. Types.** Each field has a `Type`, and some combinations are rejected
before the value is even read:

- a **presence** field can't be compared at all: `tcp == 6` is a mistake,
  probably for `ip.proto == 6`;
- **addresses and text** have no order, so `>`, `<`, `>=` and `<=` are
  rejected for them;
- **`contains`** searches inside text, so any other type rejects it:
  `tcp.port contains 8` gets "'contains' only works on text, not 'tcp.port'".

The arms run in order, and `Type::Text => {}` lets every remaining operator on
a text field through before the `contains` arm can reject it. All these errors
point at the **operator**, which is what's wrong.

**4. The value.** A `Word` or a `Quoted` string. `Kind::Word(text) |
Kind::Quoted(text)` is an or-pattern binding `text` from either variant.
`text.clone()` copies the `String` out of the borrowed token. Then `value`
converts it to the field's type, and `invalid` explains a failure.

### Fields and their types

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/parser.rs#L175-L260"><code>src/filter/parser.rs</code></a></p>

```rust
const FIELDS: [(&str, Field); 37] = [
    ("frame.len", Field::FrameLen),
    ("ip", Field::Ip),
    ("ip.src", Field::IpSrc),
    ("ip.dst", Field::IpDst),
    ("ip.addr", Field::IpAddr),
    ("ip.proto", Field::IpProto),
    ("tcp", Field::Tcp),
    ("tcp.port", Field::TcpPort),
    ("tcp.srcport", Field::TcpSrcPort),
    ("tcp.dstport", Field::TcpDstPort),
    ("tcp.flags.syn", Field::TcpSyn),
    ("tcp.flags.ack", Field::TcpAck),
    ("tcp.flags.fin", Field::TcpFin),
    ("tcp.flags.reset", Field::TcpReset),
    ("tcp.flags.push", Field::TcpPush),
    ("udp", Field::Udp),
    ("udp.port", Field::UdpPort),
    ("udp.srcport", Field::UdpSrcPort),
    ("udp.dstport", Field::UdpDstPort),
    ("arp", Field::Arp),
    ("icmp", Field::Icmp),
    ("icmp.type", Field::IcmpType),
    ("icmpv6", Field::Icmpv6),
    ("icmpv6.type", Field::Icmpv6Type),
    ("http", Field::Http),
    ("http.request.method", Field::HttpMethod),
    ("http.request.uri", Field::HttpUri),
    ("http.response.code", Field::HttpCode),
    ("http.host", Field::HttpHost),
    ("dns", Field::Dns),
    ("dns.qry.name", Field::DnsQryName),
    ("dns.flags.response", Field::DnsResponse),
    ("dns.a", Field::DnsA),
    ("dns.aaaa", Field::DnsAaaa),
    ("tls", Field::Tls),
    ("tls.sni", Field::TlsSni),
    // Wireshark's name for the same field, so its filters work unchanged.
    ("tls.handshake.extensions_server_name", Field::TlsSni),
];

fn field(name: &str) -> Option<Field> {
    FIELDS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|&(_, field)| field)
}

fn name_of(field: Field) -> &'static str {
    FIELDS
        .iter()
        .find(|&&(_, known)| known == field)
        .map_or("?", |&(name, _)| name)
}

fn kind(field: Field) -> Type {
    match field {
        Field::Ip
        | Field::Tcp
        | Field::Udp
        | Field::Arp
        | Field::Icmp
        | Field::Icmpv6
        | Field::Http
        | Field::Dns
        | Field::Tls => Type::Presence,
        Field::IcmpType | Field::Icmpv6Type | Field::DnsResponse => Type::Byte,
        Field::IpSrc | Field::IpDst | Field::IpAddr | Field::DnsA | Field::DnsAaaa => Type::Address,
        Field::IpProto => Type::Protocol,
        Field::TcpPort
        | Field::TcpSrcPort
        | Field::TcpDstPort
        | Field::UdpPort
        | Field::UdpSrcPort
        | Field::UdpDstPort => Type::Port,
        Field::TcpSyn | Field::TcpAck | Field::TcpFin | Field::TcpReset | Field::TcpPush => {
            Type::Flag
        }
        Field::FrameLen | Field::HttpCode => Type::Number,
        Field::HttpMethod
        | Field::HttpUri
        | Field::HttpHost
        | Field::DnsQryName
        | Field::TlsSni => Type::Text,
    }
}
```

`FIELDS` is the one place the names are written. `field` looks a name up;
`name_of` does the reverse, for error messages, so a message can say `'tcp'`
however the field was found. `map_or("?", …)` supplies a fallback that can't
happen in practice, since every `Field` is in the table, without an `expect`
in non-test code.

Two names lead to one field. `tls.handshake.extensions_server_name` is
Wireshark's name for what yeyo calls `tls.sni`, listed so that a filter
copied from Wireshark works unchanged. That's why the table has 37 names for
36 fields. `name_of` returns the first match, so an error message always
says `tls.sni`.

Field names are **case-sensitive**: `TCP` is an unknown field.

`kind` lists every variant explicitly, without a `_` arm. Adding a new
`Field` variant is then a compile error here until someone decides its type,
the same reasoning as `endpoints()` in chapter 12.

### Values

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/parser.rs#L262-L318"><code>src/filter/parser.rs</code></a></p>

```rust
fn value(kind: &Type, text: &str) -> Option<Value> {
    match kind {
        Type::Presence => None,
        Type::Address => net(text).map(Value::Net),
        Type::Port => number(text)
            .filter(|&n| n <= u32::from(u16::MAX))
            .map(Value::Num),
        Type::Number => number(text).map(Value::Num),
        Type::Flag => number(text).filter(|&n| n <= 1).map(Value::Num),
        Type::Protocol => PROTOCOLS
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(text))
            .map(|&(_, number)| number)
            .or_else(|| byte(text))
            .map(Value::Num),
        Type::Byte => byte(text).map(Value::Num),
        Type::Text => Some(Value::Text(text.to_string())),
    }
}

fn invalid(kind: &Type, text: &str) -> String {
    match kind {
        Type::Address => format!("'{text}' is not an IP address or network"),
        Type::Port => format!("'{text}' is not a port (0-65535)"),
        Type::Protocol => format!("'{text}' is not a protocol number (0-255) or name"),
        Type::Number => format!("'{text}' is not a number (0-{})", u32::MAX),
        Type::Flag => format!("'{text}' is not 0 or 1"),
        Type::Byte => format!("'{text}' is not a number (0-255)"),
        Type::Presence | Type::Text => format!("'{text}' is not a valid value"),
    }
}

fn number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn byte(text: &str) -> Option<u32> {
    number(text).filter(|&n| n <= u32::from(u8::MAX))
}

fn net(text: &str) -> Option<Net> {
    match text.split_once('/') {
        Some((addr, prefix)) => {
            let addr: IpAddr = addr.parse().ok()?;
            let prefix = number(prefix)?;
            Net::new(addr, u8::try_from(prefix).ok()?)
        }
        None => {
            let addr: IpAddr = text.parse().ok()?;
            let prefix = if addr.is_ipv4() { 32 } else { 128 };
            Net::new(addr, prefix)
        }
    }
}
```

`value` and `invalid` are paired: one converts, the other explains a failure
for the same type, so every error names the expected range.

- **`number`** accepts digits only, then `parse` into `u32`, which fails for
  anything above 4,294,967,295. Checking for digits first rejects `+80` and `-1`
  explicitly, though `+` is already rejected by the lexer, since it isn't a
  word character.
- **Ranges.** Every number is a `u32`, so each type narrows it with
  `.filter(…)`, which turns a value that's too large into `None`: a port to
  16 bits, a `byte` to 8, a flag to 0 or 1. Without the port's filter,
  `tcp.port == 70000` would be accepted and could never match.
- **Protocols** accept a name, compared without regard to case, or a number.
  **`.or_else(|| byte(text))`** tries the second way only if the first gave
  `None`.
- **`net`** splits at `/`. `addr.parse()` with the type `IpAddr` accepts both
  IPv4 and IPv6 text, using the standard library's parser. The prefix must be
  a number, fit in a `u8` (`u8::try_from`), and be valid for the address
  family (`Net::new`). Without a `/`, the address gets a full-length prefix.
- **Text** is accepted as is.

`let addr: IpAddr = addr.parse().ok()?;` shows how `parse` knows what to
produce: the variable's type annotation. `parse` is generic over its result
type, and the annotation selects the `IpAddr` parser.

## Tests

The parser tests compare whole trees, built with small helpers, so a test
reads like the tree it expects:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/filter/parser.rs#L6-L24"><code>tests/filter/parser.rs</code></a> (some tests left out)</p>

```rust
fn tree(expr: &str) -> Result<Expr, YeyoError> {
    Ok(Filter::parse(expr)?.expr().clone())
}

fn port(field: Field, n: u32) -> Expr {
    Expr::Cmp(field, Op::Eq, Value::Num(n))
}

fn not(inner: Expr) -> Expr {
    Expr::Not(Box::new(inner))
}

fn and(left: Expr, right: Expr) -> Expr {
    Expr::And(Box::new(left), Box::new(right))
}

fn or(left: Expr, right: Expr) -> Expr {
    Expr::Or(Box::new(left), Box::new(right))
}
```

```rust
#[test]
fn test_parse_and_binds_tighter_than_or_ok() -> Result<(), Box<dyn Error>> {
    let a = port(Field::TcpPort, 1);
    let b = port(Field::TcpPort, 2);
    let c = port(Field::TcpPort, 3);

    assert_eq!(
        tree("tcp.port == 1 || tcp.port == 2 && tcp.port == 3")?,
        or(a.clone(), and(b.clone(), c.clone()))
    );
    assert_eq!(
        tree("tcp.port == 1 && tcp.port == 2 || tcp.port == 3")?,
        or(and(a, b), c)
    );
    Ok(())
}

#[test]
fn test_parse_not_binds_tightest_ok() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        tree("!tcp && udp")?,
        and(not(Expr::Has(Field::Tcp)), Expr::Has(Field::Udp))
    );
    Ok(())
}

#[test]
fn test_parse_chains_are_left_grouped_ok() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        tree("ip && tcp && http")?,
        and(
            and(Expr::Has(Field::Ip), Expr::Has(Field::Tcp)),
            Expr::Has(Field::Http)
        )
    );
    Ok(())
}
```

The precedence test checks `&&` binding tighter than `||` from both sides,
with `&&` second and then first, since a parser could get one order right by
accident. `.clone()` is needed because `a`, `b` and `c` are used again in the
second assertion.

The error tests use `rejected` from chapter 19 and cover each error in this
chapter at its column:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/filter/parser.rs#L231-L348"><code>tests/filter/parser.rs</code></a> (some tests left out)</p>

```rust
#[test]
fn test_parse_missing_value_err() {
    rejected("tcp.port ==", 12, "expected a value");
    rejected("tcp.port == && udp", 13, "expected a value");
}

#[test]
fn test_parse_unclosed_parenthesis_err() {
    rejected("(tcp", 5, "expected ')'");
    rejected("((tcp)", 7, "expected ')'");
}

#[test]
fn test_parse_missing_operator_between_terms_err() {
    rejected("tcp udp", 5, "expected '&&', '||' or end of filter");
    rejected("tcp.port == 80 443", 16, "end of filter");
}

#[test]
fn test_parse_bad_address_err() {
    rejected("ip.src == 10.0.0", 11, "not an IP address");
    rejected("ip.src == 10.0.0.256", 11, "not an IP address");
    rejected("ip.src == 10.0.0.0/33", 11, "not an IP address");
    rejected("ip.src == ::/129", 11, "not an IP address");
    rejected("ip.src == 10.0.0.0/", 11, "not an IP address");
    rejected("ip.src == 10.0.0.0/x", 11, "not an IP address");
    rejected("ip.src == a.com", 11, "not an IP address");
}

#[test]
fn test_parse_ordering_on_strings_and_addresses_err() {
    rejected(
        "http.host > \"a\"",
        11,
        "only supports '==', '!=' and 'contains'",
    );
    rejected("ip.src <= 10.0.0.1", 8, "only supports");
}

#[test]
fn test_parse_comparing_presence_field_err() {
    rejected("tcp == 6", 5, "'tcp' can't be compared");
    rejected("http != x", 6, "'http' can't be compared");
}

#[test]
fn test_parse_nested_too_deep_err() {
    let expr = format!("{}tcp{}", "(".repeat(33), ")".repeat(33));

    rejected(&expr, 33, "nested more than 32 levels");
}

#[test]
fn test_parse_many_nots_err() {
    let expr = format!("{}tcp", "!".repeat(1000));

    rejected(&expr, 33, "nested more than 32 levels");
}
```

- **Columns at the end of input**: `tcp.port ==` is 11 characters, so the
  missing value is reported at column 12, `end`.
- **Bad addresses**: every way a network can be wrong. The prefix-too-long
  cases (`/33`, `::/129`) reach `Net::new`'s check; `10.0.0.0/` and `/x` fail
  in `number`.
- **Ordering** is rejected at the operator's column: 11 for `>` in
  `http.host > "a"`.
- **Nesting**: 33 `(`s or 33 `!`s fail at the 33rd, the first one over the
  limit. A sibling test, `test_parse_nesting_at_limit_ok`, shows 32 levels
  parse. 1000 `!`s, well within the length limit, are stopped by the depth
  limit after 33 calls, not 1000.

## What to take away

- Write the grammar as layered rules; the layering *is* the precedence. `!`
  binds tightest, then `&&`, then `||`.
- Recursive descent: one function per rule, each calling the next. `or` and
  `and` loop, which groups chains to the left.
- Parentheses never reach the tree; they only change which function parses
  what.
- The input controls recursion depth, so `MAX_DEPTH` caps it, alongside the
  lexer's length limit.
- Comparisons are type-checked while parsing: field, operator, value, each
  with its own error at its own column. `value` and `invalid` are a pair.

## Try it

1. Draw the tree for `!tcp || udp && arp`.
2. Draw the tree for `tcp.port == 1 && tcp.port == 2 && tcp.port == 3`.
3. Is `ip.proto > TCP` valid? If so, what's its tree?
4. What error, at what column, for `ip.dst >= 10.0.0.1`?
5. What error, at what column, for `icmp.type == 256`?
6. Without `MAX_DEPTH`, what would `"(".repeat(1000)` + `tcp` do? Why doesn't
   the 1024-character limit alone prevent it?

<details>
<summary>Answers</summary>

1. `Or(Not(Has(Tcp)), And(Has(Udp), Has(Arp)))`.
2. `And(And(Cmp 1, Cmp 2), Cmp 3)`: chains are left-grouped.
3. Yes. Protocols are ordered, and names are compared ignoring case:
   `Cmp(IpProto, Gt, Num(6))`.
4. `'ip.dst' only supports '==' and '!='`, at column 8, the operator.
5. `'256' is not a number (0-255)`, at column 14, the value.
6. Recurse 1,000 calls deep. That's within the length limit (1,003
   characters), and a deeper limit on stack size isn't something the
   program controls, so the depth needs its own cap.

</details>

<div class="next">

Next: [The evaluator](evaluator.md), running the tree against a packet.

</div>
