# HTTP

Part III ended with `Packet::payload`: the bytes after the last header. For a
TCP packet to port 80, those bytes are often an HTTP request or response, in
plain text. The `dissect` module recognises them and picks out the parts a
user wants to see or filter on: the method, the path, the `Host` header.

After Part III, this is a change of pace: the input is text, not bit fields.
The hard part moves too. Packet parsers had to avoid reading too far; this
one has to avoid *believing* too much, because most payloads aren't HTTP, and
a loose parser would find requests in random bytes. Every check below exists
to say "no" correctly.

This chapter covers what HTTP/1.x looks like on the wire, the types that
represent a parsed message, the parser and its helpers, and who uses the
result.

## What `dissect` can and can't see

**Dissecting** means reading an application protocol inside a payload. Two
limits shape everything in this module:

- **One payload at a time.** TCP delivers a stream of bytes, and splits it
  into segments however it likes. A large request is spread over several
  packets, and putting them back together is called **TCP reassembly**.
  yeyo doesn't reassemble: it reads each packet's payload on its own. A
  request whose headers fit in one segment, which is most requests, is read
  completely. One that continues in the next packet is read as far as the
  first packet goes.
- **Only plain text.** HTTPS is HTTP inside TLS encryption. On the wire it's
  indistinguishable from random bytes, and nothing short of the encryption
  keys can read it. `dissect` sees that it's not HTTP and says so.

```text
 port 80, plain HTTP                        port 443, HTTPS
 ┌─────────────────────────────────────┐    ┌─────────────────────────────────────┐
 │ POST /login HTTP/1.1\r\n            │    │ 17 03 03 01 2a 8f c1 9e 44 07 b2 …  │
 │ Host: example.com\r\n               │    │ (TLS application data: encrypted)   │
 │ Content-Type: application/x-www-…\r\n│   └─────────────────────────────────────┘
 │ \r\n                                │           dissect(...) = None
 │ user=bob&pass=hunter2               │
 └─────────────────────────────────────┘
        dissect(...) = Some(Http::Request { … })
```

The left side is why sniffers are taught alongside encryption: a password
sent over plain HTTP is visible to anyone on the path.

## HTTP/1.x on the wire

An HTTP/1.x message is lines of text, then an empty line, then an optional
body:

```text
 GET /index.html?q=rust HTTP/1.1\r\n       start line
 Host: example.com\r\n                     header
 Accept: */*\r\n                           header
 \r\n                                      empty line: end of headers
 (body, if any)
```

Each line ends with **CRLF**: a **CR** (carriage return, `\r`, byte 13)
followed by an **LF** (line feed, `\n`, byte 10), names from typewriters, where one moved the
carriage back to the start and the other advanced the paper.

The **start line** decides what the message is:

| Message  | Start line                    | Parts                                          |
|----------|-------------------------------|------------------------------------------------|
| Request  | `GET /index.html HTTP/1.1`    | method, target (path and query), version       |
| Response | `HTTP/1.1 404 Not Found`      | version, 3-digit status code, reason phrase    |

**Headers** are `Name: value` lines. Names are compared without regard to
case: `Host`, `host` and `HOST` are the same header. HTTP/2 and HTTP/3 are
binary protocols and look nothing like this; they also nearly always run
inside TLS. yeyo reads HTTP/1.0 and 1.1.

## The types

Look back at the request above and list what a user would want from it: the
method, the path, the version, the headers, and the body. A response has a
status and a reason instead of a method and a path. That list *is* the type
below; most of the code is documentation for each field:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/http.rs#L1-L65"><code>src/dissect/http.rs</code></a></p>

```rust
/// Request methods recognized at the start of an HTTP/1.x request.
pub const METHODS: [&str; 9] = [
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];
// Bounds the work a hostile payload can cause.
const MAX_HEADERS: usize = 64;
const VERSION_PREFIX: &str = "HTTP/1.";
const STATUS_DIGITS: usize = 3;
const TOKEN_SYMBOLS: &[u8] = b"!#$%&'*+-.^_`|~";

/// One `Name: value` header line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header<'a> {
    /// Header name as sent; compare it case-insensitively.
    pub name: &'a str,
    /// Value with surrounding spaces and tabs trimmed.
    pub value: &'a str,
}

/// An HTTP/1.x message read from a single packet's payload.
///
/// It borrows from the payload. There is no TCP reassembly, so headers or a body
/// that continue in later packets are cut off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http<'a> {
    /// A request such as `GET /index.html HTTP/1.1`.
    Request {
        /// Request method, one of [`METHODS`].
        method: &'a str,
        /// Request target as sent, including any query string.
        path: &'a str,
        /// Protocol version, e.g. `HTTP/1.1`.
        version: &'a str,
        /// Headers in order, at most 64; malformed lines are skipped.
        headers: Vec<Header<'a>>,
        /// Bytes after the blank line, as far as this packet goes.
        body: &'a [u8],
    },
    /// A response such as `HTTP/1.1 200 OK`.
    Response {
        /// Protocol version, e.g. `HTTP/1.1`.
        version: &'a str,
        /// Three-digit status code.
        status: u16,
        /// Reason phrase; may be empty.
        reason: &'a str,
        /// Headers in order, at most 64; malformed lines are skipped.
        headers: Vec<Header<'a>>,
        /// Bytes after the blank line, as far as this packet goes.
        body: &'a [u8],
    },
}

enum Start<'a> {
    Request {
        method: &'a str,
        path: &'a str,
        version: &'a str,
    },
    Response {
        version: &'a str,
        status: u16,
        reason: &'a str,
    },
}
```

### Borrowed strings

Every piece of text in an `Http` is a **`&'a str`**: a string slice that
borrows from the payload, just as `Packet::payload` borrows from the frame
(chapter 8). If `<'a>` made you pause, read it exactly as you did there:
"an `Http` can't outlive the payload it was parsed from". Parsing an HTTP request copies no text at all. The `Vec` of
headers is the only allocation, and it holds pairs of references.

```text
 payload  [ G E T ␠ / i n d e x . h t m l ␠ H T T P / 1 . 1 \r \n H o s t : ␠ e x a m p l e . c o m … ]
            └─┬─┘   └──────┬──────┘   └────┬────┘           └─┬┘   └─────┬─────┘
 method ──────┘            │               │                  │          │
 path ─────────────────────┘               │                  │          │
 version ──────────────────────────────────┘                  │          │
 headers[0].name ─────────────────────────────────────────────┘          │
 headers[0].value ───────────────────────────────────────────────────────┘
```

`&str` differs from `&[u8]` in one way: a `&str` is guaranteed to be valid
UTF-8 text. Making a `&str` from bytes therefore needs a check, and the parser
does it once per line (below).

### An enum with fields

`Http` is an enum whose variants have named fields, like `YeyoError::Truncated`
in chapter 4. A request and a response share headers and a body but differ in
their start lines, and the enum makes it impossible to have, say, a status
code on a request.

`Start` is the private, smaller version: just the start line, before the
headers are read. It needs no derives and no documentation because nothing
outside the file sees it.

### The constants

- **`METHODS`** is public: the highlighter in Part VI uses the same list to
  colour request lines, so the two can't disagree.
- **`MAX_HEADERS`** limits how many headers are kept. A packet could hold
  thousands of tiny header lines; 64 is more than real requests use, and caps
  the memory one packet can make the parser allocate.
- **`TOKEN_SYMBOLS`** lists the punctuation allowed in header names, from the
  HTTP specification's definition of a **token**. `&[u8]` with a byte string
  literal makes it a slice of bytes, ready for `contains`.

## Parsing

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/http.rs#L67-L130"><code>src/dissect/http.rs</code></a></p>

```rust
impl<'a> Http<'a> {
    /// Parses a payload that starts with an HTTP/1.x request or status line.
    ///
    /// Returns `None` if it doesn't, or if the start line or a header line isn't
    /// UTF-8. Lines may end in CRLF or a bare LF.
    ///
    /// # Examples
    ///
    /// ```
    /// use yeyo::dissect::Http;
    ///
    /// let http = Http::parse(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").expect("a request");
    /// assert_eq!(http.method(), Some("GET"));
    /// assert_eq!(http.host(), Some("example.com"));
    ///
    /// assert!(Http::parse(b"\x16\x03\x01 encrypted").is_none());
    /// ```
    pub fn parse(payload: &'a [u8]) -> Option<Http<'a>> {
        let (first, rest) = next_line(payload)?;
        let start = start_line(std::str::from_utf8(first).ok()?)?;

        let mut headers = Vec::new();
        let mut body: &[u8] = &[];
        let mut remaining = rest;
        while let Some((line, rest)) = next_line(remaining) {
            remaining = rest;
            if line.is_empty() {
                body = rest;
                break;
            }
            // Binary data in the header block means this isn't HTTP text.
            let line = std::str::from_utf8(line).ok()?;
            if headers.len() < MAX_HEADERS
                && let Some(header) = header(line)
            {
                headers.push(header);
            }
        }

        Some(match start {
            Start::Request {
                method,
                path,
                version,
            } => Http::Request {
                method,
                path,
                version,
                headers,
                body,
            },
            Start::Response {
                version,
                status,
                reason,
            } => Http::Response {
                version,
                status,
                reason,
                headers,
                body,
            },
        })
    }
```

### `Option`, not `Result`

Unlike the packet parsers, `parse` returns an **`Option`**. A payload that
isn't HTTP isn't an error: most payloads aren't HTTP, and "this is TLS" or
"this is DNS" is a normal answer. There's nothing for a user to fix, so
there's no error to report. `None` simply means "not HTTP".

The **`?` on an `Option`** (chapter 5) makes that concise: every helper
returns an `Option`, and any `None` ends the parse with `None`.

### The steps

1. **The first line.** `next_line` splits off the first line. If there's no
   line ending at all, it's `None`.
2. **UTF-8.** `std::str::from_utf8(first)` checks that the bytes are valid
   UTF-8 and returns them as a `&str`, without copying. It returns a
   `Result`; `.ok()?` turns failure into `None`. The TLS bytes `16 03 01 …`
   fail here or at the next step.
3. **The start line.** `start_line` recognises a request or a response, or
   returns `None`.
4. **The headers.** The `while let` loop takes one line at a time from
   `remaining`:
   - An **empty line** ends the headers. Everything after it is the body.
   - A line that **isn't UTF-8** means this isn't HTTP after all: binary data
     where text should be. The whole parse returns `None`.
   - Otherwise, `header(line)` tries to read a `Name: value`. A line that
     isn't one is **skipped**, not fatal: real traffic contains odd lines, and
     one bad header shouldn't hide a request.
   - The `headers.len() < MAX_HEADERS` check comes first in a let chain
     (chapter 7), so once 64 headers are stored, later lines are still read,
     to find the body, but not parsed or stored.
5. **Combine.** The `match` moves the start line's fields and the headers
   into the right `Http` variant. Field init shorthand (`method,` for
   `method: method,`) keeps it short.

`let mut body: &[u8] = &[];` starts the body empty. It stays empty if the
loop ends because the lines ran out before an empty line: the headers were
cut off by the end of the packet, so there's no body in this packet.

### Lines

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/http.rs#L173-L180"><code>src/dissect/http.rs</code></a></p>

```rust
// A line without a trailing newline was cut off by the segment boundary, so it is
// not returned. Bare LF is accepted, as most servers do.
fn next_line(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = bytes.iter().position(|&byte| byte == b'\n')?;
    let line = &bytes[..end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    Some((line, &bytes[end + 1..]))
}
```

`next_line` returns two slices: the line, without its ending, and everything
after it.

- **`position(|&byte| byte == b'\n')`** finds the index of the first line
  feed. `b'\n'` is a **byte literal**: the `u8` value of the character, 10.
  No line feed means `None`: the last line was cut off by the end of the
  packet, and a half line is never returned as if it were complete.
- **`strip_suffix(b"\r")`** removes a trailing carriage return if there is
  one, returning `Some(shorter)`, or `None` if there isn't.
  **`.unwrap_or(line)`** falls back to the line as it was. So both CRLF and a
  bare LF end a line. The HTTP specification requires CRLF, but most servers
  accept LF alone, and a sniffer should read what real programs accept.
- `&bytes[end + 1..]` can't panic: `end` is the index of an existing byte, so
  `end + 1` is at most the length, and a range starting at the length is an
  empty slice.

Note the function returns slices of its *input*, and the signature says so
through lifetime elision (chapter 8): one reference in, so the outputs borrow
from it.

### The start line

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/http.rs#L182-L219"><code>src/dissect/http.rs</code></a></p>

```rust
fn start_line(line: &str) -> Option<Start<'_>> {
    if line.starts_with(VERSION_PREFIX) {
        let (version, rest) = line.split_once(' ')?;
        if !is_version(version) {
            return None;
        }
        let (code, reason) = rest.split_once(' ').unwrap_or((rest, ""));
        if code.len() != STATUS_DIGITS || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        return Some(Start::Response {
            version,
            status: code.parse().ok()?,
            reason,
        });
    }

    let mut parts = line.split(' ');
    let (method, path, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || !METHODS.contains(&method)
        || path.is_empty()
        || !is_version(version)
    {
        return None;
    }
    Some(Start::Request {
        method,
        path,
        version,
    })
}

fn is_version(version: &str) -> bool {
    version
        .strip_prefix(VERSION_PREFIX)
        .is_some_and(|minor| minor.len() == 1 && minor.bytes().all(|byte| byte.is_ascii_digit()))
}
```

A response starts with `HTTP/1.`; anything else is tried as a request.

**Responses.** **`split_once(' ')`** splits a string at the first space into
two parts, or returns `None` if there is no space. The version must be
exactly `HTTP/1.` and one digit. The status code is whatever comes before the
next space, and the reason phrase everything after it. A response may have
no reason phrase at all (`HTTP/1.0 200`), so the second `split_once` falls
back to `(rest, "")`. The code must be exactly three ASCII digits; only then
is it converted with **`code.parse()`**, which turns a string into a number of
the type the context asks for, here `u16` for the `status` field.

Checking the digits before `parse` matters: `parse` alone would accept `+20`
or `0200`, which aren't status codes.

**Requests.** **`line.split(' ')`** gives an iterator over the parts between
spaces. **`parts.next()?`** takes the next part, three times. Then:

| Check                        | Rejects                                                   |
|------------------------------|-----------------------------------------------------------|
| `parts.next().is_some()`     | a fourth part: `GET / HTTP/1.1 extra`                     |
| `!METHODS.contains(&method)` | unknown or lowercase methods: `get`, `BREW`               |
| `path.is_empty()`            | two spaces in a row: `GET  HTTP/1.1` splits to an empty path |
| `!is_version(version)`       | `HTTP/2`, `HTTP/1.x`, `HTTP/1.11`                         |

Methods are case-sensitive in HTTP, so `get` is not `GET`.

The strictness is deliberate. `dissect` runs on *every* payload when an HTTP
filter is active, and most payloads aren't HTTP. A loose parser would find
"HTTP requests" in random binary data that happens to contain spaces. Every
check here makes a false positive less likely.

**`is_version`** uses `strip_prefix`, which returns the rest of the string if
it starts with the prefix. The rest must be exactly one digit. `is_some_and`
returns `false` when the prefix wasn't there.

### Header lines

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/http.rs#L221-L234"><code>src/dissect/http.rs</code></a></p>

```rust
fn header(line: &str) -> Option<Header<'_>> {
    let (name, value) = line.split_once(':')?;
    if name.is_empty() || !name.bytes().all(is_token) {
        return None;
    }
    Some(Header {
        name,
        value: value.trim_matches([' ', '\t']),
    })
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || TOKEN_SYMBOLS.contains(&byte)
}
```

The name is everything before the **first** colon, and the value everything
after it. Splitting at the first colon keeps colons in values intact:
`Host: example.com:8080` gives the value `example.com:8080`.

The name must be a non-empty token: letters, digits and the symbols in
`TOKEN_SYMBOLS`. Spaces aren't allowed, which rejects `bad name: x` and also
**folded** lines: an old HTTP feature where a line starting with a space
continued the previous header. It's forbidden today, and yeyo skips such
lines.

**`trim_matches([' ', '\t'])`** removes spaces and tabs from both ends of the
value. It takes an array of characters to trim, and returns a slice of the
original, so nothing is copied.

**`.all(is_token)`** passes the function `is_token` itself as the test, as
`find(is_usable)` did in chapter 5.

### Trace

```text
payload: "POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: applic…\r\n\r\nuser=bob"

step                               value
─────────────────────────────────  ─────────────────────────────────────────────────
next_line                          first = "POST /login HTTP/1.1"
start_line: not "HTTP/1."          try as request
  split(' ')                       "POST", "/login", "HTTP/1.1", then None
  checks                           method known, path non-empty, version ok
                                   Start::Request { POST, /login, HTTP/1.1 }
loop: "Host: example.com"          Header { "Host", "example.com" }
loop: "Content-Type: applic…"      Header { "Content-Type", "applic…" }
loop: ""                           empty line: body = "user=bob", break
result                             Some(Http::Request { method: "POST", path: "/login",
                                     headers: [Host, Content-Type], body: b"user=bob" })
```

## Asking questions

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/http.rs#L132-L171"><code>src/dissect/http.rs</code></a></p>

```rust
    /// The request method; `None` for a response.
    pub fn method(&self) -> Option<&'a str> {
        match self {
            Http::Request { method, .. } => Some(method),
            Http::Response { .. } => None,
        }
    }

    /// All parsed headers, in order.
    pub fn headers(&self) -> &[Header<'a>] {
        match self {
            Http::Request { headers, .. } | Http::Response { headers, .. } => headers,
        }
    }

    /// The body bytes captured in this packet.
    pub fn body(&self) -> &'a [u8] {
        match self {
            Http::Request { body, .. } | Http::Response { body, .. } => body,
        }
    }

    /// The first header with this name, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers()
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }

    /// The `Host` header.
    pub fn host(&self) -> Option<&'a str> {
        self.header("Host")
    }

    /// The `Content-Type` header.
    pub fn content_type(&self) -> Option<&'a str> {
        self.header("Content-Type")
    }
}
```

These **accessors** answer the questions callers actually ask, so callers
don't have to `match` on the enum themselves.

**Or-patterns across variants.** `Http::Request { headers, .. } |
Http::Response { headers, .. } => headers` binds `headers` from whichever
variant it is. That's allowed because both bind a variable of the same name
and type. `..` ignores the other fields.

**Two lifetimes in one signature.** This is the subtlest point in the
chapter, and you can skip it on a first reading; nothing later depends on
it. Compare:

```rust
    pub fn headers(&self) -> &[Header<'a>] {
    pub fn body(&self) -> &'a [u8] {
```

`body` returns `&'a [u8]`: a slice of the **payload**, valid as long as the
payload is, even after the `Http` value is gone. `headers` returns a slice of
the `Http`'s own `Vec`, so it can only live as long as the `Http` (the
elided lifetime of `&self`). The headers *inside* it still point into the
payload, which is what `Header<'a>` says. Returning `&'a` where possible lets
callers keep the text after dropping the parsed message.

`method` returns `Some(method)`, where `method` is a `&&'a str` (the match
binds a reference to the field); Rust automatically dereferences it to fit
`Option<&'a str>`.

**`eq_ignore_ascii_case`** compares header names without regard to case, as
HTTP requires, and without allocating a lowercase copy.

## Who uses it

The module's public face is one enum and one function:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/mod.rs"><code>src/dissect/mod.rs</code></a></p>

```rust
//! Application-layer parsing of packet payloads.
//!
//! Recognizes HTTP/1.x requests and responses ([`Http`]) and decodes urlencoded
//! form bodies ([`form`], [`urldecode`]). Works on one payload at a time; there is
//! no TCP reassembly.

mod form;
mod http;

pub use form::{form, urldecode};
pub use http::{Header, Http, METHODS};

/// An application-layer message recognized in a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum App<'a> {
    /// An HTTP/1.x request or response.
    Http(Http<'a>),
}

/// Recognizes the application protocol of a payload, if yeyo knows it.
///
/// Only HTTP/1.x so far; anything else, including encrypted HTTPS, is `None`.
pub fn dissect(payload: &[u8]) -> Option<App<'_>> {
    Http::parse(payload).map(App::Http)
}
```

`App` has a single variant today. It exists so that a second protocol, DNS
for example, can be added as `App::Dns(…)` without changing `dissect`'s
signature or its callers' types.

In yeyo itself, `dissect` has one caller: the display filter, for fields such
as `http.request.method` and `http.host`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/filter/eval.rs#L17-L31"><code>src/filter/eval.rs</code></a></p>

```rust
impl Filter {
    /// Whether `packet` passes this filter.
    ///
    /// HTTP fields are only dissected when the filter uses them. A field the packet
    /// doesn't have makes its comparison false.
    pub fn matches(&self, packet: &Packet<'_>) -> bool {
        // Dissecting is the costly part, so it only runs when the filter asks for HTTP.
        let http = if self.uses_http {
            dissect(packet.payload).map(|App::Http(http)| http)
        } else {
            None
        };
        eval(&self.expr, &Context { packet, http })
    }
}
```

**`|App::Http(http)| http`** is a closure whose parameter is a pattern that
takes the `Http` out of the `App`. A pattern in a closure parameter must match
every possible value. It does here, because `App` has only one variant; when a
second variant is added, the compiler will reject this line, and the filter
will have to decide what to do with it. Part V covers the rest of this
function.

The live view, Part VI, doesn't call `dissect`. It highlights HTTP text as it
streams past, line by line, and uses two things from this module: the shared
`METHODS` list to recognise request lines, and `urldecode` (next chapter) to
check form keys.

## Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/dissect/http.rs"><code>tests/dissect/http.rs</code></a></p>

```rust
pub fn parsed(payload: &[u8]) -> Http<'_> {
    match dissect(payload) {
        Some(App::Http(http)) => http,
        None => panic!("expected HTTP"),
    }
}

#[test]
fn test_dissect_tls_bytes_none_err() {
    assert_eq!(
        dissect(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\n"),
        None
    );
}

#[test]
fn test_dissect_bad_request_line_none_err() {
    assert_eq!(dissect(b"GET HTTP/1.1\r\n\r\n"), None);
    assert_eq!(dissect(b"GET  HTTP/1.1\r\n\r\n"), None);
    assert_eq!(dissect(b"GET / HTTP/1.1 extra\r\n\r\n"), None);
    assert_eq!(dissect(b"GET / HTTP/2\r\n\r\n"), None);
    assert_eq!(dissect(b"GET / HTTP/1.x\r\n\r\n"), None);
    assert_eq!(dissect(b"GET / HTTP/1.11\r\n\r\n"), None);
    assert_eq!(dissect(b"GET /\r\n\r\n"), None);
}

#[test]
fn test_dissect_cut_mid_header_keeps_complete_lines_ok() {
    let parsed = parsed(b"GET / HTTP/1.1\r\nHost: a.com\r\nUser-Ag");

    assert_eq!(parsed.headers().len(), 1);
    assert_eq!(parsed.host(), Some("a.com"));
    assert_eq!(parsed.body(), b"");
}

#[test]
fn test_dissect_malformed_headers_skipped_ok() {
    let parsed = parsed(
        b"GET / HTTP/1.1\r\nno colon\r\n: empty name\r\nbad name: x\r\n folded\r\nHost: a.com\r\n\r\n",
    );

    assert_eq!(
        parsed.headers(),
        [Header {
            name: "Host",
            value: "a.com"
        }]
    );
}

#[test]
fn test_dissect_header_count_capped_ok() {
    let mut payload = b"GET / HTTP/1.1\r\n".to_vec();
    for i in 0..1000 {
        payload.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    payload.extend_from_slice(b"\r\nbody");

    let parsed = parsed(&payload);

    assert_eq!(parsed.headers().len(), 64);
    assert_eq!(parsed.headers()[63].name, "X-63");
    assert_eq!(parsed.body(), b"body");
}
```

`parsed` is `pub` so the form tests (next chapter) can use it too; test files
in one test crate can share helpers like any modules.

- **The TLS test** uses the first bytes of a real TLS handshake, ending in a
  `\n` (byte 10) so `next_line` finds a "line" and the rejection has to come
  from the UTF-8 or start-line checks.
- **The bad request lines** each break exactly one rule from the table above.
  `HTTP/1.11` checks that `is_version` wants exactly one digit, not "starts
  with a digit".
- **The cut header** is what the end of a TCP segment looks like mid-request:
  complete lines are kept, the partial `User-Ag` is not, and there's no body.
- **The malformed headers** cover no colon, an empty name, a space in the
  name, and a folded line, all skipped, with the one good header kept.
- **The header cap** sends 1000 headers. Exactly 64 are kept, the 64th is
  `X-63` (counting from 0), and the body is still found after all 1000: the
  loop keeps reading lines after the cap, it just stops storing them.

## What to take away

- `dissect` reads one payload at a time and only plain text: no
  reassembly, no HTTPS.
- An HTTP/1.x message is a start line, header lines, an empty line, then a
  body. The parser follows that shape line by line.
- The parser's real job is saying "no" correctly. Every check makes it
  harder to find a fake request in random bytes.
- "Not HTTP" is `None`, not an error, so `?` on `Option` keeps the code
  short.
- Nothing is copied: every string in an `Http` borrows from the payload, and
  at most 64 headers are kept.

## Try it

1. Which of these does `dissect` recognise, and why not the others?
   `GET /a HTTP/1.1\r\n\r\n`, `get /a HTTP/1.1\r\n\r\n`,
   `GET /a HTTP/1.1\n\n`, `HTTP/1.1 200\r\n\r\n`, `HTTP/1.1 2000 OK\r\n\r\n`.
2. A payload ends `…\r\nHost: a.com` with no line ending. What does
   `host()` return?
3. What value does `header("Host: example.com:8080")` produce?
4. Why does `parse` return `Option` and not `Result`?
5. `body()` returns `&'a [u8]` but `headers()` returns `&[Header<'a>]`. Which
   can a caller keep after dropping the `Http`?
6. Why is the `headers.len() < MAX_HEADERS` check first in the let chain, and
   why does the loop keep reading lines after the cap?

<details>
<summary>Answers</summary>

1. Recognised: the first (normal), the third (bare LF is accepted) and the
   fourth (a response without a reason phrase). Not: `get` (methods are
   case-sensitive) and `2000` (status must be exactly three digits).
2. `None`. The last line has no `\n`, so `next_line` never returns it.
3. `Header { name: "Host", value: "example.com:8080" }`: the split is at the
   first colon, and the value is trimmed.
4. "Not HTTP" is a normal answer for most payloads, not a failure anyone
   needs to fix.
5. The body. It borrows the payload (`'a`). The headers slice borrows the
   `Http`'s own `Vec`, although each `Header` inside points into the payload.
6. First, so once 64 are stored, `header(line)` isn't even called. The loop
   continues because the body starts after the empty line, wherever that is.

</details>

<div class="next">

Next: [Forms](forms.md): decoding `user=bob&pass=hunter2`.

</div>
