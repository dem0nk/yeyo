# Highlighting and keywords

The payload and stream boxes don't show text in one colour. yeyo marks the
parts of the text that a person reading traffic looks for: HTTP methods and
status lines, header names, form keys, and above all **secrets**, such as an
`Authorization` header, a cookie, or the value of a `password` field. On top
of that, it marks every occurrence of a list of **keywords**, which the user
can extend with `-k` and `-K`.

Highlighting sounds cosmetic, but here it does security work: it's what makes
a password in a login form jump out of a wall of traffic. The design rests
on one promise, stated in the function's first line of documentation: the
pieces join back into exactly the input. The highlighter can choose colours;
it can never change or hide what was sent.

This chapter covers `marks`, the function that decides how each piece of
text is marked; `Keywords`, the list of words and the matcher that finds
them; how the view turns marks into colours; and the pop-up that lists every
keyword.

## The marks

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L14-L29"><code>src/render/highlight.rs</code></a></p>

```rust
/// How a piece of payload text is highlighted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Ordinary text.
    Plain,
    /// HTTP method, or the version and code of a status line.
    Method,
    /// HTTP header name.
    Header,
    /// Form or query-string key.
    Key,
    /// A likely credential: auth headers, cookies, password or token values.
    Secret,
    /// A keyword.
    Found,
}
```

`Mark` says *what* a piece of text is, not how it looks. The colours are
chosen in one place in the view (below), so `highlight.rs` has no ratatui
code at all, and its tests compare marks rather than colours.

## The contract of `marks`

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L47-L70"><code>src/render/highlight.rs</code></a></p>

```rust
/// Splits text into highlighted pieces that join back into exactly `text`.
///
/// Recognizes HTTP start lines, header names (only between a start line and the
/// blank line), `key=value` form and query pairs, likely secrets, and every
/// occurrence of the `keywords`.
///
/// # Examples
///
/// ```
/// use yeyo::render::{Keywords, Mark, marks};
///
/// let pieces = marks("user=ann&password=hunter2", &Keywords::default());
/// assert!(pieces.contains(&(Mark::Key, "user")));
/// assert!(pieces.contains(&(Mark::Found, "pass")));
/// assert!(pieces.contains(&(Mark::Secret, "hunter2")));
///
/// let joined: String = pieces.iter().map(|(_, text)| *text).collect();
/// assert_eq!(joined, "user=ann&password=hunter2");
///
/// let keywords: Keywords = "pam".parse()?;
/// assert!(marks("GET /pam HTTP/1.1", &keywords).contains(&(Mark::Found, "pam")));
/// # Ok::<(), yeyo::error::YeyoError>(())
/// ```
pub fn marks<'a>(text: &'a str, keywords: &Keywords) -> Vec<(Mark, &'a str)> {
```

`marks` returns a list of `(Mark, &str)` pairs. The promise in the first line
of the documentation is the important one: **the pieces join back into
exactly the input**. Nothing is added, dropped, reordered or changed. The
highlighter only decides how to *draw* the text, never what the text is, so
a bug in it can make a colour wrong but can't hide or alter what was sent.

The return type ties each piece to the input with the lifetime `'a`: every
`&'a str` is a slice of `text`, not a copy. Slicing is cheap, and it's the
reason the contract is easy to keep: the pieces are made by cutting `text` at
byte positions, and any cut list that covers `0..text.len()` in order joins
back into `text`.

yeyo puts doc tests (chapter 3) on only five entry points, and `marks` is
one of them. The `# Ok::<(), yeyo::error::YeyoError>(())` line is hidden in the rendered
documentation (a leading `# ` hides a line), but runs: it gives the example a
`Result` return type, so `?` can be used on `"pam".parse()`.

## Building pieces from byte ranges

`marks` works with byte positions into `text` and only turns them into
slices at the end. While it works, the pieces are kept as ranges:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L31-L45"><code>src/render/highlight.rs</code></a></p>

```rust
struct Pieces {
    ranges: Vec<(Mark, usize, usize)>,
}

impl Pieces {
    fn push(&mut self, mark: Mark, start: usize, end: usize) {
        if start == end {
            return;
        }
        match self.ranges.last_mut() {
            Some((last, _, last_end)) if *last == mark && *last_end == start => *last_end = end,
            _ => self.ranges.push((mark, start, end)),
        }
    }
}
```

`push` keeps two rules, so every caller can push freely without checking:

1. **No empty pieces.** A range with `start == end` is dropped. Code like
   "push the value after `=`" can then run even when the value is empty.
2. **No two neighbours with the same mark.** If the new range starts where
   the last one ended and has the same mark, the last one is extended
   instead. `Plain " /login"` followed by `Plain "\n"` becomes one piece.
   Fewer pieces means fewer styled spans to draw.

The pattern `Some((last, _, last_end))` destructures the mutable reference
`last_mut()` returns into mutable references to the tuple's fields, so
`*last_end = end` changes the stored range in place.

## Line by line

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L70-L103"><code>src/render/highlight.rs</code></a></p>

```rust
pub fn marks<'a>(text: &'a str, keywords: &Keywords) -> Vec<(Mark, &'a str)> {
    let mut pieces = Pieces { ranges: Vec::new() };
    let mut in_headers = false;
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        let end = start + body.len();
        if let Some(method) = request_method(body) {
            pieces.push(Mark::Method, start, start + method.len());
            request_rest(&mut pieces, text, start + method.len(), end, keywords);
            in_headers = true;
        } else if is_status_line(body) {
            pieces.push(Mark::Method, start, start + STATUS_LINE_LEN);
            pieces.push(Mark::Plain, start + STATUS_LINE_LEN, end);
            in_headers = true;
        // The blank line ends the headers; later "name: value" lines are body text.
        } else if in_headers && body.is_empty() {
            in_headers = false;
        } else if in_headers && let Some(colon) = header_colon(body) {
            header(&mut pieces, text, start, start + colon, end);
        } else if is_form_line(body) {
            pairs(&mut pieces, text, start, end, keywords);
        } else {
            pieces.push(Mark::Plain, start, end);
        }
        pieces.push(Mark::Plain, end, start + line.len());
        start += line.len();
    }
    found(pieces, &keywords.occurrences(text))
        .ranges
        .into_iter()
        .map(|(mark, start, end)| (mark, &text[start..end]))
        .collect()
}
```

The text reaching `marks` has already been through `printable` (chapter 21),
so HTTP's CRLF line endings are now plain `\n`.

**`split_inclusive('\n')`** splits after each `\n` and keeps it at the end of
its line: `"a\nb"` gives `"a\n"` and `"b"`. Plain `split` would drop the
separators, and then the pieces could no longer join back into the input.
For each line:

- `body` is the line without its `\n`, and `end` is where the body ends in
  `text`.
- The `if` chain marks the body (below).
- `pieces.push(Mark::Plain, end, start + line.len())` marks the `\n` itself
  as plain. On the last line, which may have no `\n`, that range is empty
  and `push` drops it.
- `start` moves to the next line.

So every byte of every line is pushed exactly once, in order: the body by
one of the branches, the newline by the last push. That's how the contract
holds.

### A small state machine

HTTP has structure across lines: a start line, then headers, then a blank
line, then a body. `in_headers` tracks where in that structure the current
line is:

```text
                 request line or status line
  ┌──────────┐ ─────────────────────────────▶ ┌──────────────┐
  │  outside │                                │  in_headers  │ ── "Name: value" ─▶ Header
  │          │ ◀───────── blank line ──────── │              │
  └──────────┘                                └──────────────┘
     │                                         (a new start line
     ├─ "a=1&b=2", no spaces ─▶ form pairs      stays in_headers)
     └─ anything else ─▶ Plain
```

| Branch              | Condition                              | Marks                                      |
|---------------------|----------------------------------------|--------------------------------------------|
| request line        | starts with a known method and a space | method; query pairs in the target          |
| status line         | `HTTP/1.x NNN`                         | version and code                           |
| end of headers      | `in_headers` and the line is empty     | nothing (the newline is pushed after)      |
| header              | `in_headers` and `Name:`                | name; value if it's a secret header        |
| form line           | contains `=` and no whitespace         | keys and secret values                     |
| anything else       |                                        | plain                                      |

Header names are only recognised **between** a start line and the blank
line. After the blank line, a body that happens to contain `Note: call me`
is body text, not a header, and isn't marked as one. A stream often contains
several messages in a row (a request, its response, the next request), and
each new start line enters `in_headers` again.

`else if in_headers && let Some(colon) = header_colon(body)` is a let chain
(chapter 7): the pattern is only tried when `in_headers` is true, and binds
`colon` for the branch.

### Trace

This is the client's request from chapter 22's screen, after `printable`:

```text
line (bytes)                        branch          pushed
──────────────────────────────────  ──────────────  ─────────────────────────────────────
"POST /login HTTP/1.1\n"  0..21      request line    Method 0..4, Plain 4..20, Plain 20..21
                                                     (merged: Plain 4..21)
                                                     in_headers = true
"Host: shop.test\n"       21..37     header          Header 21..25, Plain 25..27,
                                                     Plain 27..36, Plain 36..37
                                                     (merged: Plain 25..37)
"\n"                      37..38     end of headers  Plain 37..38 (merged: Plain 25..38)
                                                     in_headers = false
"user=bob&password=hunter2" 38..63   form line       Key 38..42, Plain 42..47,
                                                     Key 47..55, Plain 55..56, Secret 56..63
```

Then `found` lays the keyword hits over those ranges. The built-in keyword
`pass` occurs at 47..51, inside the key `password`, so that key is split:

```text
before found     … Key 47..55 "password" …
after found      … Found 47..51 "pass", Key 51..55 "word" …
```

The result, as `(mark, text)` pairs:

```text
Method "POST"
Plain  " /login HTTP/1.1\n"
Header "Host"
Plain  ": shop.test\n\n"
Key    "user"
Plain  "=bob&"
Found  "pass"
Key    "word"
Plain  "="
Secret "hunter2"
```

Joined, that's the input again.

## Start lines

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L138-L164"><code>src/render/highlight.rs</code></a></p>

```rust
fn request_method(line: &str) -> Option<&str> {
    let (method, _) = line.split_once(' ')?;
    METHODS.contains(&method).then_some(method)
}

fn request_rest(pieces: &mut Pieces, text: &str, start: usize, end: usize, keywords: &Keywords) {
    let Some(question) = text[start..end].find('?').map(|at| start + at) else {
        pieces.push(Mark::Plain, start, end);
        return;
    };
    pieces.push(Mark::Plain, start, question + 1);
    let query_end = text[question + 1..end]
        .find(' ')
        .map_or(end, |at| question + 1 + at);
    pairs(pieces, text, question + 1, query_end, keywords);
    pieces.push(Mark::Plain, query_end, end);
}

fn is_status_line(line: &str) -> bool {
    let bytes = line.as_bytes();
    line.starts_with(VERSION_PREFIX)
        && bytes.len() >= STATUS_LINE_LEN
        && bytes[7].is_ascii_digit()
        && bytes[8] == b' '
        && bytes[9..STATUS_LINE_LEN].iter().all(u8::is_ascii_digit)
        && bytes.get(STATUS_LINE_LEN).is_none_or(|&byte| byte == b' ')
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L10-L13"><code>src/render/highlight.rs</code></a></p>

```rust
const VERSION_PREFIX: &str = "HTTP/1.";
// "HTTP/1.1 200"
const STATUS_LINE_LEN: usize = 12;
const TOKEN_SYMBOLS: &[u8] = b"!#$%&'*+-.^_`|~";
```

**A request line** starts with one of the nine methods in `METHODS`, the
same list the HTTP dissector uses (chapter 15), followed by a space.
`split_once(' ')?` returns `None` for a line without a space, and the `?`
passes it on. `then_some(method)` turns the `bool` from `contains` into
`Some(method)` or `None`.

The rest of the line is plain, except for a **query string**: everything
between `?` and the next space, as in `GET /cb?code=1&token=abc HTTP/1.1`.
Query strings use the same `key=value&…` format as form bodies (chapter 16)
and carry secrets just as often, such as tokens in a login redirect, so they
go through the same `pairs` function.

**A status line** is checked byte by byte against the shape `HTTP/1.x NNN`:

```text
index   0 1 2 3 4 5 6 7 8 9 10 11 12
        H T T P / 1 . 1 ␠ 2 0  0  ␠ O K
        └─ VERSION_PREFIX ┘ │ │ └─┬──┘ │
                     digit ─┘ │  digits └─ space or end of line
                       space ─┘
```

The conditions are joined with `&&`, which stops at the first `false`, and
their order makes the indexing safe:

- `bytes.len() >= STATUS_LINE_LEN` comes before any index, so `bytes[7]`,
  `bytes[8]` and `bytes[9..12]` are all in bounds by the time they run.
- Byte 12 may not exist (a status line with no reason phrase, such as
  `HTTP/1.0 200`). `bytes.get(12)` returns an `Option` instead of panicking,
  and `is_none_or` accepts `None` (end of line) or a space.

Indexing `bytes`, a `&[u8]`, can't cut a multi-byte character the way
indexing a `&str` could, so this works on any input. If it returns `true`, the
first 12 bytes are all ASCII, so `start + STATUS_LINE_LEN` is a valid place
to cut the `&str` in `marks`.

The last check rejects `HTTP/1.1 2000`, which has the right prefix but isn't a
status line.

## Headers

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L166-L188"><code>src/render/highlight.rs</code></a></p>

```rust
fn header_colon(line: &str) -> Option<usize> {
    let colon = line.find(':')?;
    let name = &line.as_bytes()[..colon];
    let valid = !name.is_empty()
        && name
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || TOKEN_SYMBOLS.contains(&byte));
    valid.then_some(colon)
}

fn header(pieces: &mut Pieces, text: &str, start: usize, colon: usize, end: usize) {
    pieces.push(Mark::Header, start, colon);
    let value = text[colon..end]
        .find(|c: char| c != ':' && c != ' ')
        .map_or(end, |at| colon + at);
    pieces.push(Mark::Plain, colon, value);
    let name = &text[start..colon];
    let secret = SECRET_HEADERS
        .iter()
        .any(|header| header.eq_ignore_ascii_case(name));
    let mark = if secret { Mark::Secret } else { Mark::Plain };
    pieces.push(mark, value, end);
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L4-L9"><code>src/render/highlight.rs</code></a></p>

```rust
const SECRET_HEADERS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];
```

`header_colon` accepts a line as a header only if the part before the first
`:` is a valid header name. HTTP calls the allowed characters a **token**:
letters, digits and the symbols in `TOKEN_SYMBOLS`. That excludes spaces, so
a line like `Note to self: …` inside the headers isn't mistaken for a header
name with a space in it. It's the same rule the HTTP dissector applies
(chapter 15).

`header` then cuts the line into three pieces:

```text
Authorization: Basic YWxpY2U6aHVudGVyMg==
└─ Header ──┘└┬┘└────────── Secret ─────────┘
           Plain ": "
```

The value starts at the first character after the colon that isn't `:` or a
space. If there isn't one (`X-Empty:`), `map_or(end, …)` puts the value at
the end of the line, and the empty value piece is dropped by `push`.

The four secret headers carry credentials: `Authorization` and
`Proxy-Authorization` hold passwords or tokens (Basic authentication is just
Base64, readable by anyone), and `Cookie` and `Set-Cookie` hold session
identifiers, which let whoever has them act as the logged-in user. Header
names are case-insensitive in HTTP, so the comparison uses
`eq_ignore_ascii_case`.

## Forms and query strings

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L190-L223"><code>src/render/highlight.rs</code></a></p>

```rust
// A urlencoded body has no raw whitespace, which keeps prose with '=' unmarked.
fn is_form_line(line: &str) -> bool {
    line.contains('=') && !line.contains(char::is_whitespace)
}

fn pairs(pieces: &mut Pieces, text: &str, start: usize, end: usize, keywords: &Keywords) {
    let mut pair_start = start;
    while pair_start <= end {
        let pair_end = text[pair_start..end]
            .find('&')
            .map_or(end, |at| pair_start + at);
        match text[pair_start..pair_end].find('=') {
            Some(at) => {
                let eq = pair_start + at;
                pieces.push(Mark::Key, pair_start, eq);
                pieces.push(Mark::Plain, eq, eq + 1);
                let mark = if is_secret_key(&text[pair_start..eq], keywords) {
                    Mark::Secret
                } else {
                    Mark::Plain
                };
                pieces.push(mark, eq + 1, pair_end);
            }
            None => pieces.push(Mark::Plain, pair_start, pair_end),
        }
        pieces.push(Mark::Plain, pair_end, (pair_end + 1).min(end));
        pair_start = pair_end + 1;
    }
}

// A key such as `pa%73s` only shows its keyword once decoded.
fn is_secret_key(key: &str, keywords: &Keywords) -> bool {
    keywords.found_in(key) || (key.contains('%') && keywords.found_in(&urldecode(key.as_bytes())))
}
```

**Which lines are forms.** A urlencoded body encodes spaces as `+` or `%20`
(chapter 16), so it never contains a raw space. Requiring an `=` and no
whitespace marks `user=bob&password=hunter2` as a form and leaves prose such
as `x = password = y` alone. Unlike the `form` dissector, this check doesn't
need a `Content-Type` header: the stream box shows text from many packets,
and the header may have been in an earlier one, or cut off.

**Splitting into pairs.** `pairs` walks from `start` to `end`, one pair at a
time:

```text
pair_start ─▶ find '&' ─▶ pair_end
              in the pair, find '=':
                found:   Key [pair_start, eq)   Plain "="   Plain or Secret (eq, pair_end)
                none:    Plain [pair_start, pair_end)        (a key without "=")
              the "&" itself: Plain [pair_end, pair_end + 1), cut at end
pair_start = pair_end + 1
```

The loop condition is `pair_start <= end`, with `<=`, not `<`. A pair can be
empty, and the last one must still be handled: in `a=1&`, the text after the
final `&` is an empty pair. With `<`, an input ending exactly at `end` would
skip it; with `<=`, the empty pair is visited, pushes only empty ranges
(dropped), and the loop ends with `pair_start = end + 1`. The `.min(end)` on
the `&` piece stops the last pair, which has no `&`, from pushing a byte
past the end.

Only the **first** `=` in a pair separates key from value: `a=b=c` has key
`a` and value `b=c`, the same as the form dissector.

**Which values are secret.** A value is marked `Secret` when its key
contains a keyword, checked by `is_secret_key`:

- `keywords.found_in(key)` looks for any keyword inside the key, ignoring
  case. With the built-in keywords, `password`, `PWD`, `access_token`,
  `client_secret`, `apiKey` and `auth` all match, so their values are
  marked.
- If the key contains `%`, it's checked again after
  `dissect::urldecode` (chapter 16). A key written `pa%73s` decodes to
  `pass`; a sender, or an attacker, could encode a key this way and it would
  otherwise slip past. This check was added in v0.2.1. The `%` test first
  skips the decoding for the common case of a key without escapes.

Matching inside words gives some false positives: `author=me` contains
`auth`, so `me` is marked. That's deliberate. Missing a real secret is
worse than marking a harmless value, and the user sees exactly why it was
marked: the keyword inside the key is highlighted too.

## Laying keywords over the marks

So far each byte has one mark from the structure. Keywords are a second,
independent layer: think of the pieces as a row of coloured segments, and
each keyword hit as a range to repaint yellow. Where a hit falls inside a
segment, that segment is cut into up to three parts. The keywords are found
in the whole text, independently of the structure, and then laid over the
pieces:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L105-L136"><code>src/render/highlight.rs</code></a></p>

```rust
// Re-marks the parts of `pieces` covered by `hits` as found, keeping the rest.
fn found(pieces: Pieces, hits: &[(usize, usize)]) -> Pieces {
    if hits.is_empty() {
        return pieces;
    }
    let mut out = Pieces { ranges: Vec::new() };
    let mut next = 0;
    for (mark, start, end) in pieces.ranges {
        let mut at = start;
        while at < end {
            while hits.get(next).is_some_and(|&(_, hit_end)| hit_end <= at) {
                next += 1;
            }
            match hits.get(next) {
                Some(&(hit_start, hit_end)) if hit_start < end => {
                    if hit_start > at {
                        out.push(mark, at, hit_start);
                        at = hit_start;
                    }
                    let stop = hit_end.min(end);
                    out.push(Mark::Found, at, stop);
                    at = stop;
                }
                _ => {
                    out.push(mark, at, end);
                    at = end;
                }
            }
        }
    }
    out
}
```

Both lists are sorted by position and don't overlap within themselves, so
`found` walks them together in one pass, like merging two sorted lists. `at`
is the position in the current piece; `next` is the first hit that hasn't
ended before `at`.

For each part of a piece:

1. Skip hits that end at or before `at`; they're behind us.
2. If the next hit starts inside this piece (`hit_start < end`):
   - push the piece's own mark up to the hit, if the hit starts later;
   - push `Found` from there to the end of the hit, or the end of the piece,
     whichever comes first.
3. Otherwise push the rest of the piece with its own mark.

A hit can cross piece boundaries. `hit_end.min(end)` cuts it at the end of
the current piece, and the next piece picks up the rest, because step 1 won't
skip a hit that hasn't ended yet. Since `out.push` merges neighbours with the
same mark, a keyword split across two pieces comes out as one `Found` piece.

Trace with one hit, `pass` at 47..51, over the pieces from the trace above:

```text
piece            at   next hit     action
───────────────  ───  ───────────  ─────────────────────────────────
Plain 42..47     42   (47,51)      47 < 47? no ─▶ push Plain 42..47
Key   47..55     47   (47,51)      starts here ─▶ push Found 47..51, at = 51
                 51   skip (51≤51) no more hits ─▶ push Key 51..55
Plain 55..56     55   none         push Plain 55..56
Secret 56..63    56   none         push Secret 56..63
```

Every piece is pushed whole or in parts that cover it exactly, so `found`
keeps the contract too. Found wins over every other mark, including Secret:
the user asked for these words specifically.

The `if hits.is_empty()` check at the top returns the pieces unchanged in the
common case of text with no keyword in it, without building a new list.

## `Keywords`

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/keywords.rs#L9-L33"><code>src/render/keywords.rs</code></a></p>

```rust
/// Keywords every capture starts with: common names of credential fields.
pub const BUILTIN_KEYWORDS: [&str; 7] = [
    "pass", "pwd", "token", "secret", "apikey", "api_key", "auth",
];
/// Most keywords yeyo holds, built-in ones included.
pub const MAX_KEYWORDS: usize = 100_000;
/// Longest keyword, in bytes.
pub const MAX_KEYWORD_LEN: usize = 64;
/// Largest keywords file `--keywords-file` reads, in bytes.
pub const MAX_KEYWORDS_FILE_BYTES: u64 = 10 * 1024 * 1024;

const COMMENT: char = '#';

/// Words highlighted wherever they appear in payload text.
///
/// Starts with [`BUILTIN_KEYWORDS`]; [`add_list`](Self::add_list) and
/// [`add_file`](Self::add_file) add more. Words are lowercased and kept once
/// each. Matching ignores ASCII case and finds a keyword inside longer words
/// too. When a keyword is part of a form or query key, that key's value is
/// also marked as a secret.
#[derive(Debug, Clone)]
pub struct Keywords {
    words: Vec<String>,
    matcher: AhoCorasick,
}
```

The seven built-in keywords are short stems of common credential field
names: `pass` matches `password`, `passwd` and `passphrase`; `token` matches
`access_token` and `csrf_token`; `auth` matches `auth`, `oauth` and
`authorization`. The user adds more with `-k pin,otp` or a file with
`-K words.txt`.

`Keywords` stores the words twice: as a list, in the order they were added,
for showing them; and compiled into a **matcher** for finding them.

### Aho-Corasick

`AhoCorasick` comes from the `aho-corasick` crate. It implements the
Aho-Corasick algorithm (named after Alfred Aho and Margaret Corasick, who
published it in 1975), which finds every occurrence of **many** words in a
text in **one** pass over the text.

You don't need to know how it works inside to use it; yeyo only calls two
of its methods. But the idea is short enough to sketch. The simple way to
find 1000 keywords in a payload is to search for each one in turn: 1000
passes over the text. The matcher instead builds, once, an
automaton (a state machine) from all the words together. Its states are the
prefixes of the words, so words that start the same way share states:

```text
words: pass, pwd, auth          (state names are the prefix read so far)

 start ─p─▶ p ─a─▶ pa ─s─▶ pas ─s─▶ pass  ✔
            │
            └─w─▶ pw ─d─▶ pwd  ✔
 start ─a─▶ a ─u─▶ au ─t─▶ aut ─h─▶ auth  ✔
```

Reading the text one byte at a time, it follows the edge for that byte. When
there's no edge, it falls back to the longest state that is still a suffix of
what it has read, so it never re-reads text. The time to scan a payload
depends on the payload's length and the number of matches, not on how many
keywords there are. yeyo allows up to 100,000 keywords, and runs the matcher
on every packet shown, so this is what makes a large list usable.

`ascii_case_insensitive(true)` makes the automaton match `PASS`, `Pass` and
`pass` alike, without lowercasing every payload first.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/keywords.rs#L107-L129"><code>src/render/keywords.rs</code></a></p>

```rust
    /// Whether `text` contains a keyword, ignoring ASCII case.
    pub(super) fn found_in(&self, text: &str) -> bool {
        self.matcher.is_match(text)
    }

    /// Byte ranges of every keyword occurrence in `text`, sorted and merged
    /// where they overlap or touch.
    pub(super) fn occurrences(&self, text: &str) -> Vec<(usize, usize)> {
        let mut hits: Vec<(usize, usize)> = self
            .matcher
            .find_overlapping_iter(text)
            .map(|hit| (hit.start(), hit.end()))
            .collect();
        hits.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in hits {
            match merged.last_mut() {
                Some((_, last_end)) if start <= *last_end => *last_end = (*last_end).max(end),
                _ => merged.push((start, end)),
            }
        }
        merged
    }
```

`found_in` only asks "is there any keyword in this?", which `is_match`
answers by stopping at the first match. `is_secret_key` uses it on keys.

`occurrences` needs every match, including ones that overlap. With the
keywords `pa` and `am` in `xpamx`, a matcher that skipped overlaps would
report `pa` and miss `am`. `find_overlapping_iter` reports both. Then the
hits are sorted and **merged** where they overlap or touch:

```text
text      x p a m x            keywords pa, am
hits          [1,3)  [2,4)
sorted        (1,3), (2,4)
merge         (1,3); 2 ≤ 3 ─▶ extend to max(3,4) = 4 ─▶ (1,4)
result        "pam" is one Found piece
```

`sort_unstable` sorts without keeping the original order of equal elements,
which doesn't matter for plain numbers, and is faster than `sort`. The tuples
sort by start first, then by end. `found` relies on the result: sorted, and
with no two ranges overlapping.

### Adding keywords

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/keywords.rs#L52-L105"><code>src/render/keywords.rs</code></a></p>

```rust
    /// Adds the keywords in a comma-separated list such as `"pam, boom"`.
    /// Spaces around each keyword are ignored.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Keywords`] if a keyword is empty or invalid (see
    /// [`add_file`](Self::add_file)), or the total would pass
    /// [`MAX_KEYWORDS`]. Nothing is added then.
    pub fn add_list(&mut self, list: &str) -> Result<(), YeyoError> {
        let mut words = Vec::new();
        for (index, word) in list.split(',').map(str::trim).enumerate() {
            let place = format!("keyword {}", index + 1);
            if word.is_empty() {
                return Err(invalid(format!("{place} is empty")));
            }
            words.push(checked(word, &place)?);
        }
        self.extend(words)
    }

    /// Adds the keywords in a file: one per line, with blank lines and lines
    /// starting with `#` skipped and spaces at both ends trimmed.
    ///
    /// # Errors
    ///
    /// [`YeyoError::Keywords`] if the file can't be read, is larger than
    /// [`MAX_KEYWORDS_FILE_BYTES`] or isn't UTF-8; if a keyword is longer than
    /// [`MAX_KEYWORD_LEN`] or has characters other than printable ASCII
    /// without `=` and `&`; or if the total would pass [`MAX_KEYWORDS`].
    /// Nothing is added then.
    pub fn add_file(&mut self, path: &Path) -> Result<(), YeyoError> {
        let name = path.display();
        let file = File::open(path).map_err(|e| invalid(format!("cannot read {name}: {e}")))?;
        let mut text = String::new();
        // Read one byte past the limit to tell a full-size file from a larger one.
        file.take(MAX_KEYWORDS_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| invalid(format!("cannot read {name}: {e}")))?;
        if text.len() as u64 > MAX_KEYWORDS_FILE_BYTES {
            return Err(invalid(format!(
                "{name} is larger than {} MiB",
                MAX_KEYWORDS_FILE_BYTES / 1024 / 1024
            )));
        }
        let mut words = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let word = line.trim();
            if word.is_empty() || word.starts_with(COMMENT) {
                continue;
            }
            words.push(checked(word, &format!("{name} line {}", index + 1))?);
        }
        self.extend(words)
    }
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/keywords.rs#L194-L215"><code>src/render/keywords.rs</code></a></p>

```rust
// The keyword lowercased, if it is short enough and made of allowed bytes.
fn checked(word: &str, place: &str) -> Result<String, YeyoError> {
    if word.len() > MAX_KEYWORD_LEN {
        return Err(invalid(format!(
            "{place} is longer than {MAX_KEYWORD_LEN} bytes"
        )));
    }
    // '=' and '&' separate form keys from values, so a key can never contain them.
    if !word
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'=' && byte != b'&')
    {
        return Err(invalid(format!(
            "{place} may only use printable ASCII without spaces, '=' or '&'"
        )));
    }
    Ok(word.to_ascii_lowercase())
}

fn invalid(reason: String) -> YeyoError {
    YeyoError::Keywords(reason)
}
```

Both ways of adding words check every word before adding any, and say where
the bad one is: `keyword 2` in a `-k` list, or `words.txt line 14` in a file.

**The limits, and what each one protects against:**

| Limit                     | Value     | Without it                                                  |
|---------------------------|-----------|-------------------------------------------------------------|
| `MAX_KEYWORD_LEN`         | 64 bytes  | a single huge "word" would make the keywords box and list unusable |
| `MAX_KEYWORDS`            | 100,000   | the matcher's memory and build time grow with the total length of all words |
| `MAX_KEYWORDS_FILE_BYTES` | 10 MiB    | `-K /dev/zero` or a mistyped path to a disk image would read until memory ran out |

**Reading at most 10 MiB.** `file.take(n)` wraps the file in a reader that
stops after `n` bytes, so `read_to_string` can't read more than that,
whatever the file is. It reads one byte **more** than the limit: if the
result is longer than the limit, the file was too large. A file of exactly
10 MiB is accepted; reading exactly the limit couldn't tell it apart from a
larger file cut short. `read_to_string` also fails on invalid UTF-8, which
gives the "cannot read … stream did not contain valid UTF-8" error.

**Allowed characters.** `is_ascii_graphic` accepts the printable ASCII
characters from `!` to `~`: no spaces, no control characters, nothing
outside ASCII. Then `=` and `&` are excluded: a keyword is often used to find
form keys, and a key can never contain those two, because they are the form's
separators. A keyword with them could never mark a key. Keeping keywords to
printable ASCII also makes them safe to draw in the keywords box as they are,
and one byte per column, which `list_width` (chapter 22) relies on.

**Lowercase.** `to_ascii_lowercase` stores `PIN` as `pin`. Matching ignores
case anyway; lowercasing means `-k PIN,pin` stores one word, not two.

### All or nothing

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/keywords.rs#L131-L152"><code>src/render/keywords.rs</code></a></p>

```rust
    fn extend(&mut self, new: Vec<String>) -> Result<(), YeyoError> {
        let mut words = self.words.clone();
        let mut seen: HashSet<String> = words.iter().cloned().collect();
        for word in new {
            if seen.insert(word.clone()) {
                if words.len() == MAX_KEYWORDS {
                    return Err(invalid(format!("more than {MAX_KEYWORDS} keywords")));
                }
                words.push(word);
            }
        }
        *self = Self::build(words)?;
        Ok(())
    }

    fn build(words: Vec<String>) -> Result<Self, YeyoError> {
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&words)
            .map_err(|e| invalid(e.to_string()))?;
        Ok(Self { words, matcher })
    }
```

`extend` builds the new list on a **copy** and replaces `self` only at the
end, after everything succeeded. If a word fails a check, or the count
passes the limit, or the matcher can't be built, the function returns before
`*self = …`, and the keywords are exactly as they were. That's what the
documentation means by "Nothing is added then".

A `HashSet` (a set backed by a hash table) remembers the words already in
the list. `seen.insert(word)` returns `true` only if the word wasn't there,
so duplicates are skipped in one step, and the count only checks real
additions. Order is kept by the `Vec`: built-in words first, then the user's
in the order given.

The matcher is rebuilt from scratch with every addition. An Aho-Corasick
automaton can't have words added after it's built. Keywords are only added
at startup, at most twice (`-k`, then `-K`), so rebuilding costs nothing
that matters.

### `Default`, `PartialEq` and `FromStr`

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/keywords.rs#L155-L192"><code>src/render/keywords.rs</code></a></p>

```rust
impl Default for Keywords {
    /// The built-in keywords only.
    fn default() -> Self {
        let words: Vec<String> = BUILTIN_KEYWORDS
            .iter()
            .map(|word| word.to_string())
            .collect();
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&words)
            .expect("seven short built-in keywords always fit the matcher");
        Self { words, matcher }
    }
}

impl PartialEq for Keywords {
    fn eq(&self, other: &Self) -> bool {
        self.words == other.words
    }
}

impl Eq for Keywords {}

impl FromStr for Keywords {
    type Err = YeyoError;

    /// The built-in keywords plus a comma-separated list, as
    /// [`add_list`](Keywords::add_list) reads it.
    ///
    /// # Errors
    ///
    /// As [`add_list`](Keywords::add_list).
    fn from_str(list: &str) -> Result<Self, Self::Err> {
        let mut keywords = Self::default();
        keywords.add_list(list)?;
        Ok(keywords)
    }
}
```

**`Default`** can't return a `Result`; the trait's signature is fixed. Building
a matcher can fail in general, when the words are too large for its
internal limits, but these seven short words are fixed in the program and
never come near them. So `expect` is used here, with a message saying why it
can't fail. Chapter 4's rule is about input that can be wrong; this input is
a constant, and the test suite builds it on every run.

**`PartialEq` by hand.** `#[derive(PartialEq)]` would compare every field,
and `AhoCorasick` doesn't implement `PartialEq`, so the derive wouldn't
compile. Two `Keywords` are equal when their word lists are, because the
matcher is built from the list. The tests use this to check that a failed
`add_file` left the keywords unchanged. **`Eq`** has no methods; implementing
it promises that equality is reflexive (a value always equals itself), which
holds for lists of strings.

**`FromStr`** is the trait behind `str::parse`. Implementing it lets any code
write `"pin,otp".parse::<Keywords>()`, and that's how the `-k` option is
read. `main.rs` passes clap a small function:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/main.rs#L192-L194"><code>src/main.rs</code></a></p>

```rust
fn parse_keywords(list: &str) -> Result<Keywords, String> {
    list.parse().map_err(|e: YeyoError| e.to_string())
}
```

The argument is declared with `value_parser = parse_keywords`, so clap
calls it while parsing the command line and reports a failure the way it
reports any bad argument, with exit code 2:

```text
$ yeyo -k 'pin='
error: invalid value 'pin=' for '--keywords <LIST>': invalid keywords: keyword 1 may only use printable ASCII without spaces, '=' or '&'

For more information, try '--help'.
```

The file given with `-K` is read later, in `run` (chapter 4), before the
capture is opened. A bad file is an ordinary `YeyoError`, printed by `main`
with exit code 1:

```text
$ yeyo -K big.txt
yeyo: invalid keywords: big.txt is larger than 10 MiB
```

## From marks to colours

The view turns marks into ratatui styles in `tui.rs`. The stream box holds
text from both sides of a conversation, each piece tagged with its `Side`
(chapter 24), so a mark is combined with the side:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/tui.rs#L489-L535"><code>src/render/tui.rs</code></a></p>

```rust
fn side_style(side: Option<Side>) -> Style {
    match side {
        Some(Side::Client) => theme::CLIENT,
        Some(Side::Server) => theme::SERVER,
        None => Style::new(),
    }
}

type Tag = (Option<Side>, Mark);

fn marked<'a>(parts: &[(Option<Side>, &'a str)], keywords: &Keywords) -> Vec<(Tag, &'a str)> {
    let mut out = Vec::new();
    let mut previous: Option<(Option<Side>, &str)> = None;
    for &(side, text) in parts {
        // Start the other side's text on a fresh row, without changing the stored stream.
        if let Some((last_side, last_text)) = previous
            && last_side != side
            && !last_text.ends_with('\n')
        {
            out.push(((last_side, Mark::Plain), "\n"));
        }
        out.extend(
            marks(text, keywords)
                .into_iter()
                .map(|(mark, piece)| ((side, mark), piece)),
        );
        previous = Some((side, text));
    }
    out
}

fn styled_row(row: Vec<(Tag, String)>) -> Line<'static> {
    let spans: Vec<Span> = row
        .into_iter()
        .map(|((side, mark), text)| Span::styled(text, mark_style(side, mark)))
        .collect();
    Line::from(spans)
}

fn mark_style(side: Option<Side>, mark: Mark) -> Style {
    match mark {
        Mark::Plain => side_style(side),
        Mark::Method | Mark::Header | Mark::Key => side_style(side).add_modifier(theme::KEYWORD),
        Mark::Secret => theme::SECRET,
        Mark::Found => theme::FOUND,
    }
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/theme.rs#L28-L38"><code>src/render/theme.rs</code></a></p>

```rust
// Muted 256-colour tones, easy on the eyes over long reads.
pub(super) const CLIENT: Style = Style::new().fg(Color::Indexed(180));
pub(super) const SERVER: Style = Style::new().fg(Color::Indexed(110));
pub(super) const KEYWORD: Modifier = Modifier::BOLD;
pub(super) const SECRET: Style = Style::new()
    .fg(Color::Indexed(222))
    .add_modifier(Modifier::BOLD.union(Modifier::UNDERLINED));
pub(super) const FOUND: Style = Style::new()
    .fg(Color::Black)
    .bg(Color::Indexed(228))
    .add_modifier(Modifier::BOLD);
```

The drawing pipeline for the stream box is three steps:

```text
stream parts           [(Some(Client), "POST …"), (Some(Server), "HTTP/1.1 302 …")]
   │ marked             marks() on each part, tag = (side, mark)
   ▼
tagged pieces          [((Client, Method), "POST"), ((Client, Plain), " /login …"), …]
   │ wrap_tagged        rows of the box's width, tags kept (chapter 21)
   ▼
rows of tagged pieces
   │ styled_row         each piece becomes a Span with mark_style(side, mark)
   ▼
Lines for ratatui
```

`type Tag = (Option<Side>, Mark);` is a **type alias**: a second name for an
existing type, so signatures stay short. It's the `T` that `wrap_tagged` is
generic over.

| Mark                       | Style                                                  |
|----------------------------|--------------------------------------------------------|
| Plain                      | the side's colour: client or server                    |
| Method, Header, Key        | the side's colour, bold                                 |
| Secret                     | gold, bold and underlined, whichever side sent it       |
| Found                      | black on yellow, bold                                  |

Structure marks only add bold to the side's colour, so the user can still
see who sent the line. Secrets and keywords replace it, because they need to
stand out more than the side does. Secrets are also **underlined**, so they
stay distinct on terminals where colours are changed or missing.

**A new row when the side changes.** Text from one side often doesn't end
with a newline: a form body ends with its last value. If the server's reply
followed directly, the stream box would show
`user=bob&password=hunter2HTTP/1.0 501 …` on one row. `marked` inserts a
`"\n"` piece between two parts from different sides when the earlier one
didn't end in a newline. The piece is a `&'static str`, which can be used
wherever a `&'a str` is expected. It's added only to what's drawn: the stored
stream, and `View::stream()`, still hold the text exactly as received.

## The keyword list

With many keywords, the box beside the filter bar shows only the first few.
`w` opens a list of all of them:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/wordlist.rs#L15-L86"><code>src/render/wordlist.rs</code></a></p>

```rust
/// The scrollable list of every keyword, opened with `w`.
#[derive(Debug, Default)]
pub(super) struct WordList {
    selected: usize,
    // Set while drawing, which only borrows the list, and read by the keys.
    top: Cell<usize>,
    page: Cell<usize>,
}

impl WordList {
    pub(super) fn up(&mut self, rows: usize) {
        self.selected = self.selected.saturating_sub(rows);
    }

    pub(super) fn down(&mut self, rows: usize, count: usize) {
        self.selected = self
            .selected
            .saturating_add(rows)
            .min(count.saturating_sub(1));
    }

    pub(super) fn first(&mut self) {
        self.selected = 0;
    }

    pub(super) fn last(&mut self, count: usize) {
        self.selected = count.saturating_sub(1);
    }

    /// Rows shown at once, as of the last draw.
    pub(super) fn page(&self) -> usize {
        self.page.get().max(1)
    }

    pub(super) fn draw(&self, frame: &mut Frame, keywords: &Keywords) {
        let count = keywords.len();
        let area = popup_area(frame.area(), count);
        let rows = usize::from(area.height.saturating_sub(2)).max(1);
        // Scroll only as far as needed to keep the selection on screen.
        let mut top = self.top.get();
        if self.selected < top {
            top = self.selected;
        } else if self.selected >= top + rows {
            top = self.selected + 1 - rows;
        }
        top = top.min(count.saturating_sub(rows));
        self.top.set(top);
        self.page.set(rows);

        // Only the visible rows are built, so even 100,000 keywords draw quickly.
        let lines: Vec<Line> = keywords
            .iter()
            .enumerate()
            .skip(top)
            .take(rows)
            .map(|(index, word)| {
                if index == self.selected {
                    Line::styled(format!("{MARKER}{word}"), theme::SELECTED)
                } else {
                    Line::from(vec![
                        Span::raw(NO_MARKER),
                        Span::styled(word.to_string(), theme::FOUND),
                    ])
                }
            })
            .collect();
        let last = (top + lines.len()).min(count);
        let title = format!("keywords {}–{last} of {count}", top + 1);
        frame.render_widget(Clear, area);
        frame.render_widget(Paragraph::new(lines).block(panel(&title)), area);
    }
}
```

`WordList` stores only the selected index. The words come from `Keywords`,
passed in when drawing, so the list can't fall out of step with them.

**Scrolling that follows the selection.** `top` is the first row shown.
Drawing moves it as little as possible to keep the selection visible:

```text
rows = 5, 100 keywords

selected 0..4    top stays 0          rows 0–4 shown
selected 5       5 ≥ 0 + 5 ─▶ top = 5 + 1 − 5 = 1    rows 1–5, selection at the bottom
selected 3 (↑ back up)   3 < top? no (top 1) ─▶ stays   rows 1–5
selected 0 (Home)        0 < 1 ─▶ top = 0            rows 0–4
```

`top.min(count.saturating_sub(rows))` stops the list scrolling past its end,
so the last page is always full. Like the stream box, `top` and `page` are
`Cell`s: drawing works them out, and the key handler reads `page` for PgUp
and PgDn.

**Only the visible rows are built.** `.skip(top).take(rows)` on the iterator
means a list of 100,000 keywords creates only as many `Line`s as fit on the
screen, not 100,000. The title says which rows are shown, such as
`keywords 41–58 of 100000`; `last` is capped at `count`, so the seven
built-in keywords show `keywords 1–7 of 7`.

**`Clear`** is a ratatui widget that blanks its area. Drawing it first stops
the stream text underneath from showing through the gaps in the list.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/wordlist.rs#L88-L108"><code>src/render/wordlist.rs</code></a></p>

```rust
fn popup_area(screen: Rect, rows: usize) -> Rect {
    let width = percent(screen.width, WIDTH_PERCENT)
        .max(MIN_WIDTH)
        .min(screen.width);
    let height = u16::try_from(rows)
        .unwrap_or(u16::MAX)
        .saturating_add(2)
        .min(percent(screen.height, HEIGHT_PERCENT));
    let [area] = Layout::horizontal([Constraint::Length(width)])
        .flex(Flex::Center)
        .areas(screen);
    let [area] = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas(area);
    area
}

fn percent(cells: u16, percent: u16) -> u16 {
    let part = u32::from(cells) * u32::from(percent) / 100;
    u16::try_from(part).unwrap_or(cells)
}
```

The pop-up is half the screen wide but at least 30 columns (and never wider
than the screen), and as tall as the list plus its two border rows, up to
80% of the screen. `Flex::Center` places the single area in the middle of
the space instead of at the start. `percent` multiplies in `u32`, because
`u16::MAX * 80` would overflow a `u16`.

## Tests

The highlighter tests check marks, not colours, through three small helpers:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/render/highlight.rs#L5-L57"><code>tests/render/highlight.rs</code></a></p>

```rust
fn marks(text: &str) -> Vec<(Mark, &str)> {
    yeyo::render::marks(text, &Keywords::default())
}

fn with<'a>(text: &'a str, list: &str) -> Result<Vec<(Mark, &'a str)>, YeyoError> {
    Ok(yeyo::render::marks(text, &list.parse()?))
}

fn only(pieces: &[(Mark, &str)], mark: Mark) -> Vec<String> {
    pieces
        .iter()
        .filter(|(got, _)| *got == mark)
        .map(|(_, piece)| piece.to_string())
        .collect()
}

fn joined(pieces: &[(Mark, &str)]) -> String {
    pieces.iter().map(|(_, text)| *text).collect()
}

fn marked(text: &str, mark: Mark) -> Vec<String> {
    only(&marks(text), mark)
}

#[test]
fn test_marks_request_line_ok() {
    assert_eq!(
        marks("GET /index.html HTTP/1.1"),
        [
            (Mark::Method, "GET"),
            (Mark::Plain, " /index.html HTTP/1.1")
        ]
    );
}

#[test]
fn test_marks_every_method_ok() {
    for method in [
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
    ] {
        let line = format!("{method} / HTTP/1.1");
        assert_eq!(marked(&line, Mark::Method), [method]);
    }
}

#[test]
fn test_marks_status_line_ok() {
    assert_eq!(
        marks("HTTP/1.1 404 Not Found"),
        [(Mark::Method, "HTTP/1.1 404"), (Mark::Plain, " Not Found")]
    );
    assert_eq!(marked("HTTP/1.0 200", Mark::Method), ["HTTP/1.0 200"]);
}
```

`marked(text, Mark::Secret)` reads as "the pieces of `text` marked secret",
which keeps each assertion to one line. The second status-line assertion is
the `bytes.get(12)` is `None` case: a status line with nothing after the
code.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/render/highlight.rs#L118-L169"><code>tests/render/highlight.rs</code></a></p>

```rust
#[test]
fn test_marks_form_body_ok() {
    let text = "POST /login HTTP/1.1\nContent-Type: x\n\nuser=bob&password=hunter2&remember=1";

    assert_eq!(marked(text, Mark::Key), ["user", "word", "remember"]);
    assert_eq!(marked(text, Mark::Found), ["pass"]);
    assert_eq!(marked(text, Mark::Secret), ["hunter2"]);
}

#[test]
fn test_marks_secret_key_names_ignore_case_ok() {
    let text = "a=1&Password=x1&PWD=x2&passwd=x3&access_token=x4&client_secret=x5&apiKey=x6&api_key=x7&auth=x8&author=me";

    assert_eq!(
        marked(text, Mark::Secret),
        ["x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "me"]
    );
}

#[test]
fn test_marks_query_string_ok() {
    let text = "GET /cb?code=1&token=abc HTTP/1.1";

    assert_eq!(marked(text, Mark::Key), ["code"]);
    assert_eq!(marked(text, Mark::Found), ["token"]);
    assert_eq!(marked(text, Mark::Secret), ["abc"]);
    assert_eq!(joined(&marks(text)), text);
}

#[test]
fn test_marks_empty_and_missing_values_ok() {
    let text = "password=&token&=v&&a=b=c";

    assert_eq!(marked(text, Mark::Key), ["word", "a"]);
    assert_eq!(marked(text, Mark::Found), ["pass", "token"]);
    assert_eq!(marked(text, Mark::Secret), Vec::<String>::new());
    assert_eq!(joined(&marks(text)), text);
}

#[test]
fn test_marks_prose_with_equals_is_plain_ok() {
    let text = "x = password = y";

    assert_eq!(
        marks(text),
        [
            (Mark::Plain, "x = "),
            (Mark::Found, "pass"),
            (Mark::Plain, "word = y")
        ]
    );
}
```

- **The form body** is the trace from earlier in this chapter, with a third
  pair: the key `password` comes out as `Found "pass"` plus `Key "word"`.
- **The case test** lists one key per built-in keyword in mixed case, plus
  `author`, which documents the deliberate false positive.
- **Empty and missing values** packs five edge cases into one string:
  `password=` has an empty value (no `Secret` piece, because empty pieces are
  dropped), `token` has no `=` at all (plain, though the keyword is still
  found), `=v` has an empty key, `&&` is an empty pair, and `a=b=c` splits at
  the first `=`. The final assertion checks the contract held through all of
  them.
- **Prose** has spaces, so it isn't a form: no keys, but the keyword is
  still found.

The contract itself is checked on a list of awkward inputs:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/render/highlight.rs#L186-L238"><code>tests/render/highlight.rs</code></a></p>

```rust
#[test]
fn test_marks_always_rejoin_to_input_ok() {
    let samples = [
        "",
        "\n",
        "\n\n\n",
        "&&&",
        "===",
        "?",
        "GET ?",
        "GET /?",
        "GET /?& HTTP/1.1",
        "GET /a?b=c",
        "POST / HTTP/1.1\nCookie: a\n\npass=1\nGET / HTTP/1.1\nAuthorization: b",
        "HTTP/1.1 200 OK\n\n\nk=v",
        "日本=語&pass=..&\n",
    ];
    for text in samples {
        let pieces = marks(text);
        assert_eq!(joined(&pieces), text, "text {text:?}");
        assert!(
            pieces.iter().all(|(_, piece)| !piece.is_empty()),
            "text {text:?}"
        );
        assert!(
            pieces.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "text {text:?}: {pieces:?}"
        );
    }
}

#[test]
fn test_keywords_found_anywhere_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("GET /pam HTTP/1.1\nHost: boom.io\n\nhello pam", "pam,boom")?;
    assert_eq!(only(&pieces, Mark::Found), ["pam", "boom", "pam"]);
    assert_eq!(only(&pieces, Mark::Method), ["GET"]);
    Ok(())
}

#[test]
fn test_keywords_any_case_inside_words_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("SPAM and Pamphlet", "PAM")?;
    assert_eq!(only(&pieces, Mark::Found), ["PAM", "Pam"]);
    Ok(())
}

#[test]
fn test_keywords_overlapping_merge_ok() -> Result<(), Box<dyn Error>> {
    assert_eq!(only(&with("xpamx", "pa,am")?, Mark::Found), ["pam"]);
    assert_eq!(only(&with("aaa b", "aa")?, Mark::Found), ["aaa"]);
    assert_eq!(only(&with("pampam", "pam")?, Mark::Found), ["pampam"]);
    Ok(())
}
```

The rejoin test checks all three properties `Pieces::push` and `found`
guarantee: the pieces join back, none is empty, and no two neighbours share a
mark (`windows(2)` gives every adjacent pair). The samples are built to hit
edges: a lone `?`, a query that's only `&`, a start line with a missing
target, two messages in a row, three blank lines after a status line, and
multi-byte characters next to `=`.

The overlap test has three cases: two different keywords overlapping
(`pa`, `am`), one keyword overlapping itself (`aa` in `aaa`, found at 0 and
1), and two hits that only touch (`pam` at 0..3 and 3..6), merged because
`start <= *last_end` includes equality.

The encoded-key tests from v0.2.1:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/render/highlight.rs#L320-L348"><code>tests/render/highlight.rs</code></a></p>

```rust
#[test]
fn test_marks_encoded_secret_key_ok() {
    let text = "user=bob&pa%73s=hunter2&%70wd=x2&page=2";

    assert_eq!(marked(text, Mark::Key), ["user", "pa%73s", "%70wd", "page"]);
    assert_eq!(marked(text, Mark::Secret), ["hunter2", "x2"]);
}

#[test]
fn test_marks_encoded_query_key_ok() {
    let text = "GET /login?user=bob&%74oken=abc HTTP/1.1";

    assert_eq!(marked(text, Mark::Secret), ["abc"]);
}

#[test]
fn test_keywords_encoded_key_value_secret_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("my_p%69n=4321&page=2", "pin")?;
    assert_eq!(only(&pieces, Mark::Secret), ["4321"]);
    Ok(())
}

#[test]
fn test_marks_encoded_plain_key_not_secret_ok() {
    let text = "na%6De=bob&c%69ty=oslo&bad%zz=1";

    assert!(marked(text, Mark::Secret).is_empty());
    assert_eq!(joined(&marks(text)), text);
}
```

The encoded keys are shown as typed: `pa%73s` is one `Key` piece, because the
keyword `pass` doesn't occur in the raw text. Only the decision about the
value uses the decoded form. The last test checks the other direction:
`na%6De` decodes to `name` and `c%69ty` to `city`, neither secret, and
`bad%zz` has a broken escape that `urldecode` keeps as typed.

The keyword list tests check each limit at its boundary, on both sides:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/render/keywords.rs#L100-L138"><code>tests/render/keywords.rs</code></a></p>

```rust
#[test]
fn test_keywords_bad_characters_err() {
    for list in ["my pin", "pin=", "a&b", "pin\u{7}", "pin\u{e9}"] {
        assert!(parse_err(list).contains("printable ASCII"), "list {list:?}");
    }
}

#[test]
fn test_keywords_length_boundary_ok() {
    let longest = "k".repeat(MAX_KEYWORD_LEN);
    assert!(longest.parse::<Keywords>().is_ok());
    assert_eq!(
        parse_err(&format!("{longest}k")),
        format!("keyword 1 is longer than {MAX_KEYWORD_LEN} bytes")
    );
}

#[test]
fn test_keywords_count_boundary_ok() -> Result<(), Box<dyn Error>> {
    let room = MAX_KEYWORDS - BUILTIN_KEYWORDS.len();
    let list: Vec<String> = (0..=room).map(|i| format!("k{i}")).collect();

    let full: Keywords = list[..room].join(",").parse()?;
    assert_eq!(full.len(), MAX_KEYWORDS);
    assert_eq!(
        parse_err(&list.join(",")),
        format!("more than {MAX_KEYWORDS} keywords")
    );
    Ok(())
}

#[test]
fn test_keywords_failed_list_adds_nothing_ok() -> Result<(), Box<dyn Error>> {
    let mut keywords: Keywords = "pin".parse()?;
    let before = keywords.clone();
    assert!(keywords.add_list("otp,,x").is_err());
    assert_eq!(keywords, before);
    Ok(())
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/render/keywords.rs#L210-L224"><code>tests/render/keywords.rs</code></a></p>

```rust
#[test]
fn test_keywords_file_size_boundary_ok() -> Result<(), Box<dyn Error>> {
    let limit = usize::try_from(MAX_KEYWORDS_FILE_BYTES)?;
    let mut exact = b"pin\n".to_vec();
    exact.resize(limit, b'\n');
    assert_eq!(
        words(&from_file("kw_exact", &exact)?),
        with_builtin(&["pin"])
    );

    exact.push(b'\n');
    let reason = file_err("kw_big", &exact)?;
    assert!(reason.ends_with("is larger than 10 MiB"), "{reason}");
    Ok(())
}
```

- **Bad characters**: a space, each separator, a control character (bell,
  `\u{7}`) and a non-ASCII letter (`é`).
- **Each limit at N and N + 1**: a 64-byte keyword is accepted and a 65-byte
  one rejected; exactly 100,000 keywords are accepted and one more rejected;
  a file of exactly 10 MiB is read and one byte more is refused. The
  `take(limit + 1)` trick is what the last case tests.
- **All or nothing**: `otp,,x` has an empty second entry, and the test
  checks that `otp`, which was valid, wasn't added either. This uses the
  hand-written `PartialEq`.

The test helper `file_err` (not shown) also asserts, for every failing file,
that the keywords are unchanged afterwards.

## What to take away

- `marks` says *what* each piece of text is; the view alone decides colours.
- One promise above all: the pieces join back into exactly the input. The
  highlighter can colour text, never change or hide it.
- Pieces are byte ranges until the end. `push` drops empty ones and merges
  neighbours, which is what makes the promise easy to keep.
- A small state machine follows HTTP's shape line by line: start line,
  headers, blank line, body. Secret headers and form values whose key holds a
  keyword (raw or percent-decoded) are marked `Secret`.
- Keyword hits are laid over the structural marks in one merge-like pass.
  Aho-Corasick finds any number of keywords in one scan.
- Keyword lists are checked word by word, bounded at every edge, and added
  all or nothing.

## Try it

1. Mark the line `Cookie: session=abc123` when it appears between a request
   line and the blank line. And when it appears after the blank line?
2. Which pieces does `marks("user=ann&mypassword=x", &Keywords::default())`
   produce for the second pair?
3. `Pieces::push` gets `(Plain, 5, 9)` then `(Plain, 9, 12)`. What's stored?
   And then `(Secret, 12, 12)`?
4. Which of these does `-k` accept: `PIN`, `otp code`, `a=b`, `x`?
5. `-K` points at a file of exactly 10 MiB. Is it accepted? Why does the code
   read one byte more than the limit?
6. `-k pin,` (with a trailing comma). What happens, and is `pin` added?

<details>
<summary>Answers</summary>

1. Inside the headers: `Header "Cookie"`, `Plain ": "`, `Secret
   "session=abc123"`. After the blank line it's body text: no header mark.
   (It has a space, so it isn't a form line either: plain.)
2. `Key "my"`, `Found "pass"`, `Key "word"`, then `Plain "="` and
   `Secret "x"`: the keyword is inside the key, so the value is a secret.
3. One piece, `(Plain, 5, 12)`: same mark, touching, so it's extended. The
   empty `(Secret, 12, 12)` is dropped.
4. `PIN` (stored as `pin`) and `x`. `otp code` has a space; `a=b` has an `=`.
5. Yes. Reading `limit + 1` bytes is the only way to tell a file of exactly
   the limit from a larger one cut short.
6. `keyword 2 is empty`, and nothing is added: every word is checked before
   any is added.

</details>

<div class="next">

Next: [Conversations and following](conversations.md), how packets are grouped
into conversations and how one is followed.

</div>
