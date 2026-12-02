# Forms

When a web page has a login form and the user presses "Sign in", the browser
sends the fields as the body of a `POST` request, in a format called
**urlencoded**:

```text
POST /login HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 34

user=bob&pass=hunter2&note=hi+there
```

This chapter covers that format, and `dissect::form`, which decodes a body
like this into key/value pairs: `("user", "bob")`, `("pass", "hunter2")`,
`("note", "hi there")`.

## The format

The name comes from URLs (Uniform Resource Locators, web addresses), whose
query strings use the same encoding: `/search?q=rust+book&page=2`.

- **Pairs are separated by `&`**, and each pair is `key=value`.
- **A space is written `+`.**
- **Any other byte can be written `%` and two hexadecimal digits**: `%40` is
  `@` (byte `0x40`), `%26` is a literal `&`, `%3D` a literal `=`. This is
  called **percent-encoding**. Characters outside ASCII are first encoded as
  UTF-8 bytes, then each byte is percent-encoded: `é` is the two bytes
  `C3 A9`, written `%C3%A9`.

The `Content-Type` header says which format a body uses. Forms that upload
files use a different one, `multipart/form-data`; APIs usually send JSON
(JavaScript Object Notation), `application/json`. `form` only decodes
`application/x-www-form-urlencoded`.

## The code

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.0/src/dissect/form.rs"><code>src/dissect/form.rs</code></a></p>

```rust
use super::Http;

const FORM_TYPE: &str = "application/x-www-form-urlencoded";
// Bounds the work a hostile body can cause.
const MAX_PAIRS: usize = 64;

/// Decodes an `application/x-www-form-urlencoded` body into key/value pairs.
///
/// Returns `None` for any other content type. `+` and `%XX` escapes are decoded,
/// broken escapes are kept as typed, invalid UTF-8 is replaced, and at most 64
/// pairs are read.
pub fn form(http: &Http) -> Option<Vec<(String, String)>> {
    let content_type = http.content_type()?;
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(FORM_TYPE) {
        return None;
    }

    let pairs = http
        .body()
        .split(|&byte| byte == b'&')
        .filter(|pair| !pair.is_empty())
        .take(MAX_PAIRS)
        .map(|pair| {
            let (key, value) = match pair.iter().position(|&byte| byte == b'=') {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, &[][..]),
            };
            (decode(key), decode(value))
        })
        .collect();
    Some(pairs)
}
```

### Owned strings this time

Every other parser in this book returned borrowed slices. `form` returns
**`Vec<(String, String)>`**: owned strings, newly allocated. It has to.
Decoding changes the text: `hi+there` becomes `hi there`, and `x%40y`
becomes `x@y`. The decoded text doesn't exist anywhere in the payload, so
there's nothing to borrow. A `String` owns its text, and so needs no lifetime
parameter.

### Checking the content type

A `Content-Type` value can carry **parameters** after a `;`:
`application/x-www-form-urlencoded; charset=UTF-8`. The part before them is
the **media type**.

- `content_type.split(';').next()` takes the text before the first `;`, or
  the whole value if there's none. `split` always yields at least one item,
  so `unwrap_or("")` is only there to satisfy the types.
- **`trim()`** removes whitespace from both ends.
- Media types are case-insensitive, so the comparison uses
  `eq_ignore_ascii_case`, and `Application/X-WWW-Form-Urlencoded` matches.

Without a `Content-Type` header, `http.content_type()?` returns `None`, and so
does `form`: guessing the format of a body would misread JSON or binary data
as form fields.

### Splitting pairs

The body is a byte slice, `&[u8]`, and the pipeline works on bytes until each
piece is decoded:

- **`.split(|&byte| byte == b'&')`** on a slice splits it at every byte that
  matches, giving an iterator of sub-slices. (It's the slice version of
  `str::split`.)
- **`.filter(|pair| !pair.is_empty())`** drops empty pieces, from `&&` or a
  trailing `&`.
- **`.take(MAX_PAIRS)`** stops after 64 pairs. Iterators are **lazy**: nothing
  runs until `collect` asks for items, and `take` stops asking after 64. A
  body with a million pairs is never split beyond the 64th.
- **`.map(...)`** splits each pair at its **first** `=`. With no `=`, the
  whole pair is the key and the value is empty: a checkbox sent as `flag`.
  Everything after the first `=` is the value, so `a=b=c` gives `("a", "b=c")`.
- **`.collect()`** gathers the results into the `Vec` the return type names.

`&[][..]` is an empty byte slice. `&[]` alone would be a reference to an empty
**array**, a different type from the `&[u8]` slice in the other arm; `[..]`
takes a full-range slice of it, so both arms of the `match` have the same
type.

## Decoding

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.0/src/dissect/form.rs#L35-L62"><code>src/dissect/form.rs</code></a></p>

```rust
fn decode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                if let (Some(high), Some(low)) = (
                    bytes.get(i + 1).and_then(|&byte| hex(byte)),
                    bytes.get(i + 2).and_then(|&byte| hex(byte)),
                ) {
                    out.push(high << 4 | low);
                    i += 3;
                    continue;
                }
                // A broken escape is kept as typed rather than dropped.
                out.push(b'%');
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|digit| digit as u8)
}
```

`decode` works on bytes, not characters, because a percent escape produces a
**byte**, and one character can take several escapes: `%C3%A9` is two bytes
that only together form `é`. So the bytes are decoded first, and turned into
text at the end.

**`Vec::with_capacity(bytes.len())`** reserves enough memory up front.
Decoding never makes the text longer (`%40` → 1 byte, `+` → 1 byte), so the
vector never has to grow.

The loop walks the input with an index `i`, because a `%` consumes three bytes
and everything else one:

- **`+`** becomes a space.
- **`%`** followed by two hex digits becomes one byte. `bytes.get(i + 1)`
  returns `None` past the end, so a `%` at the end of the input is safe.
  **`.and_then(|&byte| hex(byte))`** applies a function that itself returns an
  `Option`, and flattens the result: `None` if the byte is missing *or* isn't
  a hex digit. The `if let` matches a tuple of both, so it requires both
  digits. **`high << 4 | low`** builds the byte: `<<` shifts the high digit
  into the upper nibble, and `|` (bitwise OR) combines it with the low one.
  Then `i += 3` skips the escape and `continue` skips the `i += 1` at the
  bottom.
- **A broken escape** (`%`, `%4`, `%zz`) keeps the `%` as typed, and the
  following characters are copied normally by the next passes. That's
  deliberate: a sniffer should show what was sent. Dropping or "fixing" the
  text would hide the evidence of a broken client or a deliberate attack.
- **Any other byte** is copied as it is. `byte => …` is a binding pattern
  that catches every remaining value.

**`hex`** converts one ASCII hex digit to its value. `char::from(byte)` turns
the byte into a character; **`to_digit(16)`** returns its value in base 16
(`'a'` and `'A'` both give 10) as a `u32`, or `None`. `digit as u8` can't lose
anything: the value is at most 15.

### Bytes to text

**`String::from_utf8_lossy(&out)`** turns the bytes into text, replacing any
invalid UTF-8 sequence with the **replacement character** `�` (U+FFFD,
written `'\u{fffd}'` in Rust). A form field can contain any bytes; `%ff` is
not valid UTF-8 on its own. A lossy conversion always succeeds, so `decode`
never fails, which matches the rest of the module: there's no error to
report, only text to show as faithfully as possible.

`from_utf8_lossy` returns a **`Cow<str>`** (clone on write): a type that is
either a borrowed `&str`, when the input was already valid and could be used
as is, or an owned `String`, when replacements had to be made. **`.into_owned()`**
gives a `String` in both cases.

### Trace

```text
decode(b"x%40y+z%4")

i   bytes[i]   action                                      out
──  ─────────  ──────────────────────────────────────────  ──────────────────
0   'x'        copy                                        x
1   '%'        '4' → 4, '0' → 0: push 4<<4 | 0 = 0x40       x@
                 i += 3 → 4
4   'y'        copy                                        x@y
5   '+'        space                                       x@y␠
6   'z'        copy                                        x@y z
7   '%'        '4' → 4, then get(9) = None: broken escape  x@y z%
                 push '%'
8   '4'        copy                                        x@y z%4
result: "x@y z%4"
```

## Where it's used

`form` is part of yeyo's public library: a program using yeyo as a library
can call it on any `Http` value. The yeyo binary itself doesn't call it. The
live view (Part VI) marks `key=value` text, and the values of keys that look
like passwords, directly in the text it shows, so it highlights form fields
in any payload, including query strings in request lines and bodies whose
`Content-Type` is missing. `form` is the strict, structured counterpart: it
only decodes bodies that declare themselves urlencoded, and returns the
decoded values.

## Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.0/tests/dissect/form.rs"><code>tests/dissect/form.rs</code></a></p>

```rust
use crate::http::parsed;
use yeyo::dissect::form;

fn form_request(content_type: &str, body: &str) -> Vec<u8> {
    format!("POST /login HTTP/1.1\r\nContent-Type: {content_type}\r\n\r\n{body}").into_bytes()
}

fn pairs(content_type: &str, body: &str) -> Option<Vec<(String, String)>> {
    let payload = form_request(content_type, body);
    form(&parsed(&payload))
}

fn pair(key: &str, value: &str) -> (String, String) {
    (key.to_string(), value.to_string())
}

#[test]
fn test_form_decodes_pairs_ok() {
    assert_eq!(
        pairs(
            "application/x-www-form-urlencoded",
            "user=bob&pw=x%40y&note=hi+there"
        ),
        Some(vec![
            pair("user", "bob"),
            pair("pw", "x@y"),
            pair("note", "hi there")
        ])
    );
}

#[test]
fn test_form_broken_percent_kept_ok() {
    assert_eq!(
        pairs("application/x-www-form-urlencoded", "a=%&b=%4&c=%zz&d=x%"),
        Some(vec![
            pair("a", "%"),
            pair("b", "%4"),
            pair("c", "%zz"),
            pair("d", "x%")
        ])
    );
}

#[test]
fn test_form_empty_key_value_and_segments_ok() {
    assert_eq!(
        pairs("application/x-www-form-urlencoded", "=v&k=&&flag&a=b=c"),
        Some(vec![
            pair("", "v"),
            pair("k", ""),
            pair("flag", ""),
            pair("a", "b=c")
        ])
    );
}

#[test]
fn test_form_other_content_type_none_err() {
    assert_eq!(pairs("application/json", "{\"a\":1}"), None);
    assert_eq!(pairs("application/x-www-form-urlencodedx", "a=1"), None);
}
```

`use crate::http::parsed;` borrows the helper from the HTTP tests in the same
test crate. `form_request` builds a whole request around the body with
`format!`, and **`.into_bytes()`** turns the `String` into its `Vec<u8>`
without copying.

- **Decoding**: `+`, a `%` escape, and plain text in one body.
- **Broken escapes**: every way an escape can be broken, a lone `%`, one
  digit, non-hex digits, and `%` at the very end, each kept as typed.
- **Odd pairs**: an empty key, an empty value, an empty segment from `&&`,
  a key with no `=`, and a value containing `=`.
- **Content types**: JSON is rejected, and so is a media type that merely
  *starts* with the form type. Comparing with `starts_with` would have
  accepted `…urlencodedx`; the test pins the comparison to equality.

Other tests in the file cover a `charset` parameter with mixed case, UTF-8
from `%C3%A9`, `%ff` becoming `\u{fffd}`, an empty body giving an empty list,
1000 pairs capped at 64, and a request with no `Content-Type` at all.

<div class="next">

This is the end of Part IV. Part V, A tiny language, builds the display
filter that uses `dissect` to match `http.request.method == POST`.

</div>
