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

It's the shortest chapter in the book, and one rule from it matters well
beyond yeyo: when input is broken, show it as it was sent. A sniffer that
"fixes" what it sees hides exactly the things a user is looking for.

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

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/form.rs"><code>src/dissect/form.rs</code></a></p>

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
            (urldecode(key), urldecode(value))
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

Each key and value goes through `urldecode`. It's public: `form` uses it, and
so does the live view's highlighter (below).

Before reading it, do one by hand. Take `x%40y+z`. Walk left to right: `x`
stays `x`; `%40` is three characters naming one byte, `0x40`, which is `@`;
`y` stays; `+` is a space; `z` stays. Result: `x@y z`. The function does
exactly that walk, plus one decision: what to do when a `%` *isn't*
followed by two hex digits.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/form.rs#L35-L67"><code>src/dissect/form.rs</code></a></p>

```rust
/// Decodes one urlencoded key or value: `+` becomes a space and `%XX` the byte
/// it names.
///
/// Broken escapes such as `%zz` are kept as typed, and invalid UTF-8 is replaced
/// with U+FFFD, so it never fails.
pub fn urldecode(bytes: &[u8]) -> String {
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

`urldecode` works on bytes, not characters, because a percent escape produces a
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
not valid UTF-8 on its own. A lossy conversion always succeeds, so `urldecode`
never fails, which matches the rest of the module: there's no error to
report, only text to show as faithfully as possible.

`from_utf8_lossy` returns a **`Cow<str>`** (clone on write): a type that is
either a borrowed `&str`, when the input was already valid and could be used
as is, or an owned `String`, when replacements had to be made. **`.into_owned()`**
gives a `String` in both cases.

### Trace

```text
urldecode(b"x%40y+z%4")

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

The live view (Part VI) highlights form fields directly in the text it shows:
it marks each key, and underlines the value when the key contains a keyword
such as `pass`. It works on any `key=value` text, including query strings in
request lines and bodies whose `Content-Type` is missing. It has to mark
**positions in the text on screen**, so it can't use `form`, which returns
decoded copies. It uses `urldecode` instead, for one check:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/render/highlight.rs#L220-L223"><code>src/render/highlight.rs</code></a></p>

```rust
// A key such as `pa%73s` only shows its keyword once decoded.
fn is_secret_key(key: &str, keywords: &Keywords) -> bool {
    keywords.found_in(key) || (key.contains('%') && keywords.found_in(&urldecode(key.as_bytes())))
}
```

A client can percent-encode any character, not just the special ones:
`pa%73s` is a valid way to write `pass`, and a server decodes it to exactly
that. Matching only the raw text would let such a key, and the password next
to it, through unmarked. So the key is checked twice: as written, and, if it
contains a `%`, decoded. `&&` only runs the decoding when the cheap `contains`
check is true, so ordinary keys cost nothing extra.

This check was added in yeyo v0.2.1. In v0.2.0 the decoder was private to
`form`, and an encoded key slipped past the highlighter.

`form` itself is used by programs that use yeyo as a library: it's the strict,
structured counterpart, decoding only bodies that declare themselves
urlencoded and returning the decoded pairs.

## Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/dissect/form.rs"><code>tests/dissect/form.rs</code></a></p>

```rust
use crate::http::parsed;
use yeyo::dissect::{form, urldecode};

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

`urldecode` is tested on its own too, in the same file:

```rust
#[test]
fn test_urldecode_plus_and_escapes_ok() {
    assert_eq!(urldecode(b"pa%73s+word%3D1"), "pass word=1");
}

#[test]
fn test_urldecode_broken_escapes_kept_ok() {
    assert_eq!(urldecode(b"%zz%4%"), "%zz%4%");
}
```

And the highlighter's use of it is tested where the highlighter is, in
[`tests/render/highlight.rs`](https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/render/highlight.rs):

```rust
#[test]
fn test_marks_encoded_secret_key_ok() {
    let text = "user=bob&pa%73s=hunter2&%70wd=x2&page=2";

    assert_eq!(marked(text, Mark::Key), ["user", "pa%73s", "%70wd", "page"]);
    assert_eq!(marked(text, Mark::Secret), ["hunter2", "x2"]);
}

#[test]
fn test_marks_encoded_plain_key_not_secret_ok() {
    let text = "na%6De=bob&c%69ty=oslo&bad%zz=1";

    assert!(marked(text, Mark::Secret).is_empty());
    assert_eq!(joined(&marks(text)), text);
}
```

The first checks both built-in keywords, `pass` and `pwd`, hidden behind an
escape. The keys are still marked as written (`pa%73s`), because the marks
are positions in the original text. The second checks the opposite: keys
that decode to ordinary words (`name`, `city`) and a broken escape stay
plain, and the pieces still join back into exactly the input.

## What to take away

- A urlencoded body is `key=value` pairs joined by `&`, with `+` for a
  space and `%XX` for any byte.
- `form` only decodes bodies that declare that content type, reads at most
  64 pairs, and returns owned `String`s, because decoded text doesn't exist
  in the payload to borrow.
- `urldecode` decodes bytes first and turns them into text last, so
  multi-byte characters survive. It never fails.
- Broken input is shown as it was sent. A sniffer that "fixes" text hides
  what the user is looking for.
- The highlighter checks keys both as written and decoded, so `pa%73s`
  can't hide a password.

## Try it

1. Decode `q=rust+book&page=2&tag=%23async`.
2. What does `urldecode(b"100%")` return? And `urldecode(b"%C3%A9")`?
3. A request has `Content-Type: application/x-www-form-urlencoded;
   charset=UTF-8`. Does `form` decode it? And with `Content-Type: text/plain`?
4. Why does `form` return `Vec<(String, String)>` and not borrowed slices
   like `Http`?
5. What pairs come from the body `a&&b=1=2&`?
6. Why does the highlighter check `key.contains('%')` before decoding?

<details>
<summary>Answers</summary>

1. `("q", "rust book")`, `("page", "2")`, `("tag", "#async")`. `%23` is `#`.
2. `"100%"`: the escape is broken, so the `%` is kept as typed. `"é"`: two
   bytes that form one UTF-8 character.
3. Yes: only the media type before `;` is compared. With `text/plain`, no:
   `None`.
4. Decoding produces text that doesn't exist in the payload (`+` becomes a
   space), so there's nothing to borrow.
5. `("a", "")` and `("b", "1=2")`. The empty segments from `&&` and the
   trailing `&` are filtered out, and only the first `=` splits.
6. Without a `%` there's nothing to decode, and decoding allocates a new
   `String`. `&&` skips it for ordinary keys.

</details>

<div class="next">

This is the end of Part IV. Part V, A tiny language, starts with
[Designing a display filter](../language/design.md): the `-Y` filter that uses
`dissect` to match `http.request.method == POST`.

</div>
