# The lexer

The **lexer** (also called a *tokenizer* or *scanner*) is the first stage: it
turns the filter's characters into **tokens**, the smallest meaningful units
of the language. It decides that `==` is one operator, `tcp.port` is one word
and spaces separate them, so the parser never has to think about individual
characters.

```text
 input    t c p . p o r t ␠ = = ␠ 4 4 3 ␠ & & ␠ ! a r p
 column   1 2 3 4 5 6 7 8 9 …                        
          └──────┬──────┘   └┬┘   └─┬─┘   └┬┘   │└─┬─┘
 tokens   Word("tcp.port")   Op(Eq) Word("443") And Not Word("arp")
 columns  1                  10     13          17  20  21
```

Each token keeps the **column** where it started, so that any error found
later, even by the parser, can point at the exact place in what the user
typed.

If you've never written one, here's the good news: a lexer is a loop with a
`match` inside, and you could probably write this one from the description
alone. The only subtle parts are knowing when one character isn't enough
(`!` versus `!=`), and counting columns the way the user's terminal does,
which is in characters, not bytes.

## Tokens

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/lexer.rs#L1-L25"><code>src/filter/lexer.rs</code></a></p>

```rust
use super::Op;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    Word(String),
    Quoted(String),
    Op(Op),
    Not,
    And,
    Or,
    Open,
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Token {
    pub(super) kind: Kind,
    pub(super) column: usize,
}

pub(super) type Error = (usize, String);

/// Longest filter accepted, in characters.
// Caps parser work on hostile input; real filters are far shorter.
pub const MAX_LEN: usize = 1024;
```

| Kind          | Text                                   | Notes                                        |
|---------------|----------------------------------------|----------------------------------------------|
| `Word(s)`     | `tcp.port`, `443`, `10.0.0.0/8`, `POST` | field names and unquoted values alike       |
| `Quoted(s)`   | `"a b"`                                | the text between the quotes, unescaped       |
| `Op(op)`      | `==` `!=` `>` `<` `>=` `<=`            | reuses the public `Op` enum                  |
| `Not`         | `!` or `not`                           |                                              |
| `And`         | `&&` or `and`                          |                                              |
| `Or`          | `\|\|` or `or`                         |                                              |
| `Open`, `Close` | `(` and `)`                          |                                              |

Two design choices stand out:

- **Words aren't classified.** The lexer doesn't know whether `tcp.port` is a
  field or `443` is a number; both are `Word`s. Which one a word is depends
  on where it appears, and that's the parser's job. Keeping the lexer
  ignorant of grammar keeps it simple.
- **The word operators become the same tokens as the symbols.** `and`
  produces `Kind::And`, exactly as `&&` does, so the parser handles one token
  for each, and `not tcp and udp` is guaranteed to mean the same as
  `!tcp && udp`.

One word operator is missing from the table: `contains`. The lexer leaves it
an ordinary `Word`, because it could also be a value, as in
`http.host == contains`. Only the parser knows where it stands (chapter 20).

Everything here except `MAX_LEN` is **`pub(super)`**: visible to the `filter` module and its
other submodules (the parser), not to the rest of yeyo. Tokens are an
internal stage. `MAX_LEN` is public, and re-exported by `filter/mod.rs`,
because the live view's filter prompt (chapter 23) uses the same limit.

**`pub(super) type Error = (usize, String);`** defines a **type alias**: a
second name for an existing type. `Error` is simply a `(usize, String)` tuple,
a column and a reason, and writing `Result<Vec<Token>, Error>` reads better
than spelling out the tuple each time.

## The main loop

Here's the loop in one sentence before the code: look at the current
character (and maybe the next), decide which token starts here and how many
characters it takes, record it, and move past it. Each arm of the `match`
below is one line of that decision.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/lexer.rs#L27-L84"><code>src/filter/lexer.rs</code></a></p>

```rust
pub(super) fn tokenize(src: &str) -> Result<Vec<Token>, Error> {
    if src.chars().count() > MAX_LEN {
        return Err((
            MAX_LEN + 1,
            format!("filter is longer than {MAX_LEN} characters"),
        ));
    }

    let chars: Vec<char> = src.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        // Columns count characters from 1, so they line up with what the user typed.
        let column = i + 1;
        let next = chars.get(i + 1).copied();
        let (kind, width) = match chars[i] {
            c if c.is_whitespace() => {
                i += 1;
                continue;
            }
            '(' => (Kind::Open, 1),
            ')' => (Kind::Close, 1),
            '=' if next == Some('=') => (Kind::Op(Op::Eq), 2),
            '=' => return Err((column, "expected '=='".to_string())),
            '!' if next == Some('=') => (Kind::Op(Op::Ne), 2),
            '!' => (Kind::Not, 1),
            '>' if next == Some('=') => (Kind::Op(Op::Ge), 2),
            '>' => (Kind::Op(Op::Gt), 1),
            '<' if next == Some('=') => (Kind::Op(Op::Le), 2),
            '<' => (Kind::Op(Op::Lt), 1),
            '&' if next == Some('&') => (Kind::And, 2),
            '&' => return Err((column, "expected '&&'".to_string())),
            '|' if next == Some('|') => (Kind::Or, 2),
            '|' => return Err((column, "expected '||'".to_string())),
            '"' => quoted(&chars, i)?,
            c if is_word(c) => {
                let len = chars[i..].iter().take_while(|&&c| is_word(c)).count();
                let word: String = chars[i..i + len].iter().collect();
                let kind = match word.as_str() {
                    "and" => Kind::And,
                    "or" => Kind::Or,
                    "not" => Kind::Not,
                    _ => Kind::Word(word),
                };
                (kind, len)
            }
            c => {
                return Err((
                    column,
                    format!("unexpected character '{}'", c.escape_default()),
                ));
            }
        };
        tokens.push(Token { kind, column });
        i += width;
    }
    Ok(tokens)
}
```

### Characters, not bytes

**`let chars: Vec<char> = src.chars().collect();`** turns the string into a
vector of **`char`**s. A `char` is one Unicode character, 4 bytes in memory,
whatever its size in UTF-8. The lexer works on this vector instead of the
string's bytes for one reason: **columns**. In UTF-8, `é` is 2 bytes; if
columns counted bytes, an error after an `é` would point one place too far
right in the user's terminal. Indexing the `char` vector, column `i + 1` is
always the character the user sees in that position.

### The length limit

The very first check rejects filters longer than 1024 characters, before
allocating anything. A filter comes from the command line, which a script or
another program could fill with megabytes of text; a human writes filters of
a few dozen characters. The limit bounds how much work the lexer and parser
can be made to do. The error's column is 1025, the first character past the
limit.

### One character of lookahead

Each pass looks at the current character `chars[i]` and the one after it,
`next`. **`chars.get(i + 1).copied()`** returns an `Option<char>`: `None` at
the end of the input. `get` returns an `Option<&char>`, a reference;
**`.copied()`** turns it into an `Option<char>` by copying the value out,
which is cheap for a `char`.

Looking one character ahead is all this language needs. It decides between
`!=` and `!`, `>=` and `>`, `<=` and `<`:

```rust
            '!' if next == Some('=') => (Kind::Op(Op::Ne), 2),
            '!' => (Kind::Not, 1),
```

The arms are tried in order, so the two-character operator is checked first,
with a **match guard** (`if next == Some('=')`); the second arm only runs when
the guard was false.

Every arm produces a pair, `(kind, width)`: the token and how many characters
it used. After the `match`, the token is stored with its column, and `i`
advances by `width`. That keeps every arm short and the advancing in one
place.

### Helpful errors for near-misses

`=`, `&` and `|` on their own aren't operators in this language. Rather than
reporting "unexpected character", the lexer says what was probably meant:

```text
yeyo: invalid display filter 'tcp.port = 80': column 10: expected '=='
```

These are the most common mistakes from people used to other languages (or
to BPF's `and`/`or` and single `=`), so they get specific messages.

### Words

```rust
            c if is_word(c) => {
                let len = chars[i..].iter().take_while(|&&c| is_word(c)).count();
                let word: String = chars[i..i + len].iter().collect();
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/lexer.rs#L108-L110"><code>src/filter/lexer.rs</code></a></p>

```rust
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-')
}
```

A word is a run of letters, digits and five symbols. The symbols are there so
that every kind of value can be written without quotes: `.` for field names
and IPv4 addresses, `:` for IPv6 addresses, `/` for CIDR prefixes, `-` and
`_` for host names. `2001:db8::/32` is one word.

- **`take_while(|&&c| is_word(c))`** yields characters while the test holds,
  and stops at the first that fails. `.count()` counts them. The closure's
  pattern is `&&c` because `take_while` passes a reference to each item, and
  the items of `chars[i..].iter()` are themselves references: two `&`s to
  get down to the `char`.
- **`.iter().collect()`** into a `String` joins the characters back into
  text.

Then the three word operators are recognised by comparing the whole word, so
`android` stays a word: only an exact `and` becomes `Kind::And`.
`word.as_str()` borrows the `String` as a `&str`, which `match` can compare
against string literals.

**Non-ASCII letters aren't word characters**: `is_ascii_alphanumeric` is false
for `é`. Every field name and every value type in this language is ASCII,
except free text, which can be quoted. An `é` outside quotes is reported as
an unexpected character, at its exact column.

### Anything else

```rust
            c => {
                return Err((
                    column,
                    format!("unexpected character '{}'", c.escape_default()),
                ));
            }
```

**`c.escape_default()`** writes a character in a safe, visible form: printable
ASCII as itself, and anything else as an escape such as `\u{1b}`. The filter
text came from the user, and the error message is printed to their terminal,
so an invisible control character in the filter (chapter 4) is shown as text
instead of being sent to the terminal.

## Quoted strings

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/filter/lexer.rs#L86-L106"><code>src/filter/lexer.rs</code></a></p>

```rust
fn quoted(chars: &[char], start: usize) -> Result<(Kind, usize), Error> {
    let mut text = String::new();
    let mut i = start + 1;
    while let Some(&c) = chars.get(i) {
        match c {
            '"' => return Ok((Kind::Quoted(text), i + 1 - start)),
            '\\' => match chars.get(i + 1) {
                Some(&escaped) => {
                    text.push(escaped);
                    i += 2;
                }
                None => break,
            },
            c => {
                text.push(c);
                i += 1;
            }
        }
    }
    Err((start + 1, "unclosed string".to_string()))
}
```

Quotes allow values that aren't single words: `http.host == "my host"`, or
any text containing `&&` or non-ASCII letters. Inside quotes:

- `"` ends the string. The width returned, `i + 1 - start`, counts both
  quotes, so the main loop continues after the closing one.
- `\` makes the next character literal, whatever it is: `\"` is a quote
  character inside the string, `\\` a backslash.
- Every other character is kept as it is.

If the input ends first, the string is unclosed, and the error points at the
**opening** quote, `start + 1`, where the user needs to look.

`while let Some(&c) = chars.get(i)` loops while there's a character at `i`,
and copies it out with the `&c` pattern. `match chars.get(i + 1)` handles a
backslash at the very end, which has nothing to escape: `None => break` leaves
the loop and reports the unclosed string.

Quoted text becomes `Kind::Quoted`, separate from `Kind::Word`. The parser
accepts either as a value, but only a `Word` as a field name: `"tcp"` is the
string `tcp`, not the field.

### Trace

```text
input: http.host == "a \"b\""

i   char   action                                       tokens so far
──  ─────  ───────────────────────────────────────────  ───────────────────────────
0   'h'    word: take_while → "http.host", width 9      Word("http.host")@1
9   ' '    whitespace, skip
10  '='    next '=' → Op(Eq), width 2                    … Op(Eq)@11
12  ' '    skip
13  '"'    quoted(13):
             14 'a' push, 15 ' ' push,
             16 '\\' next '"' push '"', i = 18,
             18 'b' push,
             19 '\\' next '"' push '"', i = 21,
             21 '"' close → Quoted("a \"b\""), width 9  … Quoted("a \"b\"")@14
22         end
```

## Tests

The lexer is private, so it's tested through `Filter::parse`: its errors come
back as `YeyoError::DisplayFilter` with the column, and the `rejected` helper
checks both the column and the message.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/filter/parser.rs#L31-L43"><code>tests/filter/parser.rs</code></a></p>

```rust
fn rejected(expr: &str, column: usize, mentions: &str) {
    match Filter::parse(expr) {
        Err(YeyoError::DisplayFilter {
            column: got,
            reason,
            ..
        }) => {
            assert_eq!(got, column, "filter {expr:?}: {reason}");
            assert!(reason.contains(mentions), "filter {expr:?}: {reason}");
        }
        other => panic!("filter {expr:?} should fail, got {other:?}"),
    }
}
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/filter/parser.rs#L311-L362"><code>tests/filter/parser.rs</code></a></p>

```rust
#[test]
fn test_parse_single_symbol_operators_err() {
    rejected("tcp.port = 80", 10, "expected '=='");
    rejected("tcp & udp", 5, "expected '&&'");
    rejected("tcp | udp", 5, "expected '||'");
}

#[test]
fn test_parse_stray_characters_err() {
    rejected("tcp $", 5, "unexpected character '$'");
    rejected("tcp\u{1b}[31m", 4, "unexpected character '\\u{1b}'");
}

#[test]
fn test_parse_non_ascii_column_counts_chars_err() {
    rejected("http.host == é", 14, "unexpected character");
    rejected("\"é\" tcp", 1, "expected a field");
}

#[test]
fn test_parse_unclosed_string_err() {
    rejected("http.host == \"abc", 14, "unclosed string");
    rejected("http.host == \"abc\\", 14, "unclosed string");
}

#[test]
fn test_parse_too_long_err() {
    let expr = format!("tcp{}", " ".repeat(1022));

    rejected(&expr, 1025, "longer than 1024 characters");
}

#[test]
fn test_parse_huge_input_err() {
    let expr = "!".repeat(10_000);

    rejected(&expr, 1025, "longer than 1024");
}
```

- **Columns are checked exactly** in every case, not just the message. A
  column off by one would point the user at the wrong character.
- **The escape character** test sends a real ANSI (American National
  Standards Institute) colour sequence, `\u{1b}[31m`, which would turn the
  terminal red. The reason must contain the escaped form, `\u{1b}`.
- **Non-ASCII columns**: `é` at character 14 is reported at column 14, even
  though it starts at byte 14 and is 2 bytes long. The second case puts `é`
  inside quotes, where it's allowed, so the lexer succeeds and the parser
  rejects the result for its own reason: a string can't be a field.
- **Unclosed strings**, including the backslash at the very end, point at the
  opening quote, column 14.
- **The length limit** sits on its boundary: `tcp` plus 1022 spaces is 1025
  characters and fails, while a sibling test, `test_parse_length_at_limit_ok`,
  shows 1024 is accepted. 10,000 `!`s fail at the length check, before any
  parsing happens.

## What to take away

- The lexer turns characters into tokens, each with the column where it
  started, so every later error can point at the right place.
- It's one loop: look at a character (and at most one more), pick a token
  and its width, move on.
- Words aren't classified; the parser decides what a word means. `and`,
  `or` and `not` become the same tokens as `&&`, `||` and `!`.
- Columns count `char`s, not bytes, so they match what the user sees.
- Errors are specific (`expected '=='`) and safe to print, and the length
  limit caps the work hostile input can cause.

## Try it

1. Tokenize `!(tcp.port>=443)` and give each token's column.
2. What does the lexer do with `android`? With `and`? With `AND`?
3. What error, and what column, for `ip.src == 10.0.0.1 & tcp`?
4. The filter text is `http.host == "x\\y"`. What text does the
   `Quoted` token hold?
5. Why does the lexer build a `Vec<char>` instead of indexing the `&str`?

<details>
<summary>Answers</summary>

1. `Not`@1, `Open`@2, `Word("tcp.port")`@3, `Op(Ge)`@11, `Word("443")`@13,
   `Close`@16.
2. `android` is a `Word`: only the exact word becomes an operator. `and` is
   `Kind::And`. `AND` is a `Word("AND")`: the comparison is case-sensitive,
   and the parser will reject it later.
3. `expected '&&'` at column 20, where the single `&` is.
4. `x\y`: the first `\` escapes the second, so one backslash remains.
5. Columns. Counting `char`s matches what the user sees; byte offsets would
   drift after any non-ASCII character.

</details>

<div class="next">

Next: [The parser](parser.md), turning tokens into a checked tree.

</div>
