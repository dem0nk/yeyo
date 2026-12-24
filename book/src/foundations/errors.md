# Errors as values

A packet sniffer fails in many ordinary ways. The interface doesn't exist. The
user isn't root. The capture file is corrupt. The display filter has a typo.
A packet is cut short, or its bytes make no sense. None of these are bugs in
yeyo; they're situations it has to report clearly and then either carry on or
stop cleanly.

If you come from languages with exceptions, Rust's error handling looks like
a lot of ceremony: `Result` everywhere, `?` at the end of lines, `map_err`.
Don't be put off by the first impression. It's one idea, applied
consistently: **an error is an ordinary value**, returned like any other,
that the caller can't ignore. Once that clicks, the ceremony turns out to be
very little typing.

We'll follow one error from where it's created to where it's printed:

1. how Rust represents failure,
2. yeyo's one error type, `YeyoError`,
3. how errors travel up to `main`,
4. why exactly one place decides what to print and which exit code to use.

## Two kinds of failure

Rust separates failures into two kinds, and handles them differently:

| Kind                | Example                                       | Rust mechanism     | What happens             |
|---------------------|-----------------------------------------------|--------------------|--------------------------|
| **Expected failure** | a missing file, a bad packet, no permission  | `Result`           | the caller decides       |
| **Bug**             | an index the code proved was in range isn't   | **panic**          | the thread stops         |

A **panic** stops the current thread, prints a message and a location, and
(in the main thread) ends the program. It's for situations that mean the
program itself is wrong, where continuing would be worse than stopping.
Indexing a slice out of range panics, for example, and so do `unwrap()` and
`expect()` on a missing value.

Bad input from the network or the user is never a bug. yeyo must handle every
packet, however broken, without panicking. So all of yeyo's expected failures
are values of type `Result`.

## `Result`

`Result` is an enum from the standard library. Its definition, without its
attributes and documentation:

```rust
enum Result<T, E> {
    Ok(T),
    Err(E),
}
```

`T` and `E` are **type parameters**: placeholders filled in where `Result` is
used. A function returning `Result<Ipv4Header, YeyoError>` gives back either
`Ok` with a header or `Err` with an error. It can't return both, or neither.

The important property is that the caller can't use the header without first
dealing with the possibility of an error. The value inside is only reachable
through a `match`, a method like `unwrap_or`, or the `?` operator (below). In
C, an error is often a special return value, such as `-1` or `NULL`, that the
caller can forget to check. In Rust, forgetting is a compile error.

`Option<T>` from chapter 1 is the same idea for a value that may be missing,
with `Some(T)` and `None`. It's for absence that isn't an error: a packet with
no TCP header, a capture without a filter.

## `YeyoError`

yeyo has one error type for the whole program. Each **variant** describes one
kind of failure and carries the details needed to explain it:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/error.rs#L53-L120"><code>src/error.rs</code></a></p>

```rust
/// Every error yeyo reports, from opening a capture to parsing a filter.
///
/// Its `Display` text is the message printed after `yeyo: `.
#[derive(Debug, PartialEq, Eq)]
pub enum YeyoError {
    /// libpcap reported an error.
    Capture(pcap::Error),
    /// The capture's link-layer type (DLT number) isn't one yeyo can parse.
    UnsupportedLinkType(i32),
    /// A header needs more bytes than were captured.
    Truncated {
        /// Layer whose header is cut short.
        layer: Layer,
        /// Bytes the header needs.
        needed: usize,
        /// Bytes available.
        got: usize,
    },
    /// A header holds values that make no sense, such as a wrong version.
    Malformed {
        /// Layer whose header is broken.
        layer: Layer,
        /// What is wrong, worded for the user.
        reason: String,
    },
    /// No interface is up and connected to capture on.
    NoDevice,
    /// A path isn't valid UTF-8, which libpcap requires.
    InvalidPath(PathBuf),
    /// The savefile (`-w`) is the file being read (`-r`).
    SameFile(PathBuf),
    /// The Ctrl+C handler couldn't be installed.
    Signal(String),
    /// A BPF capture filter didn't compile.
    CaptureFilter {
        /// The filter as given.
        expr: String,
        /// libpcap's explanation.
        reason: String,
    },
    /// A capture device couldn't be opened.
    Open {
        /// Interface name.
        device: String,
        /// libpcap's explanation.
        reason: String,
    },
    /// Opening a device needs privileges yeyo doesn't have.
    PermissionDenied {
        /// Interface name.
        device: String,
        /// libpcap's explanation.
        reason: String,
    },
    /// Writing to the terminal or stdout failed.
    Output(String),
    /// A `-Y` display filter is invalid.
    DisplayFilter {
        /// The filter as given.
        expr: String,
        /// Character position of the problem, counting from 1.
        column: usize,
        /// What is wrong.
        reason: String,
    },
    /// A `--keywords` list is invalid; holds what is wrong.
    Keywords(String),
}
```

`InvalidPath` mentions UTF-8 (8-bit Unicode Transformation Format), the
standard way of storing text as bytes. libpcap only accepts file names that
are valid UTF-8 text.

### Three shapes of variant

Enum variants come in three shapes, and `YeyoError` uses all of them:

| Shape        | Example                                   | Used when                                   |
|--------------|-------------------------------------------|---------------------------------------------|
| **Unit**     | `NoDevice`                                | there are no details to carry               |
| **Tuple**    | `UnsupportedLinkType(i32)`                | one value says it all                       |
| **Struct**   | `Truncated { layer, needed, got }`        | several values, each worth naming           |

A struct-like variant names its fields, so building one reads clearly:
`YeyoError::Truncated { layer: Layer::Ipv4, needed: 20, got: 12 }`. With a
tuple variant, `Truncated(Layer::Ipv4, 20, 12)`, a reader would have to
remember which number is which.

### Grouped by stage

| Stage      | Variants                                                         |
|------------|------------------------------------------------------------------|
| capture    | `Capture`, `NoDevice`, `Open`, `PermissionDenied`, `CaptureFilter`, `InvalidPath`, `SameFile`, `Signal` |
| packet     | `UnsupportedLinkType`, `Truncated`, `Malformed`                  |
| filter     | `DisplayFilter`                                                  |
| render     | `Output`, `Keywords`                                             |

A larger library would often define one error type per area, so a caller of
the packet parser only has to handle packet errors. yeyo keeps one type
because every error ends up in the same place, `main`, and is handled the same
way there. Rust has no rule here; it's a trade-off between precision for the
caller and simplicity.

### `Truncated` and `Malformed`

The two packet errors split bad packets into two cases, which yeyo treats
differently:

- **`Truncated`**: the bytes so far are valid, but the header needs more than
  were captured. `needed` and `got` say how many. With a small snapshot
  length this is normal, and the live view shows the packet as far as it goes,
  marked `[cut]` (chapter 8).
- **`Malformed`**: the bytes can't be a valid header: wrong version, a length
  smaller than the minimum. More bytes wouldn't help. `reason` says what's
  wrong, worded for the user.

Both carry a `Layer`, a small enum naming the protocol layer, so messages can
say *which* header was bad:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/error.rs#L5-L32"><code>src/error.rs</code></a> (shortened)</p>

```rust
/// A protocol layer, named in parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    Ethernet,
    Vlan,
    Loopback,
    Cooked,
    Arp,
    Ipv4,
    Ipv6,
    Ipv6Extension,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}
```

`Layer` is `Copy`, like `LinkType` in chapter 1: it's one small value, and
the parsers pass it around freely. `YeyoError` can't be `Copy`: it holds
`String`s and `PathBuf`s, which own memory on the heap.

## Turning an error into a message

`YeyoError` is data. What the user should see is a sentence:

```text
yeyo: truncated IPv4 header: needed 20 bytes, got 12
```

Getting from one to the other is the job of the standard library's
**`Display`** trait, which defines how a value is written as text
for users. Anything that implements `Display` can be used with `{}` in
`format!` and `println!`, and gets a `.to_string()` method.

The trait requires one function. Its signature has three parts worth reading
before the body:

```rust
fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
```

- **`&self`** is a **reference** to the error being formatted: access to the
  value without taking ownership of it. The caller still has its error
  afterwards. Chapter 8 covers references and borrowing properly.
- **`f: &mut fmt::Formatter<'_>`** is where the text goes. `&mut` is a
  **mutable reference**: `fmt` may change the formatter, here by writing text
  into it. The `'_` is a lifetime, covered in chapter 8; it can be ignored
  for now.
- **`fmt::Result`** is `Result<(), fmt::Error>`. Writing can fail, because
  the formatter may be writing somewhere that reports errors, so `fmt` passes
  any failure on. `()`, the **unit type**, is the type with exactly one value,
  also written `()`: "nothing to return".

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/error.rs#L122-L179"><code>src/error.rs</code></a> (some arms left out)</p>

```rust
impl fmt::Display for YeyoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            YeyoError::Capture(e) => write!(f, "capture failed: {e}"),
            YeyoError::UnsupportedLinkType(link) => {
                write!(f, "unsupported link type {link}")
            }
            YeyoError::Truncated { layer, needed, got } => {
                write!(
                    f,
                    "truncated {layer} header: needed {needed} bytes, got {got}"
                )
            }
            YeyoError::Malformed { layer, reason } => {
                write!(f, "malformed {layer} header: {reason}")
            }
            YeyoError::NoDevice => f.write_str("no capture device found"),
            YeyoError::InvalidPath(path) => {
                write!(f, "path is not valid UTF-8: {}", path.display())
            }
            YeyoError::PermissionDenied { device, reason } => write!(
                f,
                "cannot open {device}: {reason}\n\
                 hint: capturing needs extra privileges; try running with sudo \
                 (on Windows, as Administrator)"
            ),
            // ...
        }
    }
}
```

### Patterns that take values out

`match self` checks which variant the error is. In a struct-like pattern,
`YeyoError::Truncated { layer, needed, got }`, each field name **binds** that
field to a variable of the same name, so the arm can use `{layer}`, `{needed}`
and `{got}`. A tuple-like pattern binds by position: `Capture(e)` binds the
`pcap::Error` to `e`.

**`write!(f, "...", ...)`** works like `format!`, but writes into `f`
instead of creating a new `String`. `{layer}` formats the `Layer` with its
own `Display` implementation, which gives `IPv4` for `Layer::Ipv4`. So the
error messages and the layer names are defined once each and combined here.

`f.write_str(...)` writes a fixed string with no placeholders.
`path.display()` is needed because a `PathBuf` doesn't implement `Display`
itself: paths on most systems can contain bytes that aren't valid text, and
`.display()` makes the choice to replace them explicit.

The `PermissionDenied` message spans several lines of source. A `\` at the end
of a line inside a string literal removes the line break *and* the
indentation at the start of the next line, so the string reads as written.
`\n` puts a real line break before the hint.

### Keeping the terminal safe

One arm does more than fill in values. It uses three pieces of Rust that work
together, so here they are first:

- **`expr.chars()`** gives an **iterator** over the string's characters: a
  value that produces items one at a time.
- **`.map(|c| ...)`** applies a function to each item. `|c| ...` is a
  **closure**, a function written inline, with its parameters between the
  `|` bars. In Rust, `if … else` is an expression that produces a value, so
  `|c| if c.is_control() { '.' } else { c }` returns either `'.'` or the
  character itself.
- **`.collect()`** runs the iterator and gathers the results into a
  collection. A type annotation, `let expr: String`, tells it which one.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/error.rs#L162-L176"><code>src/error.rs</code></a></p>

```rust
            YeyoError::DisplayFilter {
                expr,
                column,
                reason,
            } => {
                let expr: String = expr
                    .chars()
                    // Keep control characters in the expression off the terminal.
                    .map(|c| if c.is_control() { '.' } else { c })
                    .collect();
                write!(
                    f,
                    "invalid display filter '{expr}': column {column}: {reason}"
                )
            }
```

The display filter is text the user typed, and the error message repeats it.
Terminals treat some characters as commands: **control characters**, such as
the escape character `\x1b`, start sequences that move the cursor, clear the
screen or change colours. A filter containing `\x1b[2J` would clear the user's
screen when the error is printed. The filter may also come from a script or a
file, not from someone typing it.

The code replaces every control character with `.`, using the three steps
above.

The new `expr` **shadows** the old one: it's a new variable with the same
name, and the original is no longer reachable in this arm. That makes it
impossible to accidentally print the unsafe version below.

### Trace

The user runs `yeyo -Y $'tcp\e[2J'` (in bash and zsh, `$'…'` turns `\e` into
a real escape character). The filter parser (Part V) stops at column 4, and
its `reason` already writes the character safely, as `'\u{1b}'`:

```text
step                     value
───────────────────────  ──────────────────────────────────────────────────
the error                DisplayFilter { expr: "tcp\x1b[2J", column: 4,
                                         reason: "unexpected character '\u{1b}'" }
expr.chars()             't' 'c' 'p' '\x1b' '[' '2' 'J'
.map(control → '.')      't' 'c' 'p' '.'    '[' '2' 'J'
.collect()               "tcp.[2J"
printed by main          yeyo: invalid display filter 'tcp.[2J': column 4:
                         unexpected character '\u{1b}'
```

## The standard error trait

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/error.rs#L181"><code>src/error.rs</code></a></p>

```rust
impl std::error::Error for YeyoError {}
```

**`std::error::Error`** is the standard trait that marks a type as an error.
It requires `Debug` and `Display`, which `YeyoError` has, and all of its own
methods have default implementations, so the body is empty. Implementing it
lets `YeyoError` work with any code written for errors in general. For
example, tests can return `Result<(), Box<dyn Error>>` and use `?` on calls
that return `YeyoError` (chapter 10).

## The `?` operator

Most of yeyo's functions call other functions that can fail. Without help,
every call would need a `match`. Written out by hand (this is not code from
yeyo), the second `?` in `Capture::file`, shown below, does this:

```rust
let handle = match pcap::Capture::from_file(name) {
    Ok(handle) => handle,
    Err(e) => return Err(YeyoError::from(e)),
};
```

Four lines for one call. A function with five fallible calls would be mostly
`match`. The **`?`** operator writes exactly those four lines for you, in
one character. Placed after an expression that returns a `Result`, it gives
the `Ok` value if there is one, and otherwise **returns early** from the
current function with the error:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L77-L80"><code>src/capture/mod.rs</code></a></p>

```rust
    pub fn file(path: &Path) -> Result<Self, YeyoError> {
        let handle = pcap::Capture::from_file(utf8(path)?)?;
        Ok(Self::from_handle(handle.into(), Some(path.to_path_buf())))
    }
```

Two `?`s on one line. `utf8(path)?` stops with `InvalidPath` if the path
isn't valid text. `from_file(...)?` stops with libpcap's error if the file
can't be opened. Otherwise `handle` holds the opened capture.

### Converting errors with `From`

`pcap::Capture::from_file` returns a `pcap::Error`, but `file` returns a
`YeyoError`. `?` handles that by calling `From::from` on the error before
returning it. **`From`** is the standard trait for infallible conversions,
"a `YeyoError` can always be made from a `pcap::Error`", and yeyo implements
it:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/error.rs#L183-L187"><code>src/error.rs</code></a></p>

```rust
impl From<pcap::Error> for YeyoError {
    fn from(e: pcap::Error) -> Self {
        YeyoError::Capture(e)
    }
}
```

This is the only `From` implementation `YeyoError` has. Any other error type
reaching a `?` in a function that returns `YeyoError` is a compile error,
which forces a deliberate choice of variant.

### Converting errors with `map_err`

Sometimes the right variant depends on more than the error's type. Opening a
live interface can fail for many reasons, and a missing permission deserves a
hint about `sudo`. So `Capture::live` converts the error itself, with
**`map_err`**, which applies a function to the error inside a `Result` and
leaves an `Ok` alone:

```rust
let handle = inactive.open().map_err(|e| open_error(&name, e))?;
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L208-L225"><code>src/capture/mod.rs</code></a></p>

```rust
fn open_error(device: &str, e: pcap::Error) -> YeyoError {
    let device = device.to_string();
    match e {
        pcap::Error::PcapError(reason) if is_permission(&reason) => {
            YeyoError::PermissionDenied { device, reason }
        }
        pcap::Error::PcapError(reason) => YeyoError::Open { device, reason },
        other => YeyoError::Open {
            device,
            reason: other.to_string(),
        },
    }
}

fn is_permission(msg: &str) -> bool {
    let msg = msg.to_lowercase();
    msg.contains("permission") || msg.contains("not permitted")
}
```

The first arm has a **match guard**, `if is_permission(&reason)`: the arm
only matches when the pattern fits *and* the condition is true. libpcap
reports failures as text, so the only way to recognise a permission problem
is to look for the words its messages use on each system.

`PermissionDenied { device, reason }` uses **field init shorthand**: when a
variable has the same name as the field, `device` means `device: device`.

`main` does the same for the Ctrl+C handler, whose crate has its own error
type:

```rust
ctrlc::set_handler(move || stop.stop()).map_err(|e| YeyoError::Signal(e.to_string()))?;
```

## `main` and `run`

Errors travel up through `?` until they reach the top of the program, and
there they meet the one function that decides what to do with them:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/main.rs#L220-L231"><code>src/main.rs</code></a></p>

```rust
fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("yeyo: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), YeyoError> {
```

`run` holds all of the program's logic and returns a `Result`, so it can use
`?` everywhere. `main` calls it and turns the outcome into two things the
operating system sees:

- **A message.** `eprintln!` prints to **stderr** (standard error), the
  output stream meant for diagnostics. Normal output goes to **stdout**
  (standard output). Keeping them apart means `yeyo -r x.pcap > out.txt`
  still shows errors on the screen, and never mixes them into the file.
  Every message starts with `yeyo: `, so in a script's output it's clear
  which program complained.
- **An exit code.** `ExitCode` is the number a program returns to whoever
  started it. Scripts and shells check it: `0` means success, anything else
  failure.

| Exit code | When                                                                  |
|-----------|-----------------------------------------------------------------------|
| 0         | the capture ended normally, or `--help` / `--version` was printed      |
| 1         | `run` returned an error                                               |
| 2         | the command-line arguments were invalid                               |

Code 2 comes from `clap`. `Args::parse()` checks the arguments before `run`
starts, and on a mistake it prints a usage message and exits with code 2
itself. That's the one exit outside `main`'s `match`, and it happens before
yeyo has opened anything, so there's nothing to clean up.

No other function in yeyo calls `std::process::exit`, `unwrap()` or
`expect()` on input that can be wrong. That's what makes the cleanup at the
end of `run` reliable:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/main.rs#L276-L298"><code>src/main.rs</code></a></p>

```rust
    let feed = cap.spawn();
    let shown = if io::stdout().is_terminal() && !args.json {
        render::show_tui(
            &feed,
            link_type,
            args.capture_filter.as_deref(),
            display_filter,
            keywords,
        )
    } else {
        let format = if args.json {
            Format::Json
        } else {
            Format::Text
        };
        render::print_lines(&feed, link_type, display_filter.as_ref(), format)
    };
    // Stop the capture before reporting a render error so the savefile is flushed.
    let stats = feed.finish()?;
    shown?;
    eprintln!("{stats}");
    Ok(())
}
```

`shown` holds the renderer's `Result` **without** applying `?` to it yet. If
the renderer failed, say because the terminal was closed, the function first
stops the capture with `feed.finish()`, which also writes any packets still
buffered for the `-w` file, and only then returns the renderer's error with
`shown?`. In C, an `exit()` inside the renderer would have lost those
packets.

### Failing early

The start of `run` shows the other half of the design: check everything that
can be checked *before* doing anything expensive or privileged.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/main.rs#L239-L244"><code>src/main.rs</code></a></p>

```rust
    let display_filter = args
        .display_filter
        .as_deref()
        // Parse before opening the capture so a typo fails fast, without needing privileges.
        .map(Filter::parse)
        .transpose()?;
```

The filter is optional, and parsing it can fail, so the types need a step-by-step
look:

```text
expression                              type
──────────────────────────────────────  ──────────────────────────────────
args.display_filter                     Option<String>
  .as_deref()                           Option<&str>       borrow the text inside
  .map(Filter::parse)                   Option<Result<Filter, YeyoError>>
  .transpose()                          Result<Option<Filter>, YeyoError>
  ?                                     Option<Filter>     or return the error
```

`Option::map` applies a function to the value inside a `Some` and leaves
`None` alone. That gives an `Option` of a `Result`, which `?` can't use
directly. **`transpose`** swaps the two layers: `Some(Ok(f))` becomes
`Ok(Some(f))`, `Some(Err(e))` becomes `Err(e)`, and `None` becomes
`Ok(None)`. Now `?` returns any parse error, and `display_filter` is
`Some(filter)` or `None`.

Because this runs before the capture opens, `yeyo -Y 'tcp.port =='` reports
the typo immediately, even without `sudo`, instead of after asking for a
password and opening the interface.

## Tests

Every error message is tested, because it's what users actually read:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/error.rs"><code>tests/error.rs</code></a></p>

```rust
#[test]
fn test_display_truncated_ok() {
    let err = YeyoError::Truncated {
        layer: Layer::Ipv4,
        needed: 20,
        got: 12,
    };
    assert_eq!(
        err.to_string(),
        "truncated IPv4 header: needed 20 bytes, got 12"
    );
}

#[test]
fn test_from_pcap_error_ok() {
    let err = YeyoError::from(pcap::Error::NoMorePackets);
    assert_eq!(err, YeyoError::Capture(pcap::Error::NoMorePackets));
}

#[test]
fn test_display_display_filter_hides_control_chars_ok() {
    let err = YeyoError::DisplayFilter {
        expr: String::from("tcp\u{1b}[2J"),
        column: 4,
        reason: String::from("unexpected character"),
    };
    assert_eq!(
        err.to_string(),
        "invalid display filter 'tcp.[2J': column 4: unexpected character"
    );
}
```

`"\u{1b}"` writes a character by its Unicode number: `1b` in hexadecimal is
the escape character. The third test is the trace above, and it fails if the
`.map` that replaces control characters is ever removed.

`tests/cli.rs` runs the real `yeyo` binary and checks the exit code and the
stderr text together:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/cli.rs"><code>tests/cli.rs</code></a></p>

```rust
fn yeyo(args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_yeyo")).args(args).output()
}

#[test]
fn test_display_filter_syntax_error_exits_err() -> Result<(), Box<dyn Error>> {
    let out = yeyo(&["-r", "yeyo-missing.pcap", "-Y", "tcp.port =="])?;
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("invalid display filter 'tcp.port ==': column 12: expected a value"),
        "stderr: {stderr}"
    );
    Ok(())
}
```

`env!("CARGO_BIN_EXE_yeyo")` is the path of the built `yeyo` binary, which
Cargo provides to integration tests. `Command` runs it, and `.output()` waits
for it to finish and collects its exit status, stdout and stderr.

The test points `-r` at a file that doesn't exist, on purpose. If yeyo opened
the capture before parsing the filter, the error would be about the missing
file. Getting the filter error proves the order in `run`.

The last argument to `assert_eq!` and `assert!` is a message printed when the
assertion fails. Including stderr means a failing test shows what yeyo
actually said.

## What to take away

That was the longest chapter of Part I. Here's all of it in five lines:

- Bad input is never a bug. It's a `Result`, and the caller has to deal with
  it; a panic is only for bugs.
- yeyo has one error type, `YeyoError`, with one variant per kind of failure.
  `Display` turns each into the sentence the user reads.
- `?` means "give me the `Ok` value, or return the error". `From` and
  `map_err` convert other errors into `YeyoError` on the way.
- Errors travel up to `main`, the only place that prints one and picks an
  exit code. So cleanup at the end of `run` always happens.
- Check what you can before doing anything expensive: the filter is parsed
  before the capture opens.

## Try it

1. A function needs to report "no TCP header in this packet". Should it
   return `Result` or `Option`? Why?
2. A UDP header needs 8 bytes and the capture has 5 left. Which variant, and
   what does the user see?
3. Remove `impl From<pcap::Error> for YeyoError`. Which line in
   `Capture::file` stops compiling, and why?
4. In `run`, why is it `let stats = feed.finish()?; shown?;` and not
   `shown?; let stats = feed.finish()?;`?
5. Write out the types for `.as_deref().map(Filter::parse).transpose()?` when
   the user passed `-Y 'tcp'`, and when they passed nothing.

<details>
<summary>Answers</summary>

1. `Option`. A packet without TCP isn't an error; it's a normal absence.
   `Result` is for failure the caller must deal with.
2. `Truncated { layer: Layer::Udp, needed: 8, got: 5 }`, shown as
   `truncated UDP header: needed 8 bytes, got 5`.
3. `pcap::Capture::from_file(...)?`. The `?` calls `From::from` to turn the
   `pcap::Error` into a `YeyoError`, and there's no conversion any more.
   (`utf8(path)?` still compiles; it already returns `YeyoError`.)
4. If the renderer failed, `shown?` would return at once and the capture would
   never be stopped, so packets buffered for `-w` would be lost. Finishing
   first flushes the savefile, then reports the renderer's error.
5. With `'tcp'`: `Some("tcp")` → `Some(Ok(filter))` → `Ok(Some(filter))` →
   `Some(filter)`. With nothing: `None` → `None` → `Ok(None)` → `None`.

</details>

<div class="next">

This is the end of Part I. Part II starts with
[Talking to libpcap](../capture/libpcap.md): opening a real interface and
moving frames from a capture thread to the screen.

</div>
