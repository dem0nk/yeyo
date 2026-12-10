# Quality

Parts I to VI built a program that works. Part VII covers what surrounds it:
the checks that keep it working, the machines that build it for five kinds
of computer, the release that publishes it, the scripts that install it, the
documentation that explains it, and the way a change moves from an idea to a
release.

None of Part VII is Rust syntax, and it's easy to treat as paperwork. It
isn't: it's the part that decides whether anyone else can rely on the code
in Parts I to VI. Each chapter here answers one plain question.

This chapter answers the first: "how do we know it still works after the
next change?" It covers what "finished" means for a piece of yeyo, and the
tools that check it on every change. None of it is in
`src/`. It lives in `tests/`, in `CONTRIBUTING.md`, and in a handful of
commands.

## The bar

yeyo is a tool other people run, often with root privileges, on traffic they
don't control. That sets the bar. A module is finished when it handles every
input and every failure that belongs to its own job. A later stage or another
protocol can wait; a known gap inside the module's own scope can't. The IPv4
parser, for example, wasn't finished when it read a normal header. It was
finished when an IHL (Internet Header Length) below 5, a total length larger
than the capture, a later fragment and a header cut off by the snapshot
length each had a defined result and a test.

The rules that follow from the bar are written down for contributors in
`CONTRIBUTING.md`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/3be6e4d/CONTRIBUTING.md#L39-L51"><code>CONTRIBUTING.md</code></a></p>

```markdown
- **Return `Result`, don't crash.** No `unwrap()`, `panic!` or
  `std::process::exit()` outside tests. Malformed packets and bad filters are
  errors to return, not reasons to stop.
- **No `unsafe`, no pointer casts.** Parse `&[u8]` with length checks before
  every index.
- **One concern per module.** Capture code stays in `capture/`, rendering in
  `render/`, and so on. Don't reach across stages.
- **Bound the work.** Anything driven by packet contents (header counts, loops,
  buffers) gets a named limit.
- **Clean untrusted text.** Anything from the network goes through
  `printable()` in `src/render/text.rs` before it is drawn.
- **Comments explain why, sparingly.** Name magic numbers as constants instead
  of commenting them.
```

(This excerpt and the others from `CONTRIBUTING.md` link to commit `3be6e4d`,
explained in the next chapter, rather than to v0.2.1. The rules themselves are
the same in both.)

Each rule was taught where the code first needed it:

| Rule                     | Where the book covers it                                   |
|--------------------------|------------------------------------------------------------|
| Return `Result`          | chapter 4, `YeyoError` and the single exit point in `main` |
| No `unsafe`              | chapter 8, reading bytes with length checks                |
| One concern per module   | chapter 3, the module map                                  |
| Bound the work           | chapter 5 (`QUEUE_LEN`), chapter 15 (`MAX_HEADERS`), chapter 19 (`MAX_DEPTH`) |
| Clean untrusted text     | chapter 21, `printable`                                    |
| Comments explain why     | this chapter                                               |

A rule only holds if something checks it. The rest of this chapter is about
the checks: the tests, then four commands that every change has to pass.

## The tests

### Where they live

Chapter 3 described the layout: every test is an integration test in
`tests/`, there are no `#[cfg(test)]` blocks in `src/`, and anything that
needs a test is reachable through the library's public API. Here is the
whole suite at v0.2.1, as `cargo test` reports it:

```text
tests/
├── capture/      main.rs + capture, device, feed, frame, stats      68 tests
├── cli.rs        runs the built yeyo binary                          27 tests
├── common/       mod.rs: byte and .pcap builders (no tests)
├── dissect/      main.rs + form, http                                37 tests
├── error.rs      YeyoError's messages and conversions                17 tests
├── filter/       main.rs + eval, parser                              61 tests
├── packet/       main.rs + arp, ethernet, fuzz, icmp, ipv4, ipv6,
│                 link, packet, tcp, udp                             137 tests
└── render/       main.rs + conversations, highlight, keywords,
                  lines, stream, text, tui                          239 tests

doc tests         Packet::parse, parse_partial, Filter::parse,
                  Http::parse, marks                                  5 tests
                                                           total     591
```

Why folders with a `main.rs`, rather than one file per source file directly
in `tests/`? Cargo compiles each top-level file in `tests/` as a separate
crate, and each crate is linked against the library and its dependencies on
its own. Thirty files would mean thirty link steps on every `cargo test`.
A folder with a `main.rs` is one crate however many files it holds, so yeyo
links seven test crates, one per module plus `cli` and `error`. The file
names inside each folder still mirror `src/`, so the tests for
`src/packet/ipv4.rs` are in `tests/packet/ipv4.rs`, and one file's tests run
with `cargo test --test packet ipv4::`.

The rule against inline test modules is a choice, not a Rust requirement.
Inline tests can reach private items, which makes it tempting to test how a
function works instead of what it promises. Tests in `tests/` can only call
what a user of the library can call, so they check the promises, and the
internals stay free to change. The cost is that anything worth testing must
be public, which is why, for example, `render::marks` and `printable` are
public functions.

### How a test is written

Every test follows the same three conventions:

- **The name says what is tested and which way it should go.**
  `test_<what>_<variant>_<ok|err>`: `test_parse_header_length_too_small_err`
  (in `tests/packet/ipv4.rs`), `test_snaplen_zero_err`, `test_option_boundaries_accepted_ok`. A failing
  test's name in the output says what broke without opening the file.
- **It returns `Result<(), Box<dyn std::error::Error>>`.** Setup steps use
  `?` instead of `unwrap()`, so the no-`unwrap` rule holds in tests too, and
  a failed setup step reports its error instead of a panic location.
- **It compares the whole result.** A test of an error checks the variant
  and its fields (`needed`, `got`, `reason`), not just `is_err()`, because an
  error from the wrong check would pass an `is_err()` test.

### What a test tries to do

A test that only feeds in valid input proves the code works when nothing
goes wrong, which is the least likely case for a sniffer. yeyo's tests are
written to break the code, in three ways:

| Kind          | Question it asks                                  | Example                                  |
|---------------|---------------------------------------------------|------------------------------------------|
| Break-it      | Does each check reject what it should?            | a valid IPv4 header with only the IHL changed to 4 (chapter 14) |
| Boundary      | Is each comparison off by one?                    | exactly 20 bytes, then 19 (chapter 14)   |
| Hostile input | Does input built to cause harm stay contained?    | a filter of 1,000 `!` (chapter 19), escape codes in a filter (chapter 4) |

Chapter 14 showed these for the packet parsers, along with the two
`proptest` properties that feed the parser random bytes and random
almost-valid packets. The same three kinds run through every module.

### Testing the binary

Most tests call library functions. `tests/cli.rs` runs the real `yeyo`
binary, because some behaviour only exists there: clap's argument checks,
the exit codes and the messages on stderr. Chapter 4 showed its `yeyo`
helper and the display-filter test. Two more helpers make the boundary
tests for the options short:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/cli.rs#L11-L36"><code>tests/cli.rs</code></a></p>

```rust
fn rejected(args: &[&str], mentions: &str) -> Result<(), Box<dyn Error>> {
    let out = yeyo(args)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "args {args:?}, stderr: {stderr}"
    );
    assert!(stderr.contains(mentions), "args {args:?}, stderr: {stderr}");
    Ok(())
}

fn accepted(args: &[&str]) -> Result<(), Box<dyn Error>> {
    let out = yeyo(args)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "args {args:?}, stderr: {stderr}"
    );
    assert!(
        stderr.contains("yeyo-no-such-device"),
        "args {args:?}, stderr: {stderr}"
    );
    Ok(())
}
```

The two exit codes come from two different places:

```text
yeyo -s 0                                yeyo -i yeyo-no-such-device -s 1
    │                                        │
    ▼                                        ▼
clap parses the arguments               clap parses the arguments
    │  value_parser: 0 is outside 1..=262144  │  1 is inside: accepted
    ▼                                        ▼
clap prints a usage error and           run() starts, asks libpcap for the
exits with code 2                       device, gets an error
                                             │
                                             ▼
                                        main prints "yeyo: ... yeyo-no-such-device ..."
                                        and returns ExitCode 1
```

Code 2 is what clap uses for a usage error, and it means the arguments never
reached `run`. Code 1 is yeyo's own error exit from `main` (chapter 4). So
`accepted` proves an argument passed every check by letting yeyo get one
step further, to opening a device, and fail there on purpose. A device
called `yeyo-no-such-device` doesn't exist on any machine, so the test needs
no root, no network and no real interface, and it runs the same on every
CI machine.

The tests then put values on both sides of each limit:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/cli.rs#L38-L83"><code>tests/cli.rs</code></a></p>

```rust
#[test]
fn test_snaplen_zero_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-s", "0"], "--snaplen")
}

#[test]
fn test_snaplen_too_large_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-s", "262145"], "--snaplen")
}

#[test]
fn test_snaplen_not_a_number_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-s", "abc"], "--snaplen")
}

#[test]
fn test_buffer_zero_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-B", "0"], "--buffer-size")
}

#[test]
fn test_buffer_too_large_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-B", "2097152"], "--buffer-size")
}

#[test]
fn test_capture_options_conflict_with_read_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-r", "x.pcap", "-s", "96"], "cannot be used with")?;
    rejected(&["-r", "x.pcap", "-p"], "cannot be used with")?;
    rejected(&["-r", "x.pcap", "-B", "1024"], "cannot be used with")
}

#[test]
fn test_list_conflicts_with_capture_options_err() -> Result<(), Box<dyn Error>> {
    rejected(&["-D", "-s", "96"], "cannot be used with")
}

#[test]
fn test_option_boundaries_accepted_ok() -> Result<(), Box<dyn Error>> {
    let dev = ["-i", "yeyo-no-such-device"];
    accepted(&[&dev[..], &["-s", "1"]].concat())?;
    accepted(&[&dev[..], &["-s", "262144"]].concat())?;
    accepted(&[&dev[..], &["-B", "1"]].concat())?;
    accepted(&[&dev[..], &["-B", "2097151"]].concat())?;
    accepted(&[&dev[..], &["-p"]].concat())
}
```

| Option | Rejected        | Accepted        | Rejected            |
|--------|-----------------|-----------------|---------------------|
| `-s`   | `0`             | `1`, `262144`   | `262145`, `abc`     |
| `-B`   | `0`             | `1`, `2097151`  | `2097152`           |

`&[&dev[..], &["-s", "1"]].concat()` joins two slices into one `Vec<&str>`:
`["-i", "yeyo-no-such-device", "-s", "1"]`. `&dev[..]` turns the
two-element array into a slice so both parts have the same type, and `&`
in front of the result borrows the new `Vec` as the `&[&str]` that
`accepted` takes.

The other tests in the file cover more flag conflicts, `-k` and `-K`, the
closed-pipe exit from chapter 21, and the help text itself: that it lists
every flag and every filter field, that its example filters parse, and that
it fits in 80 columns.

## Four commands

Tests check behaviour. Four more commands check everything else, and
`CONTRIBUTING.md` asks for all of them before a push:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/3be6e4d/CONTRIBUTING.md#L18-L28"><code>CONTRIBUTING.md</code></a></p>

````markdown
Run the checks before pushing; all of them must pass:

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test
```

CI runs the same checks on every pull request (`cargo fmt --all --check` in
place of `cargo fmt --all`), so running them first saves a round trip.
````

### `cargo fmt`

`cargo fmt` runs **rustfmt**, Rust's code formatter. It rewrites every
source file into one standard layout: indentation, line breaks, where braces
go, how long lines are split. yeyo has no `rustfmt.toml` configuration file,
so it uses the default style, the same one most Rust projects use.

The point is not that the standard layout is better than another. It's that
nobody has to think about layout, and a diff only ever shows real changes.
Without a formatter, a pull request that fixes one line can also reflow
twenty others because the author's editor wraps differently, and the
reviewer has to read all twenty-one.

`--all` formats every crate in the workspace; yeyo has only one, so it's a
habit more than a need. `--check` changes nothing: it prints the differences
it *would* make and exits with a non-zero code if there are any. That's the
form CI runs, since CI should report a problem, not silently fix it in a
copy nobody sees.

### `cargo clippy`

**Clippy** is Rust's linter: a program that reads code and reports patterns
that are legal but probably wrong, slower than they need to be, or harder to
read than an equivalent. It has several hundred **lints**, each a named
check such as `needless_return` (a `return` on the last line of a function)
or `manual_range_contains` (`x >= 1 && x <= 5` instead of
`(1..=5).contains(&x)`).

```text
cargo clippy --all-targets -- -D warnings
             │              │  │
             │              │  └─ deny every warning: report it as an error,
             │              │     so the command fails
             │              └─ everything after -- goes to the compiler,
             │                 not to cargo
             └─ check the tests (and examples, benches) too, not only src/
```

`--all-targets` matters for yeyo because more than half its code is tests.
Without it, a test helper with a needless `clone()` would never be reported.

`-D warnings` turns warnings into errors. A warning that doesn't stop
anything gets ignored, then joined by a second, and after a while nobody
reads the list. Making every warning fail the command keeps the list at
zero, which is the only length at which a new warning gets noticed. It
covers the compiler's own warnings too, such as an unused variable or an
unused import.

Sometimes a lint is wrong for one specific place. Rust lets you switch it off
there with an attribute, `#[allow(lint_name)]`. yeyo has exactly one, which
chapter 14 explained: `#![allow(dead_code)]` at the top of
`tests/common/mod.rs`, because each test crate uses only some of the shared
helpers.

### `cargo doc`

Chapter 3 introduced `#![warn(missing_docs)]` at the top of `lib.rs`: every
public item needs a `///` comment. `cargo doc` builds the HTML documentation
from those comments, and `rustdoc`, the program it runs, has warnings of its
own, for example a link in a doc comment that points to an item that doesn't
exist. `RUSTDOCFLAGS="-D warnings"` turns those into errors the same way.

```text
RUSTDOCFLAGS="-D warnings"   cargo doc   --no-deps
│                                         │
│                                         └─ document yeyo only, not the
│                                            242 crates in Cargo.lock
└─ an environment variable, set for this one command; cargo passes its
   value to rustdoc
```

`missing_docs` is a compiler lint, so clippy's `-D warnings` already catches
an undocumented public item. `cargo doc` adds the checks only rustdoc can
make: links in the docs that don't resolve, and code blocks it can't parse.

yeyo's docs follow two further conventions that no tool enforces:

- **A function that returns `Result` has an `# Errors` section** saying when
  it fails. Chapter 21's `Lines::packet` is an example: "Any write error from
  `out`."
- **Doc tests live on five entry points only:** `Packet::parse`,
  `parse_partial`, `Filter::parse`, `Http::parse` and `marks`. Chapter 14
  showed one. These are the places a library user starts, so each gets one
  runnable example; the real testing stays in `tests/`.

### `cargo test` and `--locked`

`cargo test` builds and runs all 591 tests. On CI it runs with `--locked`,
which chapter 3 explained: the build fails, instead of quietly updating
`Cargo.lock`, if `Cargo.toml` asks for a version the lockfile doesn't have.
Every machine then builds exactly the 242 crate versions that were tested.

### What each one catches

| Command        | Catches                                                  | Fails when                         |
|----------------|----------------------------------------------------------|------------------------------------|
| `cargo fmt --check` | layout that differs from the standard style         | any file would change              |
| `cargo clippy`  | compiler warnings and lints, in `src/` and `tests/`, including missing docs | any warning |
| `cargo doc`     | broken links and bad code blocks in documentation       | any rustdoc warning                |
| `cargo test`    | wrong behaviour                                          | any test fails                     |

The first three are fast and say nothing about whether yeyo works. The last
one is the only one that does, and the slowest. Running the fast ones first
means a formatting slip is caught in a second, not after the test suite.

## Comments

The comment rule is the last line of the conventions above: comments explain
why, sparingly, and numbers get names instead of comments. In practice that
gives three cases.

**A number gets a name.** `ethernet.rs` doesn't write `14` where it means
the header length, or `0x8100` where it means a VLAN tag:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/packet/ethernet.rs#L5-L10"><code>src/packet/ethernet.rs</code></a></p>

```rust
const HEADER_LEN: usize = 14;
const TAG_LEN: usize = 4;
const TPID_8021Q: u16 = 0x8100;
const TPID_8021AD: u16 = 0x88a8;
// Pre-802.1ad Q-in-Q tag, still sent by some switches.
const TPID_QINQ_LEGACY: u16 = 0x9100;
```

The name does the job a comment would have done, and it does it at every
place the value is used, not only the one where a comment would sit. If a
number is used twice, one constant also means the two uses can't drift
apart.

**A comment says why, where the code can't.** Five of these six constants
need nothing more: their names are the standard ones. The sixth gets a
comment, because a reader who knows 802.1Q and 802.1ad would otherwise ask
why a third tag type is there at all. The code shows *what* is accepted; only
the comment can say *why*.

The same goes for limits, where the value is a judgement and the reason
isn't visible in the code:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/capture/feed.rs#L7-L9"><code>src/capture/feed.rs</code></a></p>

```rust
// Bounded so a slow renderer applies back-pressure instead of growing memory;
// libpcap's kernel buffer absorbs short bursts.
const QUEUE_LEN: usize = 4096;
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/dissect/form.rs#L3-L5"><code>src/dissect/form.rs</code></a></p>

```rust
const FORM_TYPE: &str = "application/x-www-form-urlencoded";
// Bounds the work a hostile body can cause.
const MAX_PAIRS: usize = 64;
```

**Everything else gets no comment.** A comment that restates the code, such
as "add one to the count" above `count += 1`, adds a second copy that has to
be kept in step with the first and will eventually disagree with it. Two of
yeyo's comments already have: chapter 20 found that a comment in
`filter/eval.rs` still credits a rule to Wireshark that Wireshark has since
changed, and chapter 22 found a comment in `tui.rs` that sits above the
wrong function. Neither one breaks anything, which is exactly why comments
drift: no test notices.

The comments were also written last. The commit history shows the features
first, then one commit, `test: fuzz packet parsing and add code comments`,
that went through the finished code. Comments written while the code is
still changing describe versions that no longer exist.

## Dependencies

Chapter 3 listed yeyo's seven dependencies and what each is for. The rule
behind the list is in `CONTRIBUTING.md`: "Note any new dependency and why
it's needed; yeyo keeps its dependency list lean."

Seven direct dependencies become 242 crates in `Cargo.lock`, because each
dependency has its own. (The lockfile counts every platform and the
test-only crates; a normal build on macOS compiles 107 of them, about 80 of
which come with ratatui.) Every one of
those is code that is compiled into a program that runs as root and reads
hostile input. Each one also adds build time, a licence to be compatible
with, and a maintainer whose next release might break something.

So a dependency has to replace something that is hard to get right. Each of
yeyo's seven does:

| Crate            | What it replaces                                                     |
|------------------|----------------------------------------------------------------------|
| `pcap`           | the C bindings to libpcap and Npcap: unsafe code yeyo forbids itself |
| `clap`           | argument parsing, help text, conflicts and usage errors              |
| `ctrlc`          | signal handling, which is different on every operating system        |
| `ratatui`        | drawing a terminal interface: escape codes, diffs, layout            |
| `unicode-width`  | the Unicode tables for how wide a character is                       |
| `aho-corasick`   | a fast multi-keyword search                                          |
| `same-file`      | "are these two paths the same file", per operating system            |

And yeyo writes the things that are small, central to what it does, or both:
the packet parsers (Part III), the HTTP and form parsers (Part IV), the
filter language (Part V), `printable` and `human_bytes` (chapter 21), and
`YeyoError` itself (chapter 4), with no error-handling crate. Those are also
the parts this book exists to teach.

`proptest` is a dev-dependency, used only by `cargo test`, so it never
reaches the built program.

## What to take away

- A module is finished when it handles every input and failure in its own
  scope. Other protocols and later stages can wait; known gaps inside the
  scope can't.
- Tests live in `tests/`, one folder per module and one file per source
  file, and try to break the code: boundaries, hostile input, and random
  bytes from `proptest`.
- Four commands check every change: `cargo fmt`, `cargo clippy` with
  `-D warnings`, `cargo doc`, and `cargo test --locked`. Each catches what
  the others miss.
- Comments explain why, never what. Every dependency is code that runs as
  root on hostile input, so the list stays lean and the small, central
  parts are written by hand.

## Try it

1. You add a public function without a `///` comment. Which of the four
   commands fails?
2. A doc comment links to `[`Packet::prase`]` (a typo). Which command
   catches it?
3. Why does CI run `cargo fmt --all --check` instead of `cargo fmt --all`?
4. What does `--` do in `cargo clippy --all-targets -- -D warnings`?
5. Someone edits `Cargo.toml` to require a newer `clap` but doesn't commit an
   updated `Cargo.lock`. What does CI's `cargo test --locked` do?
6. Why does yeyo write its own `YeyoError` instead of using an
   error-handling crate?

<details>
<summary>Answers</summary>

1. `cargo clippy ... -D warnings`: `missing_docs` is a compiler lint, and
   `-D warnings` makes it an error.
2. `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`: a broken intra-doc link
   is a rustdoc warning.
3. CI should report a problem, not fix it in a copy nobody sees. `--check`
   changes nothing and fails if anything would change.
4. Everything after it goes to the compiler, not to cargo.
5. It fails instead of updating the lockfile, so every machine builds exactly
   the tested versions.
6. It's small and central, and a dependency must replace something that's
   hard to get right. Every dependency is more code running as root on
   hostile input.

</details>

<div class="next">

Next: [CI and cross-building](ci.md), how these checks and the release
builds run on GitHub's machines for every pull request.

</div>
