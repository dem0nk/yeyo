# A Rust project

A new Rust project throws a lot of vocabulary at you at once: crates,
packages, modules, `mod.rs`, `pub(super)`, `use crate::`. It's less than it
looks. There are two questions underneath all of it:

1. **Which files make up the program?** Cargo and the module tree answer it.
2. **Which code may use which?** Visibility answers it.

We'll answer both for yeyo, then see where the tests live. Every later
chapter relies on this layout, and most of it carries over to any Rust
project you build. If a term doesn't stick on first reading, don't worry:
you'll see each one used again and again, and that's how they sink in.

## Cargo, packages and crates

**Cargo** is Rust's build tool and package manager. It reads a project's
description from `Cargo.toml`, downloads the libraries the project depends
on, runs the compiler, and runs the tests.

Two words matter here:

- A **crate** is what the Rust compiler compiles in one go: either a
  **library crate**, code for other code to use, or a **binary crate**, a
  program with a `main` function that you can run.
- A **package** is a directory with a `Cargo.toml`. It contains one or more
  crates. yeyo's package contains one library crate and one binary crate,
  both named `yeyo`.

Libraries published for others to use are also called crates, and they live
on [crates.io](https://crates.io), Rust's package registry.

## `Cargo.toml`

`Cargo.toml` is written in **TOML (Tom's Obvious, Minimal Language)**, a
format for configuration files: `[sections]` containing `key = value` lines.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/Cargo.toml"><code>Cargo.toml</code></a></p>

```toml
[package]
name = "yeyo"
version = "0.3.0"
edition = "2024"
description = "Packet sniffer with a live terminal view and Wireshark-style display filters"
license = "MIT OR Apache-2.0"
repository = "https://github.com/dem0nk/yeyo"
readme = "README.md"
keywords = ["pcap", "sniffer", "network", "tui", "packet"]
categories = ["command-line-utilities", "network-programming"]

[dependencies]
aho-corasick = "1.1.5"
clap = { version = "4.6.7", features = ["derive"] }
ctrlc = "3.5.2"
pcap = "2.5.0"
ratatui = "0.30.2"
same-file = "1.0.6"
unicode-width = "0.2.3"

[dev-dependencies]
proptest = "1.12.0"
```

### `[package]`

- **`name`** names the package and both of its crates. The binary is built as
  `yeyo`, and code refers to the library as `yeyo`.
- **`version`** follows **SemVer (Semantic Versioning)**: `MAJOR.MINOR.PATCH`.
  Before 1.0, a change to the minor number (0.1 → 0.2) signals changes that
  can break code using the library; a patch (0.2.0 → 0.2.1) must stay
  compatible: bug fixes, and additions that don't break existing code.
  Chapter 28 covers how yeyo's releases use it.
- **`edition`** selects a set of language rules. Rust stays backwards
  compatible by publishing occasional **editions** (2015, 2018, 2021, 2024)
  that may change small details, such as which words are reserved. Each crate
  picks its edition, and crates of different editions work together.
- The remaining keys are metadata: what crates.io would show, and the license.
  `"MIT OR Apache-2.0"` means users may choose either license, the usual
  choice for Rust projects.

### `[dependencies]`

Each line names a crate from crates.io and a version requirement.
`"2.5.0"` means "2.5.0 or any later version that SemVer says is compatible",
so any 2.x.y from 2.5.0 up, but never 3.0. What each one is for:

| Crate           | Used for                                                     | Chapter |
|-----------------|--------------------------------------------------------------|---------|
| `pcap`          | Rust bindings to libpcap                                     | 5       |
| `clap`          | Parsing command-line arguments; `derive` builds the parser from a struct | 4 |
| `ctrlc`         | Running code when the user presses Ctrl+C                    | 5       |
| `ratatui`       | Drawing the full-screen terminal interface                   | 22      |
| `unicode-width` | How many terminal columns a character takes                  | 22      |
| `aho-corasick`  | Finding many keywords in one pass over the text              | 23      |
| `same-file`     | Checking that `-w` won't overwrite the file `-r` reads       | 7       |

`features = ["derive"]` turns on an optional part of `clap`. Crates put
features behind flags so users don't compile code they don't use.

### `[dev-dependencies]`

**Dev-dependencies** are only used by tests, examples and benchmarks, and are
never part of the built program. `proptest` generates thousands of random
inputs to check the parsers never crash (chapter 14).

### `Cargo.lock`

Version requirements allow a range, so two builds a month apart could pick
different versions. The first build writes the exact version it chose for
every crate, including the dependencies of dependencies, into `Cargo.lock`.
Later builds reuse those versions until you run `cargo update`. yeyo commits
`Cargo.lock` to the repository, so every machine builds the same code, and
its CI (continuous integration) builds use `cargo build --locked`, which
fails instead of changing `Cargo.lock` if it's out of date.

## A library and a binary

Cargo finds the crates by file name:

```text
yeyo/
├── Cargo.toml
├── src/
│   ├── lib.rs          root of the library crate  "yeyo"
│   ├── main.rs         root of the binary crate   "yeyo"
│   ├── error.rs
│   ├── capture/  packet/  dissect/  filter/  render/
└── tests/              integration tests, each a separate crate
```

`src/lib.rs` is the **crate root** of the library: the file the compiler
starts from, which declares everything else. `src/main.rs` is the crate root
of the binary.

The binary uses the library exactly the way any other program would, through
its public items:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/main.rs#L1-L9"><code>src/main.rs</code></a></p>

```rust
use clap::Parser;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use yeyo::capture::{self, Capture, MAX_SNAPLEN, Options};
use yeyo::error::YeyoError;
use yeyo::filter::Filter;
use yeyo::packet::link::LinkType;
use yeyo::render::{self, Format, Keywords};
```

Why split the code this way, rather than putting everything in the binary?

- **Tests.** Tests in the `tests/` directory are separate crates. They can
  only use a library's public items, so all of yeyo's code that needs testing
  must be in the library. That's most of it.
- **A thin `main`.** `main.rs` only reads the arguments, wires the stages
  together and reports errors. All the logic is in the library, where it can
  be tested without running the program.
- **A real API.** Because the binary only uses public items, the library's
  public interface is exactly what a program needs. Every public item must be
  documented (below), so the API stays usable.

## Modules

One file per crate would get long fast; yeyo has 49 source files. So
a crate is split into **modules**: named containers for functions, types and
other modules. Modules nest, so they form a tree, rooted at the crate root.
The library's root declares just six:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/lib.rs"><code>src/lib.rs</code></a></p>

```rust
//! yeyo: a packet sniffer with a live terminal view and Wireshark-style display filters.
//!
//! This crate is the library behind the `yeyo` binary. Packets flow through
//! five stages, one module each:
//!
//! ```text
//! capture → packet → dissect → filter → render
//! ```
//!
//! Every parser checks lengths before reading and returns an error for bad
//! input instead of panicking.

#![warn(missing_docs)]

pub mod capture;
pub mod dissect;
pub mod error;
pub mod filter;
pub mod packet;
pub mod render;
```

(Some lines of the module documentation are left out here.)

**`mod name;`** declares a module whose code is in another file. The compiler
looks for it in one of two places, relative to the file that declares it:

```text
pub mod error;     →  src/error.rs              a module in one file
pub mod capture;   →  src/capture/mod.rs        a module with submodules
                      (or src/capture.rs, which yeyo doesn't use)
```

A module that has submodules gets a directory. Its `mod.rs` declares the
submodules, which are files in the same directory. Here's the part of the
tree that `main.rs` uses:

```text
yeyo                         (src/lib.rs)
├── capture                  (src/capture/mod.rs)
│   ├── device, feed, frame, options, stats      (private)
│   └── Capture, Options, MAX_SNAPLEN …          (public, re-exported)
├── error                    (src/error.rs)
│   └── YeyoError, Layer
├── filter                   (src/filter/mod.rs)
│   └── Filter
├── packet                   (src/packet/mod.rs)
│   ├── link                 (public module)
│   │   └── LinkType
│   └── ipv4, ipv6, tcp …    (public modules)
└── render                   (src/render/mod.rs)
    └── Keywords, show_tui, print_lines …
```

### Paths and `use`

Every item has a **path** through this tree, with `::` between the parts:
`yeyo::packet::link::LinkType`. Writing the full path everywhere would be
tiring, so **`use`** brings a path into scope under its last name:

```rust
use yeyo::packet::link::LinkType;
```

After that line, `LinkType` on its own means `yeyo::packet::link::LinkType`.

A few forms from `main.rs`:

| `use` line                                   | Brings into scope                                         |
|----------------------------------------------|-----------------------------------------------------------|
| `use std::path::PathBuf;`                    | `PathBuf`, from the standard library (`std`)              |
| `use std::io::{self, IsTerminal};`           | `io` itself, and `IsTerminal`; braces group several names |
| `use yeyo::capture::{self, Capture, …};`     | the module `capture` (for `capture::device(…)`), and `Capture` |

Inside the library, paths start from **`crate`**, the current crate's root,
instead of its name: `use crate::error::YeyoError;`. **`super`** means the
parent module: `use super::{Capture, Frame, Stats};` in
`src/capture/feed.rs` refers to items of `capture`.

### Visibility

Now the second question: which code may use which? Rust's answer starts
strict. Everything is **private** by default: visible only in the module
that defines it and that module's children. You open it up, a step at a
time, with `pub`:

| Written          | Visible in                                                 |
|------------------|------------------------------------------------------------|
| (nothing)        | this module and its submodules                             |
| `pub(super)`     | also the parent module                                     |
| `pub(crate)`     | anywhere in this crate, but not to users of the library    |
| `pub`            | everywhere, including other crates, if its module is reachable |

yeyo uses the narrowest one that works. For example, `Options` is public, but
the helper that converts its snapshot length to the type libpcap wants is only
for the `capture` module:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/options.rs#L25-L33"><code>src/capture/options.rs</code></a></p>

```rust
impl Options {
    pub(super) fn snaplen_bytes(&self) -> i32 {
        let len = if self.snaplen == 0 || self.snaplen > MAX_SNAPLEN {
            MAX_SNAPLEN
        } else {
            self.snaplen
        };
        i32::try_from(len).unwrap_or(i32::MAX)
    }
```

`options` is a submodule of `capture`, so `pub(super)` makes `snaplen_bytes`
callable from `capture/mod.rs`, where `Capture::live` uses it (chapter 5),
and nowhere else. A user of the library can't call it, and no other module of
yeyo can come to depend on it.

### Re-exports: one path per item

A public item is reachable only if every module on its path is public too.
The `render` module keeps its submodules private and makes selected items
public again at its own level with **`pub use`**, a **re-export**:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/mod.rs#L7-L34"><code>src/render/mod.rs</code></a></p>

```rust
mod clock;
mod conversations;
mod detail;
mod highlight;
mod history;
mod json;
mod keywords;
mod lines;
mod packets;
mod picker;
mod prompt;
mod stream;
mod summary;
mod text;
mod theme;
mod tui;
mod wordlist;

pub use conversations::{Conversation, Conversations, Key, Target};
pub use highlight::{Mark, marks};
pub use json::{Json, Meta};
pub use keywords::{
    BUILTIN_KEYWORDS, Keywords, MAX_KEYWORD_LEN, MAX_KEYWORDS, MAX_KEYWORDS_FILE_BYTES,
};
pub use lines::{Format, Lines, print_lines};
pub use stream::{Side, Stream};
pub use text::{human_bytes, printable, wrap, wrap_tagged};
pub use tui::{Flow, View, show_tui};
```

`Keywords` is defined in `render/keywords.rs`, but `keywords` is a private
module, so `yeyo::render::keywords::Keywords` doesn't work outside `render`.
The `pub use` makes it available as `yeyo::render::Keywords`, which is how
`main.rs` imports it. Each item has exactly one public path, and the files
inside `render` can be split or renamed without changing it. Modules with no
`pub use` line, such as `picker`, `summary` and `theme`, are internal to
`render`.

The `packet` module takes the other approach and makes its submodules public
(`pub mod ipv4;`). Each protocol is a namespace of its own, with its own
constants and helpers, so its types are reached through it:
`yeyo::packet::ipv4::Ipv4Header`.

### Trace: resolving `Keywords`

How the compiler finds the `Keywords` in `main.rs`'s
`use yeyo::render::{self, Format, Keywords};`:

```text
step                                         result
───────────────────────────────────────────  ─────────────────────────────────────
yeyo                                         the library crate, src/lib.rs
  ::render       lib.rs: pub mod render;     src/render/mod.rs, public ✓
  ::Keywords     mod.rs: pub use keywords::{…, Keywords, …}
                   keywords                  mod keywords; → src/render/keywords.rs
                   Keywords                  pub struct Keywords, public ✓
result                                       render::keywords::Keywords, reached
                                             through its public path render::Keywords
```

## Documentation comments

Rust has two kinds of documentation comment:

- **`///`** documents the item that follows it: a function, struct, field or
  variant.
- **`//!`** documents the item that *contains* it. At the top of `lib.rs` it
  documents the whole crate; at the top of a `mod.rs`, that module.

Both are written in Markdown, and `cargo doc` turns them into HTML
(Hypertext Markup Language) pages. Code blocks in them are compiled and run
as tests by `cargo test`, unless marked otherwise, like the `text` block
above. These are called **doc tests**, and they keep examples in the
documentation from going stale.

**`#![warn(missing_docs)]`** is an attribute like `#[derive(...)]`, with one
difference: the `!` makes it apply to the item it's *inside*, here the whole
crate. It tells the compiler to warn about every public item without
documentation. yeyo's CI treats every warning as an error, so an undocumented
public item can't be merged.

## Tests

`cargo test` runs three kinds of test:

| Kind             | Where                          | Can see                     |
|------------------|--------------------------------|-----------------------------|
| Unit tests       | `#[cfg(test)]` modules inside `src/` | private items too     |
| Integration tests | `tests/`                      | only the public API         |
| Doc tests        | code blocks in `///` and `//!` | only the public API         |

yeyo uses no unit tests at all: every test is in `tests/`, and anything that
needs testing is reachable through the public API. That keeps the source
files free of test code, and it means the tests check what a user of the
library can actually do.

Cargo compiles each file directly inside `tests/` as its own crate, and each
directory with a `main.rs` as one crate too. yeyo has one test crate per
top-level module, plus one for the binary:

```text
tests/
├── common/mod.rs        helpers that build packets as bytes (not a crate itself)
├── packet/              crate "packet"
│   ├── main.rs          declares the files below as modules
│   ├── ipv4.rs  tcp.rs  …     one file per source file
├── capture/  dissect/  filter/  render/     same pattern
├── error.rs             crate "error"
└── cli.rs               crate "cli": runs the yeyo binary itself
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/render/main.rs"><code>tests/render/main.rs</code></a></p>

```rust
#[path = "../common/mod.rs"]
mod common;

mod browser;
mod conversations;
mod highlight;
mod json;
mod keywords;
mod lines;
mod stream;
mod text;
mod tui;
```

`common/mod.rs` is shared by several test crates, so it isn't in any one of
their directories. The **`#[path = "..."]`** attribute tells the compiler
where to find a module's file when it isn't where `mod` would look.

To run one test crate, or one file of it, name the crate and a filter:

```bash
cargo test --test packet           # every test in tests/packet/
cargo test --test packet ipv4::    # only tests whose path contains "ipv4::"
```

## Commands you'll use

| Command                        | Does                                                       |
|--------------------------------|------------------------------------------------------------|
| `cargo build`                  | Compiles a debug build to `target/debug/yeyo`              |
| `cargo build --release`        | Compiles an optimised build to `target/release/yeyo`       |
| `cargo run -- -r file.pcap`    | Builds, then runs yeyo; arguments after `--` go to yeyo    |
| `cargo test`                   | Builds and runs every test                                 |
| `cargo doc --no-deps --open`   | Builds the API documentation and opens it                  |
| `cargo fmt`                    | Formats all code in the standard style                     |
| `cargo clippy`                 | Runs Clippy, Rust's linter, which reports common mistakes  |

A **debug build** compiles quickly and includes extra checks, such as
stopping the program when an integer overflows. A **release build** takes
longer to compile and runs much faster. Chapter 26 covers `fmt`, Clippy and
how yeyo's CI runs them.

## What to take away

- A package is a folder with a `Cargo.toml`. yeyo's holds two crates: a
  library (`lib.rs`) with all the logic, and a thin binary (`main.rs`).
- `mod name;` pulls in `name.rs` or `name/mod.rs`. The modules form a tree,
  and `use` gives a path through it a short name.
- Everything is private until you say `pub`. Use the narrowest `pub` that
  works, and `pub use` to give an item one tidy public path.
- Tests in `tests/` only see the public API, so that's what they test.

## Try it

1. Your package has `src/lib.rs` and `src/main.rs`. How many crates is that,
   and what kind is each?
2. `Cargo.toml` says `pcap = "2.5.0"`. Can a build pick 2.9.1? 3.0.0? Which
   file records the version it actually picked?
3. Where does the compiler look for `pub mod filter;` declared in
   `src/lib.rs`?
4. Could `src/render/tui.rs` call `Options::snaplen_bytes`? Could
   `src/capture/mod.rs`?
5. Write the `use` line `main.rs` needs for `Ipv4Header`. Why can't the same
   trick work for `yeyo::render::keywords::Keywords`?

<details>
<summary>Answers</summary>

1. Two: a library crate (root `lib.rs`) and a binary crate (root `main.rs`),
   both named `yeyo`.
2. 2.9.1 yes, it's SemVer-compatible. 3.0.0 never. `Cargo.lock` records the
   exact choice.
3. `src/filter/mod.rs`, or `src/filter.rs`. yeyo uses the first.
4. `tui.rs`: no. `pub(super)` on a function in `capture/options.rs` widens it
   to `capture` only. `capture/mod.rs`: yes, it *is* the parent.
5. `use yeyo::packet::ipv4::Ipv4Header;` works because `packet` and `ipv4` are
   both `pub mod`. `render`'s `keywords` module is private, so that path is
   closed; the only public path is the re-export, `yeyo::render::Keywords`.

</details>

<div class="next">

Next: [Errors as values](errors.md), how yeyo reports everything that can go
wrong without `exit()` or crashing.

</div>
