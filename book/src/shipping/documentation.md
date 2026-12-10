# Documentation

A tool nobody can figure out is a tool nobody uses. yeyo explains itself in
four places, each written for a different reader with a different question:

| Where             | Reader                          | Question                          | Read in                  |
|-------------------|---------------------------------|-----------------------------------|--------------------------|
| `yeyo --help`     | someone at the terminal         | "what was that flag called?"      | the terminal             |
| API docs (rustdoc) | a Rust programmer using the library | "what does this function take and return?" | a browser, from `cargo doc` |
| the user guide    | someone using yeyo              | "how do I do this?"               | dem0nk.github.io/yeyo    |
| this book         | someone learning to build it    | "how does it work, and why?"      | dem0nk.github.io/yeyo/book |

Plus two files at the top of the repository: `README.md`, the first page a
visitor to the repository sees, and `CONTRIBUTING.md`, for people who want
to change yeyo (chapter 30).

Documentation is usually the part written last and checked never. yeyo's
is written for four different readers, and as much of it as possible is
checked by tools, built by CI, and kept at addresses that don't break.

Keeping the four apart matters more than it seems. A user guide that
explains Rust loses the user; a book that lists every flag duplicates the
reference and goes stale. Each place says what its reader needs, and links
to the others for the rest.

## `--help`

The help text is the documentation people read most, because it's already
there when they need it. clap builds it from the `Args` struct (chapter 4),
and it comes in two lengths.

`-h` is a summary that fits on one screen. Here is the real output:

```text
Packet sniffer with a live terminal view and Wireshark-style display filters

Usage: yeyo [OPTIONS]

Options:
  -i, --interface <NAME>       Interface to capture on (e.g. en0)
  -r, --read <FILE>            Read packets from a .pcap file
  -w, --write <FILE>           Save every captured packet to a .pcap file
  -f, --capture-filter <BPF>   BPF capture filter (e.g. "tcp port 80")
  -Y, --display-filter <EXPR>  Display filter (e.g. "tcp.port == 443")
  -k, --keywords <LIST>        More keywords to highlight (e.g. "pam,boom")
  -K, --keywords-file <FILE>   Read more keywords from a file, one per line
  -s, --snaplen <BYTES>        Keep only the first N bytes of each packet
  -p, --no-promiscuous-mode    Don't put the interface into promiscuous mode
  -B, --buffer-size <KiB>      Kernel buffer size in KiB
  -D, --list-interfaces        List capture interfaces and exit
  -h, --help                   Print help (see more with '--help')
  -V, --version                Print version

Examples:
  sudo yeyo -i en0
  sudo yeyo -f 'tcp port 80' -Y 'http.request.method == POST'

Run 'yeyo --help' for display-filter fields, keys and permissions.
```

`--help` is the full reference, 123 lines: every option with a paragraph,
then sections on output, the display-filter language, keys, keywords and
permissions. Someone offline, on a server, with no browser, can still learn
every part of yeyo from it.

### Where the text comes from

Each option's help is its `///` doc comment:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/main.rs#L76-L87"><code>src/main.rs</code></a></p>

```rust
    /// Read packets from a .pcap file
    ///
    /// Reads a saved capture instead of a live interface. Needs no
    /// privileges. Can't be combined with -i, -s, -p or -B.
    #[arg(
        short,
        long,
        value_name = "FILE",
        conflicts_with = "interface",
        verbatim_doc_comment
    )]
    read: Option<PathBuf>,
```

clap splits the comment at the first blank line. The first paragraph is the
one-line description in `-h`; the whole comment is the paragraph in
`--help`:

```text
-h:      -r, --read <FILE>            Read packets from a .pcap file

--help:  -r, --read <FILE>
                 Read packets from a .pcap file

                 Reads a saved capture instead of a live interface. Needs no
                 privileges. Can't be combined with -i, -s, -p or -B.
```

So the same comment documents the field for someone reading the code and
the option for someone running yeyo, and the two can't disagree.

`value_name = "FILE"` sets the placeholder after the option. Without it,
clap uses the field's name in capitals, `<READ>`, which says nothing about
what to type. `verbatim_doc_comment` keeps the comment's line breaks as
written. By default clap re-wraps the text, which would join the lines and
break carefully aligned text.

The sections after the options come from two constants, attached to the
struct:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/main.rs#L11-L25"><code>src/main.rs</code></a></p>

```rust
const SHORT_HELP: &str = "\
Examples:
  sudo yeyo -i en0
  sudo yeyo -f 'tcp port 80' -Y 'http.request.method == POST'

Run 'yeyo --help' for display-filter fields, keys and permissions.";

const LONG_HELP: &str = "\
Examples:
  sudo yeyo -i en0                     watch everything on en0
  sudo yeyo -f 'tcp port 80' -Y 'http.request.method == POST'
  sudo yeyo -w dns.pcap -Y 'udp.port == 53'
  yeyo -r dns.pcap -Y 'ip.addr == 10.0.0.0/8' | less

Output:
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/main.rs#L66-L68"><code>src/main.rs</code></a></p>

```rust
/// Packet sniffer with a live terminal view and Wireshark-style display filters
#[derive(Parser)]
#[command(version, about, after_help = SHORT_HELP, after_long_help = LONG_HELP)]
```

`after_help` is printed after the options for `-h`, `after_long_help` for
`--help`. `about`, given no value, takes the first line of both from
`Cargo.toml`'s `description`, the same sentence as the struct's doc comment;
`version` adds `-V`, reading the number from `Cargo.toml` too.

The `\` right after the opening quote is a Rust string escape: a backslash
at the end of a line skips the line break and any spaces at the start of the
next line. Here it lets the text start on its own line in the source while
the string itself starts with `Examples:`.

### Testing the help

Help text goes stale like comments do: a new flag isn't added to it, an
example stops being valid after the filter language changes. So
`tests/cli.rs` tests it like any other output. Two of those tests:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/cli.rs#L337-L365"><code>tests/cli.rs</code></a></p>

```rust
#[test]
fn test_help_examples_filters_parse_ok() -> Result<(), Box<dyn Error>> {
    let text = help("--help")?;

    for line in text.lines().filter(|line| line.contains("-Y '")) {
        let expr = line
            .split("-Y '")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .ok_or("unterminated example")?;
        assert!(
            yeyo::filter::Filter::parse(expr).is_ok(),
            "example filter doesn't parse: {expr}"
        );
    }
    Ok(())
}

#[test]
fn test_help_fits_80_columns_ok() -> Result<(), Box<dyn Error>> {
    for flag in ["-h", "--help"] {
        let text = help(flag)?;
        for line in text.lines() {
            let width = line.chars().count();
            assert!(width <= 80, "{flag} line is {width} wide: {line}");
        }
    }
    Ok(())
}
```

The first finds every example in `--help` that uses `-Y`, cuts out the
filter between the quotes, and parses it with the real parser. Traced on
one line of the output:

```text
line:            "  sudo yeyo -w dns.pcap -Y 'udp.port == 53'"
.split("-Y '")   → ["  sudo yeyo -w dns.pcap ", "udp.port == 53'"]
.nth(1)          → Some("udp.port == 53'")
.split('\'')     → ["udp.port == 53", ""]
.next()          → Some("udp.port == 53")
Filter::parse("udp.port == 53")  → Ok
```

If a future change renamed `udp.port`, the parser and this example would
disagree, and the test would fail, instead of a user copying an example
that doesn't work.

The second keeps every line within 80 columns, the width of a classic
terminal, so the help never wraps in the middle of a line. It counts
`chars()`, not bytes, because the help contains `↑↓`, which are three bytes
each in UTF-8 but one column on screen.

The others check that both help lengths list all 13 flags, that `--help`
lists all 21 filter fields and all six sections, that `-h`
is less than half as long as `--help`, and that none of clap's default
placeholders such as `<READ>` are left.

## API documentation

yeyo's library is used by one program, its own binary. But it's written as
a library anyone could use, and chapter 3 explained the reason: tests in
`tests/` can only use the public API, so the public API has to be complete
and usable. Its documentation is what `cargo doc` builds from `//!` and `///`
comments.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/lib.rs#L1-L21"><code>src/lib.rs</code></a></p>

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
//! - [`capture`]: libpcap handles for live interfaces and savefiles, run on a
//!   worker thread.
//! - [`packet`]: raw bytes into typed link, network and transport headers.
//! - [`dissect`]: application payloads (HTTP/1.x, urlencoded forms).
//! - [`filter`]: the `-Y` display-filter language.
//! - [`render`]: the live view and the plain line output.
//! - [`error`]: [`YeyoError`](error::YeyoError), shared by every stage.
//!
//! Every parser checks lengths before reading and returns an error for bad
//! input instead of panicking.

#![warn(missing_docs)]
```

This is the front page of the generated documentation. The names in square
brackets and backticks, like `` [`capture`] ``, are **intra-doc links**:
rustdoc finds the item by its Rust path and links to its page.
`[`YeyoError`](error::YeyoError)` shows one name and links to another path.
Because the links are paths, not URLs, rustdoc checks them: rename the
`error` module and the link is a warning, which `-D warnings` turns into a
failed `lint` job (chapter 26).

Chapter 25 covered the rules: `missing_docs` makes every public item need a
comment, functions that return `Result` get an `# Errors` section, and five
entry points carry a runnable example.

## The user guide

The user guide is an **mdBook**: a set of Markdown files plus a
`SUMMARY.md` table of contents, which the `mdbook` tool turns into a website
with navigation, search and a light and dark theme. It lives in `docs/`.

### Grouped by what the reader wants

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/docs/src/SUMMARY.md"><code>docs/src/SUMMARY.md</code></a></p>

```markdown
# Summary

[Introduction](introduction.md)

# Getting started

- [Installation](getting-started/installation.md)
- [Your first capture](getting-started/first-capture.md)
- [Permissions](getting-started/permissions.md)

# User guide

- [The live view](guide/live-view.md)
- [Reading and saving files](guide/files.md)
- [Capture filters](guide/capture-filters.md)
- [Display filters](guide/display-filters.md)

# Reference

- [Command-line options](reference/options.md)
- [Display filter fields](reference/filter-fields.md)
- [Keyboard shortcuts](reference/keys.md)
- [Output format](reference/output.md)

# Help

- [Troubleshooting](troubleshooting.md)
- [Architecture](architecture.md)
```

The groups are not topics. They're kinds of reading, and a page that mixes
two kinds serves neither:

| Group            | The reader…                          | A page…                                          |
|------------------|--------------------------------------|--------------------------------------------------|
| Getting started  | is new, and follows along in order   | teaches, step by step, with one path through     |
| User guide       | has a task                           | explains how to do it, and why it works that way |
| Reference        | knows what they're looking for       | lists facts, complete and in a fixed order       |
| Troubleshooting  | has an error message                 | starts from the message and gives the fix        |

The same fact can appear in several groups, written differently. The `-Y`
flag is a step in *Your first capture*, a whole task in *Display filters*,
a row in *Command-line options*, and the subject of the
`invalid display filter` entry in *Troubleshooting*.

### Troubleshooting starts from the message

Every troubleshooting entry's heading is the exact message the user sees:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/docs/src/troubleshooting.md#L1-L11"><code>docs/src/troubleshooting.md</code></a></p>

```markdown
# Troubleshooting

Each entry starts with the message you see.

## Installing

### `yeyo-install: error: checksum mismatch`

The downloaded archive doesn't match the release's `SHA256SUMS`, so it was
damaged or changed on the way, and nothing was installed. Run the command
again; if it keeps failing, [open an issue](https://github.com/dem0nk/yeyo/issues/new).
```

A user with an error copies it into the search box, of the site or of a
search engine. A heading that matches the message word for word is what
that search finds. A heading like "Download problems" wouldn't be.

This is also why yeyo's messages are written carefully in the code: each
one is a search term someone will type.

### Old addresses keep working

The first version of the docs had a different page structure. People had
already linked to its pages, so when the docs were reorganised, the old
addresses were kept as **redirects**: tiny pages that send the browser on to
the new address.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/docs/book.toml#L21-L25"><code>docs/book.toml</code></a></p>

```toml
# Pages from the first version of these docs.
[output.html.redirect]
"/usage.html" = "getting-started/installation.html"
"/filters.html" = "guide/display-filters.html"
"/contributing.html" = "https://github.com/dem0nk/yeyo/blob/master/CONTRIBUTING.md"
```

A link someone posted in an issue or a forum a year ago still lands on the
right page. The contributing page left the docs entirely, for
`CONTRIBUTING.md`, where GitHub shows it to people opening a pull request,
and its redirect points there.

### The demo

The user guide's front page opens with an animated GIF (Graphics
Interchange Format) of the live view following an HTTP conversation. It was
recorded on the loopback interface, where the machine talks to itself, so
it shows real yeyo output but no real network: no addresses, hostnames or
traffic from anyone else. Anything a sniffer's screenshots show is,
after all, someone's traffic.

## This book

*Building yeyo* is a second mdBook, in `book/`. Its rules came from what a
teaching text about real code can get wrong.

**Code is quoted, never rewritten.** Every Rust excerpt is copied line for
line from the source at a tag, and every excerpt says where it's from with a
link to its exact lines, like this one:

```text
From src/main.rs   →  https://github.com/dem0nk/yeyo/blob/v0.2.1/src/main.rs#L76-L87
```

A simplified version of the code would be easier to read and wrong in some
detail, and the detail is usually the point.

**The tag pins it.** A link to `blob/master/src/main.rs#L76` points at
whatever is on line 76 today, which after the next change is something else.
A link to `blob/v0.2.1/…` points at the code as it was in that release,
forever. So the book's code stays correct as yeyo changes, and is updated
deliberately, by moving the whole book to a new tag.

**The excerpts don't run.** Code blocks in an mdBook are, by default, shown
with a button that runs them on the Rust Playground, a website that compiles
Rust. An excerpt from `tui.rs` can't compile on its own, so the button would
always fail. The book's `book.toml` turns it off:

```toml
# Code in this book is excerpted from yeyo's source, so it can't run on its own.
[output.html.playground]
runnable = false
```

(The book's files are added by the pull request that publishes it, so they
aren't part of v0.2.1, and this excerpt has no link.)

## Publishing: `docs.yml`

Both books are published on **GitHub Pages**, GitHub's free hosting for a
repository's static website, at `dem0nk.github.io/yeyo/`.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/.github/workflows/docs.yml#L1-L46"><code>.github/workflows/docs.yml</code></a></p>

```yaml
name: docs

on:
  push:
    branches: [master]
    paths: ["docs/**", ".github/workflows/docs.yml"]
  workflow_dispatch:

permissions:
  contents: read
  pages: write
  id-token: write

concurrency:
  group: pages
  cancel-in-progress: false

jobs:
  build:
    runs-on: ubuntu-latest
    env:
      MDBOOK_VERSION: 0.5.4
    steps:
      - uses: actions/checkout@v4
      - name: Install mdBook
        run: |
          url="https://github.com/rust-lang/mdBook/releases/download/v${MDBOOK_VERSION}/mdbook-v${MDBOOK_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
          mkdir -p "$HOME/bin"
          curl -sSL "$url" | tar -xz -C "$HOME/bin"
          echo "$HOME/bin" >> "$GITHUB_PATH"
      - name: Build the book
        run: mdbook build docs
      - uses: actions/configure-pages@v5
      - uses: actions/upload-pages-artifact@v3
        with:
          path: docs/book

  deploy:
    needs: build
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - id: deployment
        uses: actions/deploy-pages@v4
```

**When.** Only pushes to `master` that change the docs (or this workflow)
start it. A pull request doesn't publish: the site always shows what's on
`master`, the documentation for the code users can install.

**Permissions.** `pages: write` allows publishing to Pages, and
`id-token: write` allows the job to request an identity token, a signed
statement from GitHub that says "this is the `docs` workflow of
`dem0nk/yeyo`". `deploy-pages` presents that token to Pages to prove where
the site came from, instead of using a stored password. Neither job can
change the repository: `contents` stays `read`.

**One at a time.** `concurrency: group: pages` puts every run in one queue,
so two quick merges can't publish at the same moment and leave the site
half one and half the other. `cancel-in-progress: false` lets a running
publish finish instead of being cut off by a newer one.

**A pinned mdBook.** The job downloads mdBook 0.5.4, a released binary,
rather than the newest version or building it with `cargo install`
(minutes of compiling). A new mdBook can change how pages look or which
settings it accepts; a fixed version means the site changes only when the
docs do. `GITHUB_PATH` works like `GITHUB_ENV` in chapter 26: a folder
appended to it is on the `PATH` for every later step.

A fixed version doesn't prove the download is the file mdBook published.
After v0.2.1, the step was changed to check the archive's SHA-256 before
unpacking it, the same check the Npcap SDK gets (chapter 26, "Pinning what
CI runs"):

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/b85cc35/.github/workflows/docs.yml#L22-L33"><code>.github/workflows/docs.yml</code></a></p>

```yaml
      MDBOOK_VERSION: 0.5.4
      MDBOOK_SHA256: 3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Install mdBook
        run: |
          url="https://github.com/rust-lang/mdBook/releases/download/v${MDBOOK_VERSION}/mdbook-v${MDBOOK_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
          mkdir -p "$HOME/bin"
          curl -fsSL "$url" -o mdbook.tar.gz
          echo "$MDBOOK_SHA256  mdbook.tar.gz" | sha256sum -c -
          tar -xzf mdbook.tar.gz -C "$HOME/bin"
          echo "$HOME/bin" >> "$GITHUB_PATH"
```

`sha256sum -c -` reads "hash, two spaces, file name" lines from its input
and fails if the file's hash differs, so a changed download stops the job
before anything in it runs. `curl -f` also fails on an HTTP error page,
which the old pipe would have handed to `tar`.

**Build, then deploy.** `mdbook build docs` writes the site into
`docs/book/`. `upload-pages-artifact` packs that folder as an artifact, and
the `deploy` job hands it to Pages. The `environment: github-pages` block
records each deployment on the repository's page, with the site's address
as its link.

### Two books, one site

A repository gets one Pages site. The user guide is the site's root, so the
book has to live inside it, under `/book/`. This book's pull request changes
the build step to produce both into one folder:

```diff
-    paths: ["docs/**", ".github/workflows/docs.yml"]
+    paths: ["docs/**", "book/**", ".github/workflows/docs.yml"]
…
-      - name: Build the book
-        run: mdbook build docs
+      # The user docs are the site's root; the teaching book lives under /book/.
+      - name: Build the docs and the book
+        run: |
+          mdbook build docs -d "$PWD/site"
+          mdbook build book -d "$PWD/site/book"
…
-          path: docs/book
+          path: site
```

`-d` sets the output folder. The result is one folder, `site/`, holding the
user guide with the book in its `book/` subfolder, and that folder is what
gets published:

```text
site/                     →  https://dem0nk.github.io/yeyo/
├── index.html
├── getting-started/…
├── …
└── book/                 →  https://dem0nk.github.io/yeyo/book/
    ├── index.html
    └── …
```

Each book's `site-url` setting (`/yeyo/` and `/yeyo/book/`) tells mdBook
where it will be served from, so the links on its 404 page and between its
pages resolve correctly at that address. And `paths:` gains `book/**`, so a
change to the book publishes the site too.

## What to take away

- Four places, four readers: `--help` for the flag you forgot, rustdoc for
  the library, the user guide for how to do a task, this book for how it
  works. Each links to the others instead of repeating them.
- As much as possible is checked by tools: tests on the help text, and
  `missing_docs` with `-D warnings` on every public item.
- Troubleshooting pages start from the exact error message a user sees.
- Addresses don't break: old pages redirect to new ones, and `docs.yml`
  publishes both books to one site.

## Try it

1. A user on a server with no browser wants to know which display-filter
   fields exist. Where do they look?
2. Someone wants to know what `Filter::parse` returns on an error. Which of
   the four places answers that?
3. Someone posted a link to `/yeyo/filters.html` a year ago. What happens when
   it's clicked today?
4. Why is the book built into `site/book` instead of being published as its
   own site?
5. A pull request changes only `book/src/foundations/errors.md`. Does
   `docs.yml` deploy anything when it's merged?

<details>
<summary>Answers</summary>

1. `yeyo --help`: the full help has a section on the display-filter
   language.
2. The API docs: `Filter::parse` has an `# Errors` section.
3. The redirect in `docs/book.toml` sends the browser to
   `guide/display-filters.html`.
4. A repository gets one Pages site. The user guide is its root, so the book
   lives in a subfolder of it.
5. Yes. `paths:` includes `book/**`, so a push to `master` that touches the
   book rebuilds and deploys the site.

</details>

<div class="next">

Next: [The workflow](workflow.md), how a change moves from a branch to a
release, and the end of the book.

</div>
