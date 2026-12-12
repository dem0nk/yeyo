# Building yeyo

<p class="lead">This book builds yeyo, a packet sniffer for the terminal, from its
first line of Rust to a published release. Along the way it teaches Rust, how
network packets are put together, and how to engineer a command-line tool that
other people can rely on.</p>

yeyo is a real tool. It captures network traffic, takes every packet apart
layer by layer, reads HTTP (Hypertext Transfer Protocol) requests inside them,
filters them with a small expression language, and shows the result live in
the terminal. Every piece of code in this book is yeyo's actual source code.
Nothing is simplified for teaching, so everything you read here can be found,
run and changed in the repository.

The user guide at [dem0nk.github.io/yeyo](https://dem0nk.github.io/yeyo/)
explains how to *use* yeyo. This book explains how it is *built*, and why it is
built that way.

## Who this book is for

You should have written programs in some language before: variables,
functions, loops and `if` should be familiar. You don't need to know Rust, and
you don't need to know how networks work. Both are taught from the beginning,
at the point where the code first needs them.

If you already know Rust, the networking chapters (Parts II and III) and the
engineering chapters (Part VII) stand on their own.

## What you'll build

yeyo works as a pipeline: a chain of stages, where each stage takes the
previous stage's output, does one job, and passes its result on.

```text
 network interface or .pcap file
            │
            ▼
 ┌───────────────────┐
 │ capture           │  ask the operating system for packets (Part II)
 └─────────┬─────────┘
           │  raw bytes + metadata
           ▼
 ┌───────────────────┐
 │ packet            │  bytes into typed headers, layer by layer (Part III)
 └─────────┬─────────┘
           │  Packet
           ▼
 ┌───────────────────┐
 │ dissect           │  read HTTP, forms, DNS and TLS names (Part IV)
 └─────────┬─────────┘
           ▼
 ┌───────────────────┐
 │ filter            │  keep packets that match  tcp.port == 443  (Part V)
 └─────────┬─────────┘
           ▼
 ┌───────────────────┐
 │ render            │  live terminal view, or one line per packet (Part VI)
 └───────────────────┘
```

Part I lays the foundations that every stage relies on, and Part VII turns the
working program into something other people can download, install and trust.

## How each chapter works

Chapters follow the code in the order it runs. A typical section:

1. **States the job.** What this piece of code has to do, and what goes wrong
   without it.
2. **Explains the format or idea.** For example, how the bytes of a header are
   laid out, with diagrams.
3. **Explains the Rust.** Each language feature is explained the first time it
   appears, before the code that uses it.
4. **Shows the code.** Excerpts from yeyo's source, each linked to the exact
   lines in the repository.
5. **Traces it.** One real input, step by step, with the values at each step.
6. **Shows the tests.** The tests that check the code, and what each one is
   trying to break.

Abbreviations are written out in full the first time they appear, and all of
them are listed on the [Abbreviations](abbreviations.md) page at the end.

## The code in this book

All code is taken from **yeyo v0.2.1**. Every excerpt links to its lines in
that release, for example
[`src/main.rs`](https://github.com/dem0nk/yeyo/blob/v0.2.1/src/main.rs#L196-L205).
A release's code never changes, so the links keep pointing at exactly what the
book describes, even after the code moves on.

One addition came after v0.2.1: the `lint` workflow (chapter 27), which
changed how yeyo is checked but not the program, so it has no release of its
own. Its excerpts, and those from the `CONTRIBUTING.md` it updated, link to
commit `3be6e4d` on `master` instead. A second came later: pinning the
actions, images and downloads the workflows use (end of chapter 27, and
chapter 30), whose excerpts link to commit `b85cc35`.

Chapter 17, *Names in encrypted traffic*, was added with yeyo v0.3.0 and
quotes that release instead, since the code it explains didn't exist in
v0.2.1. Where v0.3.0 changed code an earlier chapter shows, chapter 17 shows
the new version.

Excerpts sometimes leave out lines that don't matter to the point being made.
The link always leads to the complete code.

## Setting up

To follow along, install Rust with [rustup](https://rustup.rs) and the development
files of libpcap, the packet capture library yeyo is built on (the [installation guide](https://dem0nk.github.io/yeyo/getting-started/installation.html#build-from-source)
lists the command for each system). Then get the code at the version this book
describes:

```bash
git clone https://github.com/dem0nk/yeyo.git
cd yeyo
git switch --detach v0.2.1
cargo test
```

`git switch --detach v0.2.1` checks out the code exactly as it was released as
v0.2.1. `cargo test` builds yeyo and runs its tests. If they pass, everything
is in place.

To see yeyo run, capture on the loopback interface, the virtual interface
that carries traffic between programs on the same machine. Capturing needs
administrator rights, hence `sudo`:

```bash
cargo build
sudo target/debug/yeyo -i lo0        # macOS; the interface is "lo" on Linux
```

In a second terminal, `curl http://127.0.0.1:9/` sends a request to the
loopback interface that yeyo will show. Press `q` to quit.

<div class="next">

Start with [What a packet sniffer is](foundations/packet-sniffer.md).

</div>
