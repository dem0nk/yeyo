# What a packet sniffer is

A **packet sniffer** is a program that records the network traffic passing
through a computer's network interface and shows it to you, one packet at a
time. tcpdump and Wireshark are the best-known examples, and yeyo is one too.

Sniffers have a reputation for being deep magic: kernel drivers, raw sockets,
hex dumps. Don't let that put you off. One C library handles nearly all of
it for us. What's left is reading bytes in a known order, and that's ordinary
programming you already know how to do.

We'll get there by answering four questions, one at a time:

1. What is a packet?
2. How does one reach your machine?
3. How does a program get a copy?
4. What exactly does that program receive?

The answers turn straight into yeyo's first two types: a struct that holds
one captured packet, and an enum that says how to read it. You don't need to
know any networking to follow along; every term is explained the first time
it shows up.

## Packets and layers

Start with something you've done a thousand times: opening a web page. Your
browser sends the text `GET / HTTP/1.1` and a few more lines to a server.
How does that text get there?

Not in one piece. Programs' data is split into **packets**: blocks of bytes,
usually up to about 1500 bytes each, sent one at a time. And each packet is
built in **layers**. Every layer adds a **header**, a block of bytes at the
front holding what that layer needs to know, and treats everything after it
as its **payload**. Here's the browser's request on its way out:

```text
 a browser sends "GET / HTTP/1.1 ..." to a web server

 application  │                                        │ GET / HTTP/1.1 … │
 transport    │                          │ TCP header  │ GET / HTTP/1.1 … │
 network      │            │ IP header   │ TCP header  │ GET / HTTP/1.1 … │
 link         │ Ethernet   │ IP header   │ TCP header  │ GET / HTTP/1.1 … │
              └────────────┴─────────────┴─────────────┴──────────────────┘
                 14 bytes     20 bytes      20 bytes     the HTTP request
```

Read it from the top down. The request starts as plain text. TCP puts its
header in front. IP puts its header in front of that. Ethernet adds the
outermost one. Wrapping data in a header for each layer is called
**encapsulation**, and each layer has a different job:

| Layer       | Example protocols                     | Its header answers                                  |
|-------------|---------------------------------------|-----------------------------------------------------|
| Link        | Ethernet, Wi-Fi                       | Which device on this local network gets the frame?  |
| Network     | IP (Internet Protocol), versions 4 and 6 | Which computer on the internet is it for?        |
| Transport   | TCP (Transmission Control Protocol), UDP (User Datagram Protocol) | Which program on that computer? |
| Application | HTTP, DNS (Domain Name System)        | What is the program actually saying?                |

A packet at the link layer is usually called a **frame**. A sniffer receives
whole frames, so it sees every header, from the link layer down to the
application data. Taking those headers apart again, outermost first, is
called **parsing** or **dissecting** the packet.

That's most of what yeyo does. If you remember one picture from this
chapter, make it the diagram above: a sniffer peels headers off the front,
one layer at a time. Part III does exactly that, one layer per chapter.

## How a frame reaches your machine

On a wired Ethernet network, every network card has a **MAC (Media Access
Control) address**: a 6-byte number, written like `a4:83:e7:1c:22:09`, that
identifies it on the local network. Every Ethernet frame starts with two of
them, the destination and the source:

```text
 ┌──────────────────┬──────────────────┬───────────┬──────────────────────┬─────────┐
 │ destination MAC  │ source MAC       │ EtherType │ payload              │ FCS     │
 │ 6 bytes          │ 6 bytes          │ 2 bytes   │ 46 to 1500 bytes     │ 4 bytes │
 └──────────────────┴──────────────────┴───────────┴──────────────────────┴─────────┘
```

The **EtherType** names the protocol in the payload: `0x0800` for IPv4,
`0x86dd` for IPv6. The **FCS (Frame Check Sequence)** at the end is a checksum
the receiving card uses to detect damaged frames. Most cards check it and
remove it before the operating system sees the frame, so captures usually
don't include it.

The **NIC (Network Interface Controller)**, the hardware that connects the
computer to the network, receives frames and normally keeps only three kinds:
frames addressed to its own MAC address, **broadcast** frames addressed to
everyone (`ff:ff:ff:ff:ff:ff`), and **multicast** frames for groups the
computer has joined. It drops everything else in hardware, before the
operating system ever sees it.

**Promiscuous mode** turns that filtering off: the NIC passes every frame it
receives up to the operating system. Sniffers turn it on, so they can see
traffic between other machines too. yeyo turns it on by default; `-p` leaves
it off.

Promiscuous mode only shows frames that actually *arrive* at the NIC, and on
most modern networks that is not much more than your own traffic:

- A **switch**, the box most wired networks are built around, learns which MAC
  address is behind which of its ports and sends each frame only to the port
  it's for. Other machines' frames never reach your cable. (A switch can be
  told to copy all traffic to one port, called a mirror port or SPAN (Switched
  Port Analyzer) port, which is how networks are monitored on purpose.)
- On **Wi-Fi**, most drivers hand the operating system only the frames for
  this machine, already converted to look like Ethernet frames. Seeing other
  machines' Wi-Fi traffic needs a separate **monitor mode** and the network's
  encryption keys. yeyo doesn't use monitor mode.

So in practice, a sniffer mostly shows traffic to and from the machine it
runs on, plus broadcast and multicast traffic. If you expected to see the
whole office, that may be a letdown, but it's exactly what you want for
debugging your own programs, and it limits what a sniffer can see on a
network you don't control.

## How a program gets a copy

A normal program asks the operating system for data on one connection: one
TCP stream, for example. It never sees headers at all; the operating system
strips them off and hands over just the payload. A sniffer wants the
opposite. It asks for a copy of *every frame* on an interface, headers and
all, before the operating system's network code touches it. Each operating
system has its own mechanism for that. (BSD, Berkeley
Software Distribution, is the family of Unix systems that FreeBSD, OpenBSD and
much of macOS come from.)

| System  | Mechanism                                                         |
|---------|-------------------------------------------------------------------|
| Linux   | `AF_PACKET` sockets, which receive a copy of every frame          |
| macOS, BSD | BPF (Berkeley Packet Filter) devices, `/dev/bpf0`, `/dev/bpf1`, … |
| Windows | The Npcap driver, which hooks into the network stack              |

You don't have to learn any of these. **libpcap** (from "packet capture") is
a C library that hides the differences behind one interface: open an
interface, set some options, read frames. tcpdump, Wireshark and yeyo all
use it. On Windows it is provided by Npcap. yeyo talks to libpcap through
the `pcap` crate, a Rust library that wraps libpcap's C functions (Part II).

Because a sniffer sees traffic belonging to every user and program on the
machine, every operating system restricts it. On Linux it needs root or the
`CAP_NET_RAW` capability; on macOS, access to the `/dev/bpf*` devices, which
belong to root; on Windows, whatever Npcap was installed to allow. That's why
yeyo's live capture usually runs under `sudo`.

### Options a capture is opened with

When a program opens a capture through libpcap, it chooses:

- **The snapshot length (snaplen):** the maximum number of bytes to keep from
  each frame. Keeping only the first 96 bytes, say, keeps all the headers of a
  typical packet but not its payload, which saves memory and disk space. yeyo
  keeps up to 262,144 bytes by default, which in practice is the whole frame.
- **Promiscuous mode:** on or off, as above.
- **A buffer size:** the memory the kernel reserves for frames the program
  hasn't read yet. When it's full, new frames are dropped.
- **A read timeout and immediate mode:** libpcap normally collects frames in
  the buffer and hands them over in batches, which is efficient for a program
  writing to a file. **Immediate mode** delivers each frame as soon as it
  arrives, which a live view needs.

## What libpcap delivers

For each frame, libpcap gives the program the captured bytes plus a small
header with three values:

```text
 ┌──────────────────────────────────────────────────────────┐
 │ timestamp     capture time: seconds and microseconds     │
 │ caplen        how many bytes were captured               │
 │ len           how long the frame was on the wire         │
 ├──────────────────────────────────────────────────────────┤
 │ caplen bytes of the frame, starting at its first header  │
 └──────────────────────────────────────────────────────────┘
```

Why two lengths? Because of the snapshot length. Most of the time they're
equal. But a 1514-byte frame captured with a snaplen of 96 arrives with
`caplen` 96 and `len` 1514: libpcap kept 96 bytes and tells you how many
there were in total. yeyo keeps both, because a header that runs past byte 96 is then
*cut off*, not *broken*, and should be shown as far as it goes (chapter 8).

libpcap also reports one value for the whole capture: the **link type**,
which says what the first header of every frame is. libpcap calls these
**DLT (data link type)** numbers. The kinds yeyo reads:

| DLT                   | Number         | First header                                              |
|-----------------------|----------------|-----------------------------------------------------------|
| `DLT_EN10MB`          | 1              | Ethernet (the name dates from 10 Mbit/s, megabits per second, Ethernet)         |
| `DLT_NULL`, `DLT_LOOP`| 0, 108         | A 4-byte header naming the protocol, on BSD and macOS loopback |
| `DLT_RAW` and others  | 12, 101, 228, 229 | None: the frame starts directly with the IP header     |
| `DLT_LINUX_SLL`, `DLT_LINUX_SLL2` | 113, 276 | A 16- or 20-byte "cooked" header, from Linux's `any` device, which captures every interface at once |

The **loopback interface** (`lo0` on macOS, `lo` on Linux) carries traffic
between programs on the same machine, such as a browser talking to a local
development server. It never touches real hardware, so it has no Ethernet
header; on macOS it uses the 4-byte `DLT_NULL` header instead.

## yeyo's first types

That's all the networking we need for now. Here is where yeyo's code
starts, and everything above becomes just two types: a `Frame`, holding
what libpcap delivered for one packet, and a `LinkType`, saying how to read
the first header.

### `Frame`: one captured packet

yeyo needs one value per captured packet that holds the three things libpcap
delivered: the bytes, the length on the wire and the time. Three pieces of
Rust are enough to read it:

- A **struct** groups named values, called **fields**, into one type. Each
  field has a **type**, written after a colon: `len: u32`.
- **`Vec<u8>`** is a list of bytes. `u8` is an unsigned 8-bit integer, a value
  from 0 to 255: exactly one byte. A `Vec` (**vector**) is a list that lives on
  the heap and can be any length.
- **`Option<T>`** holds either `Some(value)` or `None`. It is how Rust says
  "this value might be missing", without a null that every piece of code must
  remember to check.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/frame.rs#L5-L14"><code>src/capture/frame.rs</code></a></p>

```rust
/// One captured packet as libpcap delivered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Captured bytes; shorter than `len` when the snaplen cut the packet.
    pub data: Vec<u8>,
    /// Length of the packet on the wire.
    pub len: u32,
    /// Capture time, or `None` if the timestamp was invalid.
    pub time: Option<SystemTime>,
}
```

Field by field:

- **`data: Vec<u8>`** holds the captured bytes. `Vec<u8>` is Rust's usual type
  for "some bytes this value owns". Its length, `data.len()`, is libpcap's
  `caplen`, so the struct doesn't store `caplen` separately.
- **`len: u32`** is the length on the wire, an unsigned 32-bit integer
  (0 to about 4.29 billion), the same type libpcap uses for it.
- **`time: Option<SystemTime>`** is the capture time. `SystemTime` is the
  standard library's type for a point in time. A capture file can contain a
  corrupt timestamp; yeyo stores that as `None` and shows the time as
  unknown, instead of showing a wrong time.

**`pub`** makes the struct and each field visible outside the module that
defines it. Without `pub`, other parts of yeyo couldn't read `frame.data`.
Chapter 3 covers visibility in detail.

Lines starting with **`///`** are **doc comments**. They document the item
below them, and `cargo doc` turns them into the API (Application Programming
Interface) documentation.

The line **`#[derive(Debug, Clone, PartialEq, Eq)]`** is an **attribute**:
an instruction to the compiler attached to the item below it. `derive` tells
the compiler to write the code for some standard abilities automatically:

| Derived     | Gives `Frame` the ability to…                                   |
|-------------|------------------------------------------------------------------|
| `Debug`     | be printed for debugging with `{:?}`, field by field             |
| `Clone`     | be copied with `.clone()`, including its bytes                   |
| `PartialEq` | be compared with `==` and `!=`                                   |
| `Eq`        | promise that `==` is a full equivalence: every value equals itself |

The tests need `PartialEq`, to compare a frame read from a file with the
frame they expected.

### `LinkType`: how to read the first header

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/link.rs"><code>src/packet/link.rs</code></a></p>

```rust
const DLT_NULL: i32 = 0;
const DLT_EN10MB: i32 = 1;
const DLT_RAW: i32 = 12;
const LINKTYPE_RAW: i32 = 101;
const DLT_LOOP: i32 = 108;
const DLT_LINUX_SLL: i32 = 113;
const DLT_IPV4: i32 = 228;
const DLT_IPV6: i32 = 229;
const DLT_LINUX_SLL2: i32 = 276;

/// Link layers yeyo can parse, built from a libpcap DLT number with `TryFrom<i32>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LinkType {
    /// Ethernet II (DLT 1).
    #[default]
    Ethernet,
    /// BSD loopback with a 4-byte family header (DLT 0 and 108).
    Loopback,
    /// Raw IP with no link header (DLT 12, 101, 228 and 229).
    Raw,
    /// Linux cooked capture, from the `any` device (DLT 113).
    Cooked,
    /// Linux cooked capture version 2 (DLT 276).
    Cooked2,
}
```

**`const`** declares a **constant**: a named value fixed at compile time.
Writing `DLT_EN10MB` instead of `1` in the code below makes it say which link
type it means. `i32` is a signed 32-bit integer, the type libpcap uses for
DLT numbers.

An **`enum`** (enumeration) is a type whose value is exactly one of a fixed
list of **variants**. A `LinkType` is one of the five listed here, and
nothing else. Compare that with passing the raw `i32` around: any code that
receives an `i32` has to handle 4 billion possible values, most of them
meaningless. Code that receives a `LinkType` handles five, and the compiler
checks that it handles all five (chapter 9).

`LinkType` also derives **`Copy`**. A `Copy` type is duplicated
automatically when assigned or passed to a function, like an integer. That is
fine for a small value like this one; `Frame`, which holds a vector of bytes,
can't be `Copy`, because copying it means copying all of its bytes and Rust
makes that explicit with `.clone()`.

It derives **`Default`** as well, the ability to produce a value when nobody
has chosen one. The compiler can't guess which variant that should be, so
**`#[default]`** marks it: `Ethernet`, the most common link layer.

Several DLT numbers map to the same variant. `DLT_RAW` is 12 on most systems
but 14 on OpenBSD, so capture files store a separate, portable number
instead, `LINKTYPE_RAW` (101). 228 and 229 are raw IP restricted to one IP
version. yeyo's parser tells IPv4 and IPv6 apart from the first byte of the
packet itself, so it reads all of them the same way.

### Turning a DLT number into a `LinkType`

libpcap hands over an `i32`; the packet parser wants a `LinkType`. So we
need a conversion, and it can fail: most numbers aren't a link type yeyo
reads. Before the code, two ideas it rests on:

- A **trait** describes an ability a type can have, as a set of functions the
  type must provide. **`TryFrom<i32>`** is the standard library's trait for
  "can be built from an `i32`, but building it can fail".
- A **`Result`** is either `Ok(value)` on success or `Err(error)` on failure.
  It is how a fallible function returns. Chapter 4 is all about it.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/packet/link.rs#L31-L44"><code>src/packet/link.rs</code></a></p>

```rust
impl TryFrom<i32> for LinkType {
    type Error = YeyoError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            DLT_EN10MB => Ok(LinkType::Ethernet),
            DLT_NULL | DLT_LOOP => Ok(LinkType::Loopback),
            DLT_RAW | LINKTYPE_RAW | DLT_IPV4 | DLT_IPV6 => Ok(LinkType::Raw),
            DLT_LINUX_SLL => Ok(LinkType::Cooked),
            DLT_LINUX_SLL2 => Ok(LinkType::Cooked2),
            other => Err(YeyoError::UnsupportedLinkType(other)),
        }
    }
}
```

`impl TryFrom<i32> for LinkType` **implements** the trait for `LinkType`: it
provides the `try_from` function the trait requires. The trait lets each
implementation choose its error type, with the line `type Error = YeyoError;`.
`Self` means "the type being implemented", here `LinkType`.

**`match`** compares a value against a list of **patterns**, top to bottom,
and runs the code after `=>` for the first pattern that fits:

- A constant, `DLT_EN10MB`, matches when the value equals it.
- `|` joins patterns: `DLT_NULL | DLT_LOOP` matches 0 or 108.
- A plain name, `other`, matches anything and **binds** the value to that
  name, so the code after `=>` can use it. Here it goes into the error, so the
  message can say which number was unsupported.

The compiler requires a `match` to be **exhaustive**: every possible value
must match some pattern. For an `i32`, that means the last arm has to catch
everything the earlier ones didn't. Forgetting it is a compile error, not a
crash at run time.

### Trace

yeyo opens `en0`, a Wi-Fi interface on a Mac. libpcap reports link type 1:

```text
step                                    value
──────────────────────────────────────  ────────────────────────────────────
libpcap's pcap_datalink()               1
LinkType::try_from(1)                   match 1 against each pattern, in order
  DLT_EN10MB (1)                        matches
result                                  Ok(LinkType::Ethernet)
```

Opening `lo0` instead gives 0, which matches `DLT_NULL | DLT_LOOP`, so
`Ok(LinkType::Loopback)`. A capture file of Bluetooth traffic, DLT 187,
matches nothing until `other`, so `Err(UnsupportedLinkType(187))`, and yeyo
stops with `yeyo: unsupported link type 187` before reading a single frame.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/packet/link.rs"><code>tests/packet/link.rs</code></a></p>

```rust
#[test]
fn test_try_from_loopback_ok() {
    assert_eq!(LinkType::try_from(0), Ok(LinkType::Loopback));
    assert_eq!(LinkType::try_from(108), Ok(LinkType::Loopback));
}

#[test]
fn test_try_from_unknown_err() {
    assert_eq!(
        LinkType::try_from(147),
        Err(YeyoError::UnsupportedLinkType(147))
    );
}

#[test]
fn test_try_from_negative_err() {
    assert_eq!(
        LinkType::try_from(-1),
        Err(YeyoError::UnsupportedLinkType(-1))
    );
}
```

**`#[test]`** marks a function as a test; `cargo test` finds and runs every
one. **`assert_eq!(a, b)`** fails the test, printing both values, if `a` and
`b` differ. The `!` marks it as a **macro**: code that generates other code
at compile time. Macros can do things functions can't, such as take any
number of arguments or print the source text of their arguments when they
fail.

Every number in a `|` pattern gets its own check: a typo in any one of them
would make a real link type unreadable. The negative test exists because
libpcap's DLT is a *signed* integer. Nothing in libpcap returns a negative
link type, but the type allows one, so yeyo has to answer it without
crashing.

## Where this is used

`main` turns the capture's number into a `LinkType` once, right after opening
the capture, and hands that `LinkType` to the rest of the pipeline. (The `?`
after each call passes an error up to the caller; chapter 4 explains it.)

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/main.rs#L258-L263"><code>src/main.rs</code></a></p>

```rust
    let mut cap = match &args.read {
        Some(path) => Capture::file(path)?,
        None => Capture::live(capture::device(args.interface.as_deref())?, &options)?,
    };

    let link_type = LinkType::try_from(cap.link_type())?;
```

This keeps the two stages independent. The capture stage only knows libpcap's
numbers, and exposes the link type as a plain `i32`. The packet stage only
knows `LinkType`, and never sees libpcap at all. The conversion between them
happens in exactly one place, at the boundary between the two stages.

## What to take away

If this chapter felt like a lot of new words, hold on to just these:

- A frame is headers in front of headers in front of data. A sniffer peels
  them off, outermost first.
- libpcap does the hard part: it hands us each frame's bytes, its length on
  the wire and its capture time.
- In yeyo, that's a `Frame`. The capture's link type, a plain number from
  libpcap, becomes a `LinkType` enum in exactly one place.
- An enum plus an exhaustive `match` means the compiler checks we handled
  every case.

## Try it

1. A 1514-byte frame is captured with a snaplen of 128. What are `caplen`,
   `len` and `frame.data.len()`?
2. You run yeyo on a laptop on office Wi-Fi with promiscuous mode on. Will
   you see a colleague's web traffic? Why or why not?
3. What does `LinkType::try_from(101)` return? And `LinkType::try_from(14)`?
4. Why can `LinkType` derive `Copy` but `Frame` can't?
5. Delete the `other =>` arm from the `match`. What happens, and when?

<details>
<summary>Answers</summary>

1. `caplen` 128, `len` 1514, `frame.data.len()` 128. `data` holds only what
   was captured.
2. No. The Wi-Fi driver hands the operating system only this machine's frames,
   and seeing others needs monitor mode and the network's keys. Promiscuous
   mode can't show frames that never arrive.
3. `Ok(LinkType::Raw)`: 101 is the portable `LINKTYPE_RAW`. 14 is
   `Err(UnsupportedLinkType(14))`: it's raw IP only on OpenBSD, and yeyo
   doesn't list it. OpenBSD capture files store 101 instead.
4. `LinkType` is a small value with no heap data, so copying it is free.
   `Frame` owns a `Vec<u8>`; copying it means copying every byte, and Rust
   makes that visible by requiring `.clone()`.
5. A compile error, before the program ever runs: the `match` is no longer
   exhaustive, because most `i32` values match no pattern.

</details>

<div class="next">

Next: [The C program we started from](c-original.md), the tutorial program
yeyo began as, and the problems Rust lets us fix.

</div>
