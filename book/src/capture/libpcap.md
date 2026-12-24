# Talking to libpcap

The `capture` module is the only part of yeyo that knows libpcap exists. Its
job ends at "here are the raw bytes": it picks an interface, opens it with the
right options, reads frames, and hands them to the rest of the program on
another thread. It never looks inside a frame.

This is the longest chapter in Part II, and the first with threads in it.
Threads have a reputation for being where programs go to die. Here there are
exactly two, they share one flag and one queue, and Rust checks at compile
time that they can't trip over each other. The hard part is the order in
which things are shut down, and that's spelled out step by step.

It's a long chapter, so here's a map. We'll follow one live capture from start
to finish, in the order `main` drives it, and you can come back to this
table whenever you lose your place:

```text
main.rs                          capture module
───────                          ──────────────
capture::device(name)        ──▶ pick an interface              (device.rs)
Capture::live(device, &opts) ──▶ open it with libpcap           (mod.rs, options.rs)
cap.filter(expr)             ──▶ install a BPF filter           (chapter 6)
cap.save_to(path)            ──▶ also write a .pcap file        (chapter 7)
cap.stopper() + ctrlc        ──▶ a handle that can stop it      (mod.rs)
cap.spawn()                  ──▶ read frames on a worker thread (feed.rs)
   feed.recv() …             ◀── one Frame at a time
feed.finish()                ──▶ stop, join, return Stats       (feed.rs, stats.rs)
```

## Choosing an interface

A computer has several network interfaces: a Wi-Fi card, perhaps a wired
port, the loopback interface, VPN tunnels, virtual interfaces for containers.
`yeyo -i en0` names one. Without `-i`, yeyo picks one itself.

Without `-i`, the question is simple to say: of all the interfaces, which is
the first one that's actually usable? In Rust that's three method calls in a
chain. They're **iterator adapters**: methods that take an iterator and return a new
one, evaluated lazily, one item at a time.

- **`into_iter()`** turns the `Vec<Device>` into an iterator that gives away
  each `Device` by value. The vector is consumed; that's fine, because the
  chosen `Device` is returned and the rest are no longer needed.
- **`find(is_usable)`** returns the first item for which `is_usable` returns
  `true`, as `Some(device)`, or `None` if there is none. It stops at the
  first match. A function's name can be passed wherever a closure is
  expected.
- **`ok_or(YeyoError::NoDevice)`** converts the `Option` into a `Result`:
  `Some(d)` becomes `Ok(d)`, `None` becomes `Err(NoDevice)`.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/device.rs#L36-L60"><code>src/capture/device.rs</code></a></p>

```rust
/// Returns the named device, or the first usable one when `name` is `None`.
///
/// # Errors
///
/// [`YeyoError::NoDevice`] if no interface is up and connected, or a capture
/// error if libpcap can't list devices.
pub fn device(name: Option<&str>) -> Result<Device, YeyoError> {
    match name {
        Some(name) => Ok(Device::from(name)),
        None => first_connected(Device::list()?),
    }
}

/// Picks the first device that is up, running, connected, not loopback and not
/// a Windows WAN Miniport adapter.
///
/// # Errors
///
/// [`YeyoError::NoDevice`] if none qualifies.
pub fn first_connected(devices: Vec<Device>) -> Result<Device, YeyoError> {
    devices
        .into_iter()
        .find(is_usable)
        .ok_or(YeyoError::NoDevice)
}
```

`Device` is the `pcap` crate's description of an interface: its name, an
optional description, its addresses, and status flags.

- **A name was given.** `Device::from(name)` builds a `Device` holding just
  that name. Nothing checks yet that the interface exists. If it doesn't,
  opening it fails a moment later with a message from libpcap that names the
  interface, which is the most precise error available.
- **No name.** `Device::list()` asks libpcap for every interface it can
  capture on (the C function `pcap_findalldevs`), and `first_connected`
  picks one.

`main` passes `args.interface.as_deref()`. The argument is an
`Option<String>`; **`as_deref`** turns it into an `Option<&str>`, borrowing the
text inside instead of moving it out, which is what `device` takes.

### Picking the first usable interface

`find` needs a rule for "usable". It's one function, `is_usable`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/device.rs#L89-L105"><code>src/capture/device.rs</code></a></p>

```rust
// The first interface that is up and connected, like tcpdump's default pick.
fn is_usable(d: &Device) -> bool {
    d.flags.is_up()
        && d.flags.is_running()
        && !d.flags.is_loopback()
        && d.flags.connection_status == ConnectionStatus::Connected
        && !is_wan_miniport(d)
}

// Windows lists its internal WAN Miniport adapters as up and connected, often
// first, but they carry no real traffic.
fn is_wan_miniport(d: &Device) -> bool {
    d.desc.as_deref().is_some_and(|desc| {
        desc.get(..WAN_MINIPORT.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(WAN_MINIPORT))
    })
}
```

An interface is usable when all five conditions hold:

| Condition                         | Rules out                                                |
|-----------------------------------|----------------------------------------------------------|
| `is_up()`                         | interfaces switched off by the administrator             |
| `is_running()`                    | interfaces whose driver isn't ready                      |
| `!is_loopback()`                  | `lo0` / `lo`: traffic between local programs only        |
| `connection_status == Connected`  | a Wi-Fi card not joined to a network, an unplugged cable |
| `!is_wan_miniport(d)`             | Windows' internal adapters, see below                    |

`&&` evaluates left to right and stops at the first `false`, so the string
comparison in `is_wan_miniport` only runs for interfaces that passed the
cheaper flag checks.

### The WAN Miniport check

Windows creates virtual adapters named "WAN Miniport (IP)", "WAN Miniport
(IPv6)" and so on, used internally for dial-up and VPN connections (WAN is
Wide Area Network). Npcap reports them as up and connected, and often lists
them first. They carry no traffic, so a sniffer that picked one would show
nothing. Their names are generated identifiers like `\Device\NPF_{0C9F…}`, so
the only way to recognise them is the description.

The check reads, inside out:

- **`d.desc.as_deref()`** turns the `Option<String>` description into an
  `Option<&str>`.
- **`.is_some_and(|desc| …)`** returns `false` for `None`, and otherwise the
  closure's answer. A device without a description isn't a WAN Miniport.
- **`desc.get(..WAN_MINIPORT.len())`** takes the first 12 bytes of the
  description, the length of `"WAN Miniport"`. It returns an `Option`
  because the range may not be valid.
- **`.eq_ignore_ascii_case(WAN_MINIPORT)`** compares, ignoring the case of
  ASCII (American Standard Code for Information Interchange) letters, so
  `wan miniport (SSTP)` is caught too.

Why `get` and not `desc[..12]`? Indexing a string by a byte range **panics**
in two cases: if the string is shorter than the range, and if the range ends
in the middle of a character. Rust strings are UTF-8, where characters
outside ASCII take 2 to 4 bytes, and a `&str` must always be valid UTF-8, so
cutting a character in half is refused. A description such as `"WAN"`, or one
with an accented letter around byte 12, would crash a program that indexes.
`get` returns `None` in both cases instead, and `is_some_and` turns that into
`false`.

### Tests

The tests build `Device` values by hand, so they run anywhere, without real
interfaces:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/capture/device.rs"><code>tests/capture/device.rs</code></a></p>

```rust
// The adapter list Npcap reports in a Windows VM, in its order.
fn windows_list() -> Vec<Device> {
    vec![
        described("\\Device\\NPF_{234D}", "WAN Miniport (Network Monitor)"),
        described("\\Device\\NPF_{0216}", "WAN Miniport (IPv6)"),
        described("\\Device\\NPF_{0C9F}", "WAN Miniport (IP)"),
        described("\\Device\\NPF_{3216}", "Parallels VirtIO Ethernet Adapter"),
        Device {
            desc: Some("Adapter for loopback traffic capture".to_string()),
            ..dev(
                "\\Device\\NPF_Loopback",
                up() | IfFlags::LOOPBACK,
                ConnectionStatus::Connected,
            )
        },
    ]
}

#[test]
fn test_first_connected_skips_wan_miniport_ok() {
    assert_eq!(pick(windows_list()), Ok("\\Device\\NPF_{3216}".to_string()));
}

#[test]
fn test_first_connected_short_description_ok() {
    let devices = vec![described("eth", "WAN")];
    assert_eq!(pick(devices), Ok("eth".to_string()));
}
```

`windows_list` is the real list from a Windows machine where yeyo once picked
a WAN Miniport and showed nothing; it's the regression test for that bug
(yeyo v0.1.1). `..dev(...)` is **struct update syntax**: fields not written
out are copied from the given value. `"WAN"` is shorter than 12 bytes, so it
exercises the `get` returning `None`.

### Listing interfaces: `-D`

`yeyo -D` prints every interface and marks the one yeyo would pick:

```text
1. ap1 [Up, Running, Wireless, Not associated]
2. en0 [Up, Running, Wireless, Associated] (default)
3. awdl0 [Up, Running, Wireless, Associated]
4. llw0 [Up, Running]
5. utun0 [Up, Running]
…
```

That's a Mac. `ap1` comes first but isn't joined to a network ("Not
associated" is Wi-Fi's word for disconnected), so `en0`, the next usable
interface, is the default. `awdl0` also qualifies, but comes later.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/device.rs#L71-L87"><code>src/capture/device.rs</code></a></p>

```rust
/// Turns libpcap devices into [`Interface`] rows, marking the one [`first_connected`] would pick.
pub fn describe(devices: Vec<Device>) -> Vec<Interface> {
    let default = devices.iter().position(is_usable);
    devices
        .into_iter()
        .enumerate()
        .map(|(i, d)| {
            let labels = labels(&d);
            Interface {
                name: d.name,
                description: d.desc,
                labels,
                default: Some(i) == default,
            }
        })
        .collect()
}
```

`describe` must mark exactly the interface `first_connected` would choose, so
it uses the same `is_usable` function, the one place that rule is written.

- **`devices.iter().position(is_usable)`** returns the index of the first
  usable device, as an `Option<usize>`. `.iter()` borrows the items instead
  of consuming the vector, which is still needed on the next line.
- **`.enumerate()`** pairs each item with its index: `(0, d0)`, `(1, d1)`, ….
- **`.map(|(i, d)| …)`** builds an `Interface` from each pair. The closure's
  parameter is a **pattern**, `(i, d)`, which takes the pair apart.
- **`Some(i) == default`** is `true` for exactly one index, or for none when
  `default` is `None`.

`labels` returns `Vec<&'static str>`. A `&'static str` is a reference to text
that lives for the whole run of the program: string literals like `"Up"` are
stored in the program's binary, so no new memory is allocated for them.

## Opening the interface

Think about the order libpcap requires. You set the snapshot length, the
buffer size and so on *first*, and only then open the interface. Setting the
snapshot length after opening is a mistake. In C, that mistake compiles and
fails at run time. The `pcap` crate makes it fail to compile instead.

Here's how. It gives a capture handle a type parameter that records its
**state**:
`Capture<Inactive>` while options can still be set, `Capture<Active>` once a
live interface is open, `Capture<Offline>` for a file. Methods exist only in
the states where they make sense: you can't set the snapshot length on an
open capture, because `Capture<Active>` has no `snaplen` method. This
technique is called **typestate**: using types to make calls in the wrong
state impossible to compile.

yeyo's `Capture` holds a `pcap::Capture<dyn Activated>`. `Activated` is a
trait that both `Active` and `Offline` implement. **`dyn Activated`** means "some type that implements `Activated`, decided at
run time". It lets one `Capture` field hold either a live or a file handle,
and use the methods the two share: reading packets, filtering, saving.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L25-L37"><code>src/capture/mod.rs</code></a></p>

```rust
// Wakes the read loop often enough to notice a stop request on a quiet interface.
const READ_TIMEOUT_MS: i32 = 100;
// Linux's pseudo-device for every interface at once.
const ANY_DEVICE: &str = "any";

/// An open libpcap handle on a live interface or a savefile.
pub struct Capture {
    handle: pcap::Capture<dyn Activated>,
    save: Option<pcap::Savefile>,
    source: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    captured: u64,
}
```

`Capture` wraps everything an open capture needs. Its fields are private;
other modules can only use the methods.

| Field      | Holds                                                               |
|------------|---------------------------------------------------------------------|
| `handle`   | the libpcap handle, live or file                                    |
| `save`     | the `-w` output file, if any (chapter 7)                            |
| `source`   | the path given to `-r`, or `None` for a live capture                |
| `stop`     | the flag that asks the read loop to end (below)                     |
| `captured` | frames read so far, for the statistics at exit                      |

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L50-L69"><code>src/capture/mod.rs</code></a></p>

```rust
impl Capture {
    /// Opens a live capture on `device`.
    ///
    /// # Errors
    ///
    /// [`YeyoError::PermissionDenied`] without capture rights, [`YeyoError::Open`]
    /// for any other failure to open the device.
    pub fn live(device: Device, options: &Options) -> Result<Self, YeyoError> {
        let name = device.name.clone();
        let mut inactive = pcap::Capture::from_device(device)?
            .snaplen(options.snaplen_bytes())
            .promisc(options.promisc && !is_any(&name))
            .timeout(READ_TIMEOUT_MS)
            .immediate_mode(true);
        if let Some(bytes) = options.buffer_bytes() {
            inactive = inactive.buffer_size(bytes);
        }
        let handle = inactive.open().map_err(|e| open_error(&name, e))?;
        Ok(Self::from_handle(handle.into(), None))
    }
```

Step by step:

1. **`device.name.clone()`** keeps a copy of the name. `from_device(device)`
   takes `device` by value, so after that line `device` can no longer be
   used, and `open_error` needs the name for its message (chapter 4).
2. **`pcap::Capture::from_device(device)?`** creates a `Capture<Inactive>`.
3. **Method chaining.** Each setter takes the inactive capture by value and
   returns it with one option changed, so calls can be written one after
   another. This style is called a **builder**. It's how chapter 1's options
   reach libpcap:

   | Call                        | Sets                                        | yeyo's value               |
   |-----------------------------|---------------------------------------------|----------------------------|
   | `snaplen(...)`              | bytes kept per frame                        | `-s`, default 262,144      |
   | `promisc(...)`              | promiscuous mode                            | on, unless `-p` or `any`   |
   | `timeout(100)`              | read timeout, in milliseconds               | always 100                 |
   | `immediate_mode(true)`      | deliver each frame as it arrives            | always on                  |
   | `buffer_size(...)`          | kernel buffer, in bytes                     | `-B`, else libpcap's default |

4. **`if let Some(bytes) = options.buffer_bytes()`** runs the block only if
   `buffer_bytes()` returns `Some`, binding the value inside to `bytes`.
   **`if let`** is a `match` with one interesting arm. The builder can't
   express "maybe call this", so the variable is declared `mut` and
   reassigned.
5. **`inactive.open()`** actually opens the interface. This is where a
   missing interface or missing permission fails, and `open_error` turns the
   failure into `Open` or `PermissionDenied`.
6. **`handle.into()`** converts the `Capture<Active>` into a
   `Capture<dyn Activated>`, using a `From` implementation the `pcap` crate
   provides.

### The `any` device

Linux has a pseudo-device called `any` that captures from every interface at
once. It has no promiscuous mode of its own, so asking for one there makes
libpcap answer with a warning. The `pcap` crate reports that warning as an
error, and the capture would never open. So yeyo doesn't ask:
`options.promisc && !is_any(&name)` turns the option off for that one name.
Frames from `any` also arrive with a link header of their own, which chapter 9
covers.

### Why a 100 ms timeout

The read call blocks: it waits until a frame arrives. On a quiet interface
that could be minutes. While it waits, nothing can tell it to stop. A read
timeout makes libpcap return after 100 ms even with no frame, so the read
loop gets a chance to check whether the user asked it to stop. 100 ms is short
enough that quitting feels instant and long enough that an idle capture
barely uses the processor.

**Immediate mode** is a separate setting. Without it, some systems collect
frames in the kernel and deliver them only when the buffer fills or the
timeout expires, which makes a live view lag. yeyo turns it on so every frame
reaches the screen as it arrives.

### Converting the options

`Options` holds what the user asked for, in the units the user used.
libpcap wants different units and a different integer type:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/options.rs"><code>src/capture/options.rs</code></a></p>

```rust
/// Largest snapshot length, and the default: whole packets. Same ceiling as tcpdump.
pub const MAX_SNAPLEN: u32 = 262_144;

/// Settings for opening a live capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Bytes kept per packet; 0 or anything above [`MAX_SNAPLEN`] means the maximum.
    pub snaplen: u32,
    /// Also capture traffic addressed to other hosts (promiscuous mode).
    pub promisc: bool,
    /// Kernel buffer size in KiB, or `None` for libpcap's default.
    pub buffer_kib: Option<u32>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            snaplen: MAX_SNAPLEN,
            promisc: true,
            buffer_kib: None,
        }
    }
}

impl Options {
    pub(super) fn snaplen_bytes(&self) -> i32 {
        let len = if self.snaplen == 0 || self.snaplen > MAX_SNAPLEN {
            MAX_SNAPLEN
        } else {
            self.snaplen
        };
        i32::try_from(len).unwrap_or(i32::MAX)
    }

    pub(super) fn buffer_bytes(&self) -> Option<i32> {
        self.buffer_kib
            .map(|kib| i32::try_from(u64::from(kib) * 1024).unwrap_or(i32::MAX))
    }
}
```

**`Default`** is the standard trait for "a sensible starting value". The tests
use `Options::default()` to open a capture without choosing every option.

`snaplen_bytes` converts a `u32` to the `i32` libpcap's C interface takes.
**`i32::try_from(len)`** returns `Err` if the value doesn't fit in an `i32`.
Here it always fits, because `len` was just limited to 262,144, but the
compiler can't know that, and `try_from` with a fallback is correct no matter
how the code above changes. `as i32` would silently turn a too-large value
into a negative number. 0 means "the maximum", as it does for tcpdump.

`buffer_bytes` converts kibibytes to bytes. A **KiB (kibibyte)** is 1024
bytes. The multiplication is done in `u64`: `u32::MAX * 1024` doesn't fit in
a `u32`, and in a debug build the overflow would panic. In `u64` it can't
overflow, and `try_from` then clamps the result to what libpcap accepts. The
command line already limits `-B` to 2,097,151 KiB, the largest value whose
byte count fits in an `i32`, so the clamp only protects callers of the
library that skip the command line.

## Reading frames

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L139-L165"><code>src/capture/mod.rs</code></a></p>

```rust
    /// Reads the next frame, saving it first if [`save_to`](Self::save_to) was called.
    ///
    /// Returns `Ok(None)` at the end of a file or after a stop request.
    ///
    /// # Errors
    ///
    /// A capture error if libpcap fails to read.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, YeyoError> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            match self.handle.next_packet() {
                Ok(packet) => {
                    if let Some(save) = &mut self.save {
                        save.write(&packet);
                    }
                    self.captured += 1;
                    return Ok(Some(Frame::from_packet(&packet)));
                }
                // No packet within the timeout; loop to check the stop flag.
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(pcap::Error::NoMorePackets) => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }
```

The return type, **`Result<Option<Frame>, YeyoError>`**, has three outcomes,
and each means something different to the caller:

| Value             | Meaning                                                  |
|-------------------|----------------------------------------------------------|
| `Ok(Some(frame))` | here is the next frame                                   |
| `Ok(None)`        | the capture ended normally: end of file, or stopped      |
| `Err(error)`      | reading failed                                           |

Ending is not an error. A file that has been read to the end has done exactly
what it should, and a capture the user stopped with Ctrl+C has too.

**`loop`** repeats its body until something leaves it with `return` or
`break`. **`continue`** jumps back to the start of the loop. The loop exists
for the timeout: `next_packet` returns `TimeoutExpired` when 100 ms pass
without a frame, and the code goes round again, checking the stop flag first.

`pcap::Error` is an enum, so specific variants can be matched:
`TimeoutExpired` and `NoMorePackets` are expected and handled; every other
error is converted with **`e.into()`**, which uses the `From<pcap::Error>`
from chapter 4. (`into` is the other side of `From`: implementing
`From<A> for B` provides `A::into()` returning a `B` automatically.)

Before returning a frame, it's written to the savefile if `-w` was given, so
`-w` records every frame libpcap delivers, whether or not yeyo can parse it.

### `Frame::from_packet`: copying the bytes

`next_packet` returns a `pcap::Packet<'_>`. The `'_` is a **lifetime**, which
chapter 8 explains properly. For now it's enough to know what it means here:
the packet *borrows* libpcap's internal buffer, and is only valid until the
next read, which reuses that buffer. A borrowed packet can't be kept, and
can't be sent to another thread. So we copy it.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/frame.rs#L16-L31"><code>src/capture/frame.rs</code></a></p>

```rust
impl Frame {
    pub(super) fn from_packet(packet: &pcap::Packet<'_>) -> Self {
        Frame {
            data: packet.data.to_vec(),
            len: packet.header.len,
            time: timestamp(packet.header.ts.tv_sec, packet.header.ts.tv_usec),
        }
    }
}

fn timestamp(sec: impl TryInto<u64>, usec: impl TryInto<u64>) -> Option<SystemTime> {
    let sec = sec.try_into().ok()?;
    // Corrupt savefiles can hold negative or out-of-range times; show them as unknown.
    let usec = usec.try_into().ok().filter(|&us| us < MICROS_PER_SEC)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(sec) + Duration::from_micros(usec))
}
```

**`packet.data.to_vec()`** copies the borrowed bytes into a new `Vec<u8>`
that the `Frame` owns. That costs one copy per frame, and it's what lets the
frame cross to another thread and be kept by the live view for scrolling
back. libpcap's own buffer is free to be reused immediately.

`timestamp` builds a `SystemTime` from libpcap's seconds and microseconds:

- **`impl TryInto<u64>`** as a parameter type means "any type that can be
  converted to a `u64`, with possible failure". The C types of the timestamp
  fields differ between systems (the microseconds are an `i32` on macOS and
  an `i64` on Linux), so the function accepts whatever it's given. A function with `impl Trait`
  parameters is **generic**: the compiler produces a version for each type
  it's actually called with.
- **`sec.try_into().ok()?`**: `try_into` converts, failing for a negative
  number; `.ok()` turns the `Result` into an `Option`; and `?` on an `Option`
  returns `None` from the function early. `?` works on `Option` the same way
  it works on `Result`.
- **`.filter(|&us| us < MICROS_PER_SEC)`** keeps the value only if the closure
  returns `true`. A microsecond field of 1,000,000 or more is invalid. The
  closure's parameter is a pattern, `|&us|`, that copies the number out of
  the reference `filter` passes.
- **`UNIX_EPOCH.checked_add(...)`** adds a duration to 1 January 1970, the
  **Unix epoch**, the zero point of Unix timestamps. It returns `None`
  instead of panicking if the result can't be represented.

Live captures always have valid timestamps; savefiles can be corrupt. A frame
with a bad timestamp is still shown, with an unknown time, rather than
rejected.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/capture/frame.rs"><code>tests/capture/frame.rs</code></a></p>

```rust
#[test]
fn test_time_max_valid_usec_ok() -> Result<(), Box<dyn Error>> {
    let frame = time_of("time_max_usec", 5, 999_999)?;
    assert_eq!(frame.time, Some(UNIX_EPOCH + Duration::new(5, 999_999_000)));
    Ok(())
}

#[test]
fn test_time_usec_overflow_is_unknown_ok() -> Result<(), Box<dyn Error>> {
    let frame = time_of("time_bad_usec", 5, 1_000_000)?;
    assert_eq!(frame.time, None);
    assert_eq!(frame.data, vec![1, 2, 3]);
    Ok(())
}
```

`time_of` writes a one-frame `.pcap` file with the given timestamp and reads
it back with `Capture::file` (chapter 7 shows the file format). The two
tests sit on either side of the boundary: 999,999 µs (microseconds) is the
largest valid value, 1,000,000 the smallest invalid one. The second test also
checks that the frame's data survives an invalid time.

## A capture thread

The live view has to do two things at once: read frames, and respond to the
keyboard. Reading blocks for up to 100 ms at a time; the keyboard must never
wait that long. So the capture runs on its own **thread**: a separate path of
execution that runs at the same time as the main one, sharing the same
memory.

```text
 capture thread                    channel (up to 4096)          main thread
 ──────────────                    ────────────────────          ───────────
 next_frame() ─▶ send(frame) ──▶ [ f5 f4 f3 f2 f1 ] ──▶ recv() ─▶ parse, filter, draw
 next_frame() ─▶ send(frame) ──▶                                 keyboard input
     …                                                               …
```

The two threads communicate through a **channel**: a queue where one side
sends values and the other receives them, in order. Rust's standard library
provides one in `std::sync::mpsc`. **mpsc** stands for multi-producer,
single-consumer: many threads can send, one receives.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/feed.rs"><code>src/capture/feed.rs</code></a></p>

```rust
// Bounded so a slow renderer applies back-pressure instead of growing memory;
// libpcap's kernel buffer absorbs short bursts.
const QUEUE_LEN: usize = 4096;

/// A running capture: frames arrive from a worker thread over a bounded channel.
pub struct Feed {
    frames: Receiver<Frame>,
    worker: JoinHandle<Result<Stats, YeyoError>>,
    stop: super::Stop,
}

impl Capture {
    /// Moves the capture onto its own thread and returns the receiving end.
    pub fn spawn(mut self) -> Feed {
        let stop = self.stopper();
        let (sender, frames) = mpsc::sync_channel(QUEUE_LEN);
        let worker = thread::spawn(move || {
            let pumped = pump(&mut self, &sender);
            // Flush the savefile even when reading failed, then report the first error.
            let flushed = self.finish();
            pumped?;
            flushed?;
            self.stats()
        });
        Feed {
            frames,
            worker,
            stop,
        }
    }
}
```

### A bounded channel

**`mpsc::sync_channel(4096)`** creates a channel that holds at most 4096
frames. It returns two values, a `SyncSender` and a `Receiver`, which the
pattern `let (sender, frames) = …` takes apart.

When the channel is full, `send` **blocks**: the capture thread waits until
the main thread has received a frame. That's called **back-pressure**: a
slow consumer slows the producer down instead of letting work pile up. With
an unbounded channel, a burst of traffic faster than the screen can draw would
grow the queue without limit until the program ran out of memory.

While the capture thread waits, libpcap's kernel buffer keeps collecting
frames. If that fills too, the kernel drops frames and counts them, which
the statistics at the end report (below).

### `thread::spawn` and `move`

**`thread::spawn(closure)`** starts a new thread running the closure and
returns a **`JoinHandle`**, which the main thread uses later to wait for it
and collect its return value.

The closure is a **`move` closure**: it takes ownership of every variable it
uses, here `self` (the whole `Capture`) and `sender`. That's required. The
new thread can outlive the function that created it, so it can't borrow that
function's local variables, which would disappear when `spawn` returns. Rust
checks this at compile time: without `move`, the code doesn't compile.

`spawn` itself takes `mut self`, by value. Once a capture has been spawned,
the caller no longer has it; everything goes through the `Feed`. Rust's
ownership rules make it impossible for the main thread to read from the
capture while the worker does.

The closure's last expression, `self.stats()`, is its return value: a
`Result<Stats, YeyoError>`. That's why the `JoinHandle` has that type.

### The order inside the thread

```rust
            let pumped = pump(&mut self, &sender);
            let flushed = self.finish();
            pumped?;
            flushed?;
            self.stats()
```

Like the end of `run` in chapter 4, the order matters. `pump` reads until the
capture ends or fails. Its `Result` is kept **without** `?`, so a read error
doesn't skip `self.finish()`, which flushes the `-w` savefile. Only then are
the two results checked, reporting the read error first if both failed.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/feed.rs#L75-L83"><code>src/capture/feed.rs</code></a></p>

```rust
fn pump(cap: &mut Capture, sender: &SyncSender<Frame>) -> Result<(), YeyoError> {
    while let Some(frame) = cap.next_frame()? {
        // The receiver is gone: the renderer quit.
        if sender.send(frame).is_err() {
            break;
        }
    }
    Ok(())
}
```

**`while let Some(frame) = cap.next_frame()?`** repeats while `next_frame`
returns `Ok(Some(…))`. `Ok(None)` ends the loop, and `Err` returns through
`?`. `send` fails only when the receiving end no longer exists, which means
the main thread is done; there's no one left to send to, so the loop stops.

### Receiving and finishing

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/feed.rs#L39-L73"><code>src/capture/feed.rs</code></a></p>

```rust
impl Feed {
    /// Waits for the next frame; `None` once the capture has ended.
    pub fn recv(&self) -> Option<Frame> {
        self.frames.recv().ok()
    }

    /// Returns the next frame without waiting.
    ///
    /// # Errors
    ///
    /// `TryRecvError::Empty` when no frame is ready, `TryRecvError::Disconnected`
    /// once the capture has ended.
    pub fn try_recv(&self) -> Result<Frame, TryRecvError> {
        self.frames.try_recv()
    }

    /// Stops the capture, waits for its thread and returns the statistics.
    ///
    /// # Errors
    ///
    /// The first error the capture thread hit, such as a read or savefile failure.
    ///
    /// # Panics
    ///
    /// Re-raises a panic from the capture thread.
    pub fn finish(self) -> Result<Stats, YeyoError> {
        self.stop.stop();
        // Dropping the receiver unblocks a worker waiting on a full queue.
        drop(self.frames);
        match self.worker.join() {
            Ok(result) => result,
            Err(payload) => panic::resume_unwind(payload),
        }
    }
}
```

Two ways to receive, for two consumers:

- **`recv`** waits until a frame arrives, or returns `None` once the worker
  has finished and the channel is empty. The plain-line renderer uses it: it
  has nothing else to do while waiting.
- **`try_recv`** never waits. It returns `Err(Empty)` when nothing is ready
  and `Err(Disconnected)` when the capture has ended. The live view uses it:
  it takes whatever frames are ready, then goes back to checking the
  keyboard.

`finish` takes `self` by value, so the `Feed` can't be used after it. It runs
three steps:

1. **`self.stop.stop()`** sets the stop flag. The worker sees it at its next
   check, within 100 ms.
2. **`drop(self.frames)`** destroys the receiver. If the worker is blocked in
   `send` because the channel is full, it would never see the stop flag;
   dropping the receiver makes that `send` return an error, which ends `pump`.
   **`drop`** ends a value's life immediately instead of at the end of the
   scope.
3. **`self.worker.join()`** waits for the thread to finish. It returns `Ok`
   with the closure's return value, or `Err` if the thread panicked.
   **`panic::resume_unwind`** continues that panic in the main thread. A panic
   in the worker is a bug, and hiding it would turn a crash with a clear
   message into a silently empty capture.

### Trace: `q` pressed during a fast capture

```text
time  main thread                         capture thread
────  ──────────────────────────────────  ─────────────────────────────────────────
t0    live view running                   channel full (4096): blocked in send()
t1    q pressed: show_tui returns Ok
t2    feed.finish(): stop flag = true     still blocked in send()
t3    drop(receiver)                      send() returns Err ─▶ break out of pump
t4                                        pump returns Ok(())
t5                                        finish(): flush the -w savefile
t6                                        stats() ─▶ thread returns Ok(Stats)
t7    join() returns Ok(Ok(stats))
t8    main prints the statistics to stderr
```

Without step t3, the worker would wait in `send` forever, and `join` would
never return: the program would hang on quit.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/capture/feed.rs"><code>tests/capture/feed.rs</code></a></p>

```rust
#[test]
fn test_feed_finish_early_does_not_hang_ok() -> Result<(), Box<dyn Error>> {
    let path = common::temp_file("feed_early", &many_frames(100_000))?;

    let feed = Capture::file(&path)?.spawn();
    let first = feed.recv();
    let stats = feed.finish()?;
    std::fs::remove_file(&path)?;

    assert!(first.is_some());
    assert!(stats.captured < 100_000, "captured {}", stats.captured);
    Ok(())
}

#[test]
fn test_feed_read_error_still_flushes_savefile_err() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::two_frames();
    let record = common::pcap_record(&[0; 100], 100);
    bytes.extend(&record[..16 + 10]);
    let input = common::temp_file("feed_error_in", &bytes)?;
    let output = std::env::temp_dir().join("yeyo-test-feed_error_out.pcap");

    let mut cap = Capture::file(&input)?;
    cap.save_to(&output)?;
    let feed = cap.spawn();
    let mut count = 0;
    while feed.recv().is_some() {
        count += 1;
    }
    let result = feed.finish();
    let saved = common::read_all(&output)?;
    std::fs::remove_file(&input)?;
    std::fs::remove_file(&output)?;

    assert_eq!(count, 2);
    assert!(matches!(result, Err(YeyoError::Capture(_))));
    assert_eq!(saved.len(), 2);
    Ok(())
}
```

The first test is the trace above. 100,000 frames is far more than the
channel holds, so the worker is blocked in `send` when `finish` runs. If the
`drop` were removed, this test would hang instead of failing, which is why it
is phrased as "does not hang".

The second builds a file with two good frames followed by a third that's cut
off mid-record, so the third read fails. It checks all three promises of the
worker's order: both good frames were delivered, the error was reported, and
the savefile was still flushed with both frames in it.

These tests read files, not live interfaces, so they run without root, on
any machine, in CI. That works because `Capture` treats a file and an
interface the same way after opening.

## Stopping from another thread

Ctrl+C has to stop a capture that is running on another thread, from inside
a signal handler that runs on a third. That sounds tangled, but the whole
solution is one boolean, "please stop", that all three can see.

Two types make sharing the flag between threads safe:

- **`AtomicBool`** is a boolean that several threads can read and write at the
  same time. A plain `bool` can't be shared that way: Rust refuses to compile
  code where two threads could change the same ordinary value, because
  unsynchronised access is a **data race**, undefined behaviour in Rust as in
  C. Atomic types use special processor instructions so every read and write
  happens as one indivisible step.
- **`Arc<T>`** (atomically reference counted) lets several owners share one
  value. Each `Arc::clone` creates another pointer to the *same* value and
  increments a counter; the value is freed when the last `Arc` is dropped.
  The counter itself is atomic, so clones can live on different threads.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L39-L48"><code>src/capture/mod.rs</code></a></p>

```rust
/// Stops a [`Capture`] from another thread, e.g. a Ctrl+C handler.
#[derive(Debug, Clone)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    /// Asks the capture to stop; it ends within one read timeout (100 ms).
    pub fn stop(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
```

`Stop` is a **tuple struct**: a struct whose fields have positions instead of
names. It has one field, reached as `self.0`. Wrapping a type in a struct of
its own like this is called a **newtype**: it gives the value a name and
limits what can be done with it. Code holding a `Stop` can only call
`stop()`; it can't read the flag or reset it.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L129-L132"><code>src/capture/mod.rs</code></a></p>

```rust
    /// Returns a [`Stop`] handle for this capture.
    pub fn stopper(&self) -> Stop {
        Stop(Arc::clone(&self.stop))
    }
```

`main` gives one `Stop` to the Ctrl+C handler; `spawn` keeps another in the
`Feed`. All of them point at the one `AtomicBool` that `next_frame` reads:

```text
 Capture.stop ──┐
 Feed.stop    ──┼──▶ Arc ──▶ AtomicBool (false → true)
 ctrlc handler──┘           ▲
                            └── next_frame() checks it before every read
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/main.rs#L269-L270"><code>src/main.rs</code></a></p>

```rust
    let stop = cap.stopper();
    ctrlc::set_handler(move || stop.stop()).map_err(|e| YeyoError::Signal(e.to_string()))?;
```

`ctrlc::set_handler` runs the closure when the user presses Ctrl+C. The
`move` closure takes ownership of its `Stop`, since the handler lives until
the program exits.

### `Ordering::Relaxed`

This is the one truly subtle idea in the chapter. If it doesn't land on
first reading, that's normal, and the code works either way; the short
version is "for a lone stop flag, `Relaxed` is enough".

`store(true, Ordering::Relaxed)` and `load(Ordering::Relaxed)` take a
**memory ordering**. Modern processors and compilers reorder memory
operations for speed. Orderings say how much an atomic operation also
constrains *other* memory operations around it: whether data written before
`store` is guaranteed to be visible to a thread after its `load`.

`Relaxed` is the weakest: it guarantees only that the flag itself is read and
written atomically and that its change eventually becomes visible. That's
enough here, because the flag doesn't publish any other data. The worker only
needs to learn "stop", and nothing it reads afterwards depends on what the
stopping thread wrote before setting it. If the flag were used to say "the
data in this buffer is ready", a stronger ordering would be required.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/capture/capture.rs"><code>tests/capture/capture.rs</code></a></p>

```rust
#[test]
fn test_stop_from_another_thread_ok() -> Result<(), Box<dyn Error>> {
    let input = common::temp_file("stop_thread", &common::two_frames())?;

    let mut cap = Capture::file(&input)?;
    let stop = cap.stopper();
    std::thread::spawn(move || stop.stop())
        .join()
        .map_err(|_| "stop thread panicked")?;
    let result = cap.next_frame()?;
    std::fs::remove_file(&input)?;

    assert!(result.is_none());
    Ok(())
}
```

The file has two frames, so `next_frame` returning `None` proves the stop,
set on another thread, was seen before reading.

## Statistics

When a capture ends, `main` prints its statistics to stderr:

```text
1204 packets captured
1210 packets received by filter
6 packets dropped by kernel
```

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/stats.rs#L3-L31"><code>src/capture/stats.rs</code></a></p>

```rust
/// Counters reported when a capture ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stats {
    /// Frames read by yeyo.
    pub captured: u64,
    /// Kernel counters; `None` when reading a file.
    pub kernel: Option<KernelStats>,
}

/// Counters from the kernel for a live capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelStats {
    /// Packets that passed the capture filter.
    pub received: u32,
    /// Packets dropped because the capture buffer was full.
    pub dropped: u32,
    /// Packets dropped by the network interface or its driver.
    pub if_dropped: u32,
}

impl KernelStats {
    pub(super) fn from_pcap(s: pcap::Stat) -> Self {
        KernelStats {
            received: s.received,
            dropped: s.dropped,
            if_dropped: s.if_dropped,
        }
    }
}
```

| Counter        | Counted by | Meaning                                                    |
|----------------|------------|------------------------------------------------------------|
| `captured`     | yeyo       | frames `next_frame` returned                               |
| `received`     | the kernel | frames that passed the capture filter                      |
| `dropped`      | the kernel | frames lost because the capture buffer was full            |
| `if_dropped`   | the driver | frames the interface itself lost (not supported everywhere) |

`received` can be larger than `captured`: frames still in the buffer when
the capture stopped were received but never read. A non-zero `dropped` means
yeyo, or the screen, couldn't keep up, and `-B` can give the kernel a larger
buffer. Exactly what libpcap counts differs between systems; the `pcap_stats`
manual page lists the details.

`KernelStats` copies the three fields out of `pcap::Stat` so that the rest of
yeyo, and the library's public API, never mention a `pcap` type. Only
`capture` knows libpcap exists.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L167-L182"><code>src/capture/mod.rs</code></a></p>

```rust
    /// Frames captured so far, plus kernel counters for live captures.
    ///
    /// # Errors
    ///
    /// A capture error if libpcap can't report kernel statistics.
    pub fn stats(&mut self) -> Result<Stats, YeyoError> {
        let kernel = match self.source {
            // Kernel counters only exist for live captures.
            Some(_) => None,
            None => Some(KernelStats::from_pcap(self.handle.stats()?)),
        };
        Ok(Stats {
            captured: self.captured,
            kernel,
        })
    }
```

A file has no kernel and no buffer, so asking libpcap for statistics would
fail. `source` is `Some(path)` only for files, so it decides. The pattern
`Some(_)` matches any `Some` without binding its value: `_` means "anything,
and I don't need it".

The `Display` implementation writes one line per counter and spells "packet"
or "packets" correctly through a small helper:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/stats.rs#L33-L64"><code>src/capture/stats.rs</code></a></p>

```rust
impl fmt::Display for Stats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} captured", self.captured, packets(self.captured))?;
        if let Some(k) = &self.kernel {
            write!(
                f,
                "\n{} {} received by filter",
                k.received,
                packets(k.received.into())
            )?;
            write!(
                f,
                "\n{} {} dropped by kernel",
                k.dropped,
                packets(k.dropped.into())
            )?;
            if k.if_dropped > 0 {
                write!(
                    f,
                    "\n{} {} dropped by interface",
                    k.if_dropped,
                    packets(k.if_dropped.into())
                )?;
            }
        }
        Ok(())
    }
}

fn packets(n: u64) -> &'static str {
    if n == 1 { "packet" } else { "packets" }
}
```

Each `write!` ends in `?`, which passes a formatter error on immediately.
`packets` takes a `u64`; the kernel counters are `u32`, and `.into()` widens
them, which can never lose a value. The interface-drop line appears only when
it's non-zero, because most systems always report 0 there.

## What to take away

That was the longest chapter of Part II. Its main points:

- Without `-i`, yeyo picks the first interface that's up, running, connected,
  not loopback and not a WAN Miniport. One function, `is_usable`, holds that
  rule.
- The `pcap` crate's typestate makes "set options, then open" a rule the
  compiler checks.
- `next_frame` has three outcomes: a frame, a normal end, or an error. Ending
  isn't an error.
- Capture runs on its own thread and sends `Frame`s over a bounded channel,
  so a slow screen slows capture down instead of eating memory.
- Shutdown order matters: set the stop flag, drop the receiver, then join.
  Skip the drop and quitting hangs.
- One `Arc<AtomicBool>`, wrapped as `Stop`, lets Ctrl+C reach the capture
  thread.

## Try it

1. A Mac lists `lo0` (up, loopback), `en0` (up, running, Wi-Fi not
   associated) and `en7` (up, running, connected). Which does yeyo pick
   without `-i`?
2. A device's description is `"WAN"`. What does `desc.get(..12)` return, and
   what would `&desc[..12]` do?
3. `Options { snaplen: 0, .. }` and `Options { snaplen: 1_000_000, .. }`:
   what does `snaplen_bytes` return for each?
4. Why does `next_frame` loop on `TimeoutExpired` instead of returning it to
   the caller?
5. Remove `drop(self.frames)` from `Feed::finish`. Which test notices, and
   how?
6. Would `Ordering::Relaxed` still be enough if the worker, after seeing the
   flag, read a buffer the stopping thread had filled before setting it?

<details>
<summary>Answers</summary>

1. `en7`. `lo0` is loopback; `en0` isn't connected.
2. `None`, because the string is only 3 bytes long. `&desc[..12]` would panic.
3. Both return 262,144. 0 means "the maximum", and anything larger is
   clamped to `MAX_SNAPLEN`.
4. A timeout isn't an event the caller cares about. It's only there so the
   loop wakes up to check the stop flag. Returning it would make every caller
   loop on it instead.
5. `test_feed_finish_early_does_not_hang_ok`. It doesn't fail, it hangs: the
   worker stays blocked in `send` on a full channel, and `join` never returns.
6. No. `Relaxed` makes only the flag itself visible. Publishing other data
   needs `Release` on the store and `Acquire` on the load.

</details>

<div class="next">

Next: [Capture filters](capture-filters.md), how `-f 'tcp port 80'` becomes a
program that runs in the kernel.

</div>
