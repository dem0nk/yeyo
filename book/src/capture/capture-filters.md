# Capture filters

A busy network delivers thousands of frames a second, and most of them are of
no interest. A **capture filter** discards the uninteresting ones before they
reach yeyo, so yeyo never spends time copying, parsing or drawing them. It's
given with `-f` and written in libpcap's filter language, the same one
tcpdump uses:

```bash
sudo yeyo -f 'tcp port 80'
```

This chapter has a page of assembly language in it. Don't skip it: the
machine it runs on has two registers and seven instructions, and every number
in the program is a header field you already met in chapters 1 and 2. Once
you can read it, you'll know exactly what a capture filter can and can't do.

In order: what libpcap turns the text into, where that program runs, how yeyo
installs it and reports mistakes, and what a capture filter can't do.

## From text to a program

libpcap doesn't interpret `tcp port 80` each time a frame arrives. It
**compiles** the expression once into a small program for the **BPF
(Berkeley Packet Filter)** virtual machine. A **virtual machine** here is a
tiny imaginary processor, defined in software, with a handful of
instructions. The kernel contains an interpreter (on Linux, also a compiler
to real machine code) that runs this program on every frame.

The program reads bytes at fixed offsets in the frame, compares them, and
ends by returning a number: **0** means drop the frame; anything else means
keep it, and says how many bytes to keep. That's how the snapshot length is
applied too: it's simply the number the program returns on a match.

The machine has two registers, places that hold one number each: the
**accumulator** `A`, which most instructions use, and an index register `X`.

| Instruction          | Does                                                                   |
|----------------------|------------------------------------------------------------------------|
| `ldh [k]`            | load the 2 bytes at offset `k` into `A` (big-endian)                    |
| `ldb [k]`            | load the byte at offset `k` into `A`                                    |
| `ldxb 4*([k]&0xf)`   | load the low nibble of byte `k`, times 4, into `X`                      |
| `ldh [x + k]`        | load 2 bytes at offset `X + k`                                         |
| `jeq #v jt a jf b`   | if `A == v`, go to instruction `a`, else to `b`                         |
| `jset #v jt a jf b`  | if `A & v` is non-zero, go to `a`, else to `b`                          |
| `ret #n`             | stop; keep `n` bytes of the frame (0 = drop it)                         |

Start with the smallest useful filter, `ip`: keep IPv4 frames, drop the
rest. On Ethernet it compiles to four instructions:

```text
(000) ldh      [12]
(001) jeq      #0x800           jt 2	jf 3
(002) ret      #262144
(003) ret      #0
```

Read it as a sentence. Load the two bytes at offset 12, the EtherType from
chapter 1. If they equal `0x800`, IPv4, go to 2 and keep the frame;
otherwise go to 3 and drop it. That's the whole program.

Every capture filter is this same pattern, just longer: load a field,
compare it, jump. Here is the program libpcap produces for `tcp port 80` on
Ethernet, as `tcpdump -d` prints it (libpcap 1.10, snaplen 262,144). Don't
try to read it all at once; the table and the trace after it walk through
it:

```text
(000) ldh      [12]
(001) jeq      #0x86dd          jt 2	jf 8
(002) ldb      [20]
(003) jeq      #0x6             jt 4	jf 19
(004) ldh      [54]
(005) jeq      #0x50            jt 18	jf 6
(006) ldh      [56]
(007) jeq      #0x50            jt 18	jf 19
(008) jeq      #0x800           jt 9	jf 19
(009) ldb      [23]
(010) jeq      #0x6             jt 11	jf 19
(011) ldh      [20]
(012) jset     #0x1fff          jt 19	jf 13
(013) ldxb     4*([14]&0xf)
(014) ldh      [x + 14]
(015) jeq      #0x50            jt 18	jf 16
(016) ldh      [x + 16]
(017) jeq      #0x50            jt 18	jf 19
(018) ret      #262144
(019) ret      #0
```

Every offset in that program is a field from chapters 1 and 2:

| Offset         | Field                                         | Compared with                |
|----------------|-----------------------------------------------|------------------------------|
| 12             | EtherType                                     | `0x86dd` IPv6, `0x800` IPv4  |
| 20 (IPv6)      | IPv6 next header, 14 + 6                      | 6, TCP                       |
| 54, 56 (IPv6)  | TCP ports, after a 40-byte IPv6 header        | `0x50` = 80                  |
| 23 (IPv4)      | IPv4 protocol, 14 + 9                         | 6, TCP                       |
| 20 (IPv4)      | IPv4 fragment offset, 14 + 6                  | must be 0                    |
| 14 (IPv4)      | IHL, giving the header length in `X`          |                              |
| `x + 14`, `x + 16` | TCP source and destination ports          | 80                           |

### Trace: an IPv4 request to port 80

A frame from port 51034 to port 80, with a 20-byte IPv4 header:

```text
#    instruction              A / X                      next
───  ───────────────────────  ─────────────────────────  ────────────────────────
000  ldh [12]                 A = 0x0800                 001
001  jeq #0x86dd              0x0800 ≠ 0x86dd            jf → 008
008  jeq #0x800               equal                      jt → 009
009  ldb [23]                 A = 6                      010
010  jeq #0x6                 equal                      jt → 011
011  ldh [20]                 A = 0x4000 (flags, offset 0)  012
012  jset #0x1fff             0x4000 & 0x1fff = 0        jf → 013
013  ldxb 4*([14]&0xf)        X = 4 × 5 = 20             014
014  ldh [x + 14]             A = 51034 (bytes 34–35)    015
015  jeq #0x50                51034 ≠ 80                 jf → 016
016  ldh [x + 16]             A = 80 (bytes 36–37)       017
017  jeq #0x50                equal                      jt → 018
018  ret #262144              keep the frame
```

Instruction 012 is worth a closer look. Only the first fragment of a
fragmented IPv4 packet contains the TCP header; the others start with plain
data (chapter 10). If the fragment offset is non-zero, bytes `x + 14` are not
ports at all, so the program drops the frame instead of comparing garbage.

### What the kernel filter can't do

Compare the IPv6 branch with the IPv4 one. It checks the byte at offset 20,
the IPv6 header's "next header" field, and reads the ports right after the
fixed 40-byte header. An IPv6 packet whose TCP header follows an
**extension header** (chapter 11) has a different value at offset 20, so the
filter `tcp port 80` doesn't match it. BPF programs can't loop, which keeps
them guaranteed to finish quickly, but also means they can't walk a chain of
headers of unknown length.

That's a general property: capture filters can only test bytes at offsets
that can be computed in a few steps. They can't look inside an HTTP request,
follow a TCP conversation, or decode anything variable-length. yeyo's own
**display filter**, `-Y` (Part V), works on fully parsed packets and can do
all of that, at the cost of running in yeyo for every captured frame.

| Question                     | Capture filter `-f`         | Display filter `-Y`          |
|------------------------------|-----------------------------|------------------------------|
| Language                     | libpcap's                   | yeyo's own                   |
| Runs                         | in the kernel, per frame    | in yeyo, per parsed packet   |
| Cost of a dropped frame      | a few instructions          | copy, parse, evaluate        |
| Can see HTTP, IPv6 extensions | no                         | yes                          |
| Decides what `-w` saves      | yes                         | no                           |

## Installing the filter

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/capture/mod.rs#L90-L107"><code>src/capture/mod.rs</code></a></p>

```rust
    /// Applies a BPF capture filter, e.g. `tcp port 80`.
    ///
    /// # Errors
    ///
    /// [`YeyoError::CaptureFilter`] with libpcap's reason if the expression doesn't
    /// compile.
    pub fn filter(&mut self, expr: &str) -> Result<(), YeyoError> {
        self.handle.filter(expr, true).map_err(|e| {
            let reason = match e {
                pcap::Error::PcapError(msg) => msg,
                other => other.to_string(),
            };
            YeyoError::CaptureFilter {
                expr: expr.to_string(),
                reason,
            }
        })
    }
```

`self.handle.filter(expr, true)` does two libpcap calls: `pcap_compile`, which
turns the text into a BPF program, and `pcap_setfilter`, which gives the
program to the kernel. The `true` turns on libpcap's optimiser, which removes
redundant instructions; the program above is the optimised one.

`filter` takes `&mut self` because installing a filter changes the capture.
A shared reference, `&self`, would only allow reading it.

Every failure becomes a `CaptureFilter` error that repeats the expression and
libpcap's reason:

```text
$ yeyo -r small.pcap -f 'tcp prot 80'
yeyo: invalid capture filter 'tcp prot 80': can't parse filter expression: syntax error
```

The `match` takes the message text out of a `PcapError` directly. Every other
`pcap::Error` variant is formatted with `to_string()`. One such variant can
happen before libpcap is even called: the `pcap` crate converts the
expression into a C string, which ends at the first zero byte, so an
expression containing a NUL (the character with code 0) can't be passed to C
at all, and the crate returns an error instead.

### When it runs

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/src/main.rs#L239-L252"><code>src/main.rs</code></a></p>

```rust
    let link_type = LinkType::try_from(cap.link_type())?;

    if let Some(expr) = &args.capture_filter {
        cap.filter(expr)?;
    }

    let stop = cap.stopper();
    ctrlc::set_handler(move || stop.stop()).map_err(|e| YeyoError::Signal(e.to_string()))?;

    if let Some(path) = &args.write {
        cap.save_to(path)?;
    }

    let feed = cap.spawn();
```

The filter is installed after the capture is open and before any frame is
read. Two consequences:

- **The filter depends on the link type.** The offsets in a BPF program
  depend on the link layer: on loopback, the IP header starts at byte 4, not
  14. So a filter can only be compiled for an open capture, and some
  expressions don't make sense on some link types: `ether host …` on a
  loopback capture, which has no Ethernet addresses, fails to compile.
- **`-w` saves what the filter keeps.** `save_to` comes later, and frames
  that fail the filter never reach `next_frame`. With `-f 'tcp port 80'`, the
  savefile contains only port 80 traffic.

`-f` also works with `-r`. For a file there is no kernel involved: libpcap
runs the same BPF program itself, in yeyo's process, on each record it reads.

### The netmask

`pcap_compile` takes a fifth argument, the network's **netmask**, the value
that says which part of an IPv4 address identifies the network. The `pcap`
crate always passes 0. Only one kind of filter uses it: `ip broadcast`, which
must recognise the network's broadcast address, such as `192.168.1.255` on a
`/24` network. With a netmask of 0, libpcap compiles `ip broadcast` to test
only for `0.0.0.0` and `255.255.255.255`, so subnet broadcasts don't match.
Every other filter is unaffected.

## Tests

The tests run filters against a small capture file with one UDP frame and one
TCP frame, built with the byte helpers from `tests/common`:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.2.1/tests/capture/capture.rs#L303-L378"><code>tests/capture/capture.rs</code></a></p>

```rust
fn filtered(name: &str, expr: &str) -> Result<Vec<Frame>, Box<dyn Error>> {
    let input = common::temp_file(name, &udp_then_tcp())?;
    let result = Capture::file(&input).and_then(|mut cap| {
        cap.filter(expr)?;
        let mut frames = Vec::new();
        while let Some(frame) = cap.next_frame()? {
            frames.push(frame);
        }
        Ok(frames)
    });
    std::fs::remove_file(&input)?;
    Ok(result?)
}

#[test]
fn test_filter_keeps_matching_only_ok() -> Result<(), Box<dyn Error>> {
    let all = filtered("filter_all", "")?;
    let tcp = filtered("filter_tcp", "tcp port 80")?;

    assert_eq!(all.len(), 2);
    assert_eq!(tcp, vec![all[1].clone()]);
    Ok(())
}

#[test]
fn test_filter_syntax_error_err() {
    let result = filtered("filter_syntax", "tcp prot 80");
    let err = result.err().and_then(|e| e.downcast::<YeyoError>().ok());
    assert!(matches!(
        err.as_deref(),
        Some(YeyoError::CaptureFilter { expr, .. }) if expr == "tcp prot 80"
    ));
}

#[test]
fn test_filter_wrong_link_type_err() -> Result<(), Box<dyn Error>> {
    let input = common::temp_file("filter_link", &common::pcap_header(0))?;

    let mut cap = Capture::file(&input)?;
    let result = cap.filter("ether host aa:bb:cc:dd:ee:ff");
    std::fs::remove_file(&input)?;

    assert!(matches!(result, Err(YeyoError::CaptureFilter { .. })));
    Ok(())
}
```

`filtered` must remove the temporary file whether or not the filter works.
So it doesn't use `?` on the capture steps directly: **`and_then`** runs the
closure only if `Capture::file` succeeded, and the whole chain's `Result` is
kept in `result`. The file is removed, and only then is `result?` returned.

- **`test_filter_keeps_matching_only_ok`** uses the empty filter `""`, which
  matches everything, as the baseline, and checks that `tcp port 80` keeps
  exactly the second frame, unchanged.
- **`test_filter_syntax_error_err`** gets back a `Box<dyn Error>`, a boxed
  error of unknown type. **`downcast::<YeyoError>()`** checks whether the
  error inside is really a `YeyoError` and, if so, returns it. The `matches!`
  pattern then requires a `CaptureFilter` whose `expr` is the original text,
  so the message can quote it.
- **`test_filter_wrong_link_type_err`** opens a file with link type 0
  (loopback) and asks for Ethernet addresses, which libpcap refuses to
  compile.

## What to take away

- A capture filter is compiled once into a tiny BPF program: load a field,
  compare, jump, and finally keep or drop.
- It runs before yeyo sees the frame, so dropped frames cost almost nothing,
  and `-w` saves only what it keeps.
- BPF can't loop, so it can't walk IPv6 extension headers or look inside
  HTTP. That's what the display filter, `-Y`, is for.
- yeyo installs the filter after the capture opens, because the offsets
  depend on the link type, and turns every failure into a `CaptureFilter`
  error that quotes your expression.

## Try it

1. Using the trace as a model, follow a frame from port 80 to port 51034
   through the program. Which instruction keeps it?
2. An IPv4 frame has a fragment offset of 185. Which instruction drops it,
   and why is that the right thing to do?
3. A TCP packet to port 80 over IPv6 has a Hop-by-Hop extension header.
   Does `tcp port 80` match it?
4. You capture with `-f 'tcp port 443' -w out.pcap`. Does `out.pcap` contain
   your DNS (Domain Name System) traffic?
5. Why must `cap.filter(expr)` come after the capture is opened, not before?

<details>
<summary>Answers</summary>

1. 000 → 008 → 009 → 010 → 011 → 012 → 013 → 014: `A` = 80 (the source
   port). 015 matches, jt → 018, `ret #262144`. Either port can match.
2. 012, `jset #0x1fff`: the offset bits are non-zero. Only the first fragment
   holds the TCP header, so bytes `x + 14` in this one aren't ports.
3. No. Offset 20 holds the extension header's type (0), not 6, so 003 jumps
   to `ret #0`. BPF can't walk a chain of headers.
4. No. `-w` saves only what the capture filter kept, and DNS is UDP port 53.
5. The BPF program's offsets depend on the link type, which is only known
   once a capture is open.

</details>

<div class="next">

Next: [Files in and out](files.md), reading `.pcap` files with `-r` and
writing them with `-w`.

</div>
