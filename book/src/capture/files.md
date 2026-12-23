# Files in and out

A capture doesn't have to be live. `-r file.pcap` reads frames that were
captured earlier, by yeyo, tcpdump or Wireshark, and `-w file.pcap` saves the
frames of a live capture for later. Files make captures repeatable: a
problem seen once can be examined again and again, shared with someone else,
or turned into a test.

After chapter 5 this one is a rest. libpcap does nearly all the work, and a
`.pcap` file turns out to be something you already know: a 24-byte header,
then the same three numbers per frame you met in chapter 1. The one part to
read carefully is about **not** destroying a file, because that's a mistake
that can't be undone.

In order: the `.pcap` format, reading with `-r`, writing with `-w` without
overwriting the input, and what a file tells the next stage about frames cut
short by the snapshot length.

## The `.pcap` format

A `.pcap` file is simple: one 24-byte **file header**, then one **record**
per frame, each a 16-byte record header followed by the frame's bytes.

```text
 ┌──────────────────────── file header (24 bytes) ────────────────────────┐
 │ magic 0xa1b2c3d4 │ version 2.4 │ (unused) │ snaplen │ link type (DLT)   │
 ├──────────────────────── record 1 ──────────────────────────────────────┤
 │ seconds │ microseconds │ captured length │ original length │ data …     │
 ├──────────────────────── record 2 ──────────────────────────────────────┤
 │ …                                                                      │
```

The three per-frame values from chapter 1 (timestamp, `caplen`, `len`) are
exactly the record header, and the link type is in the file header, once
for the whole file. A file can only hold frames of one link type.

The **magic number** `0xa1b2c3d4` identifies the format, and also tells the
reader the byte order the file was written in. Unlike network headers,
`.pcap` files are written in the byte order of the machine that wrote them.
A reader that finds the bytes `d4 c3 b2 a1` knows the file is little-endian;
`a1 b2 c3 d4` means big-endian. libpcap handles both. It can also read the
newer **pcapng** (pcap next generation) format that Wireshark writes by
default; yeyo writes the classic format.

yeyo's tests build `.pcap` files byte by byte with two helpers, which are the
format above written as code:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/common/mod.rs#L104-L128"><code>tests/common/mod.rs</code></a></p>

```rust
pub fn pcap_header(link_type: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b.extend_from_slice(&0i32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&262_144u32.to_le_bytes());
    b.extend_from_slice(&link_type.to_le_bytes());
    b
}

pub fn pcap_record(data: &[u8], orig_len: u32) -> Vec<u8> {
    pcap_record_at(1, 0, data, orig_len)
}

pub fn pcap_record_at(sec: u32, usec: u32, data: &[u8], orig_len: u32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&sec.to_le_bytes());
    b.extend_from_slice(&usec.to_le_bytes());
    b.extend_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend_from_slice(&orig_len.to_le_bytes());
    b.extend_from_slice(data);
    b
}
```

**`to_le_bytes()`** gives a number's bytes in little-endian order. Its
big-endian counterpart, `to_be_bytes`, is the one the packet parsers and
their tests use, since network headers are big-endian. **`extend_from_slice`** appends a
copy of a slice's bytes to a vector. A literal like `0xa1b2c3d4u32` has its
type written as a suffix, so the compiler knows it's a `u32` and
`to_le_bytes` gives exactly 4 bytes.

`pcap_record` takes the captured bytes and, separately, the original length,
so a test can describe a frame that was cut: `pcap_record(&[0; 64], 1500)` is
a 1500-byte frame of which 64 bytes were kept. `[0; 64]` is an **array
repeat expression**: 64 zero bytes.

## Reading: `-r`

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L71-L80"><code>src/capture/mod.rs</code></a></p>

```rust
    /// Opens a `.pcap` savefile for reading.
    ///
    /// # Errors
    ///
    /// [`YeyoError::InvalidPath`] if the path isn't UTF-8, or a capture error if the
    /// file can't be read as pcap.
    pub fn file(path: &Path) -> Result<Self, YeyoError> {
        let handle = pcap::Capture::from_file(utf8(path)?)?;
        Ok(Self::from_handle(handle.into(), Some(path.to_path_buf())))
    }
```

A file needs no options: the snapshot length and link type are in its
header, and there's no interface to put in promiscuous mode. It needs no
privileges either, only permission to read the file, so `yeyo -r` runs as a
normal user. That's also why every test in `tests/capture/` uses files.

`path.to_path_buf()` makes an owned `PathBuf` copy of the borrowed `&Path`,
which `Capture` keeps in `source`. `source` being `Some` is how the rest of
the module knows this is a file: `stats` skips the kernel counters
(chapter 5), and `save_to` checks it (below).

### Paths that aren't text

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L203-L206"><code>src/capture/mod.rs</code></a></p>

```rust
fn utf8(path: &Path) -> Result<&str, YeyoError> {
    path.to_str()
        .ok_or_else(|| YeyoError::InvalidPath(path.to_path_buf()))
}
```

Rust represents file names with `Path` and `PathBuf`, not with strings,
because file names aren't necessarily text. On Linux a file name can be any
sequence of bytes except `/` and the zero byte, including bytes that aren't
valid UTF-8. The `pcap` crate's `from_file` takes a `&str`, so yeyo must
convert.

**`path.to_str()`** returns `Some(&str)` if the path is valid UTF-8, `None`
otherwise. **`ok_or_else`** turns `None` into an error. It's the lazy form of
`ok_or` from chapter 5: it takes a closure and only calls it on `None`. With
`ok_or`, the `PathBuf` copy inside the error would be made on every call,
even successful ones.

The returned `&str` borrows from `path`, so it can't outlive it. The compiler
infers that from the signature: one reference in, one reference out, so the
output borrows from the input.

### The end of a file

Reading a file reuses `next_frame` from chapter 5 unchanged. At the end of
the file libpcap returns `NoMorePackets`, which `next_frame` turns into
`Ok(None)`: a normal end, not an error. A file that ends in the middle of a
record is different. The file is damaged, and that's an error.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/capture/capture.rs#L11-L28"><code>tests/capture/capture.rs</code></a></p>

```rust
#[test]
fn test_file_reads_frames_in_order_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::pcap_header(1);
    bytes.extend(common::pcap_record(&[1, 2, 3], 3));
    bytes.extend(common::pcap_record(&[4, 5], 2));
    let path = common::temp_file("in_order", &bytes)?;

    let mut cap = Capture::file(&path)?;
    let first = cap.next_frame()?.ok_or("missing frame 1")?;
    let second = cap.next_frame()?.ok_or("missing frame 2")?;
    let end = cap.next_frame()?;
    std::fs::remove_file(&path)?;

    assert_eq!(first.data, vec![1, 2, 3]);
    assert_eq!(second.data, vec![4, 5]);
    assert!(end.is_none());
    Ok(())
}
```

`.ok_or("missing frame 1")?` turns a missing frame into a test failure with a
readable message. It works because a `&str` can be converted into a
`Box<dyn Error>`, the test's error type.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/capture/capture.rs#L105-L118"><code>tests/capture/capture.rs</code></a></p>

```rust
#[test]
fn test_file_truncated_record_err() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::pcap_header(1);
    let record = common::pcap_record(&[0; 100], 100);
    bytes.extend(&record[..16 + 10]);
    let path = common::temp_file("truncated", &bytes)?;

    let mut cap = Capture::file(&path)?;
    let result = cap.next_frame();
    std::fs::remove_file(&path)?;

    assert!(result.is_err());
    Ok(())
}
```

`&record[..16 + 10]` keeps the 16-byte record header and only 10 of the 100
data bytes it announces: the file ends in the middle of the frame. The same
file layout is used in chapter 5's `test_feed_read_error_still_flushes_savefile_err`,
after two good frames.

The other ways a file can be bad are tested too: a path that doesn't exist, a
file that isn't a capture at all, and, on Unix, a path that isn't UTF-8.

## Writing: `-w`

`-w` saves every frame the capture filter lets through, before yeyo parses
it. The savefile contains the raw frames, so it can be opened later by yeyo,
tcpdump or Wireshark, and nothing yeyo fails to parse is lost.

`save_to` uses one piece of syntax that's new in the 2024 edition, a
**let chain**:
`if let Some(source) = &self.source && condition` runs the block only if the
pattern matches *and* the condition is true, and the condition can use
`source`, which the pattern just bound. Before let chains, this needed two
nested `if`s.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L111-L127"><code>src/capture/mod.rs</code></a></p>

```rust
    /// Saves every frame read from now on to a `.pcap` file at `path`.
    ///
    /// # Errors
    ///
    /// [`YeyoError::SameFile`] if `path` is the file being read,
    /// [`YeyoError::InvalidPath`] if it isn't UTF-8, or a capture error if it can't
    /// be created.
    pub fn save_to(&mut self, path: &Path) -> Result<(), YeyoError> {
        if let Some(source) = &self.source
            // Opening the savefile truncates it, which would destroy the input being read.
            && same_file::is_same_file(source, path).unwrap_or(false)
        {
            return Err(YeyoError::SameFile(path.to_path_buf()));
        }
        self.save = Some(self.handle.savefile(utf8(path)?)?);
        Ok(())
    }
```

**`self.handle.savefile(path)`** creates the file and writes the file header,
with the capture's link type and snapshot length. If the file exists, it's
**truncated**: emptied, then written from the start. The savefile is stored
in `self.save`, and from then on `next_frame` writes each frame to it before
returning it (chapter 5).

### Not overwriting the input

Truncation is the danger. `yeyo -r capture.pcap -w capture.pcap` would empty
`capture.pcap` before reading its first frame, and the capture would be gone.
So `save_to` refuses when the output is the file being read.

The obvious check is to compare the two paths as text. Try it on a few
examples, though, and it falls apart quickly. All of these name the same
file:

```text
capture.pcap
./capture.pcap
/home/me/captures/capture.pcap
../captures/capture.pcap         (from a sibling directory)
alias.pcap                       a symbolic link to capture.pcap
hard.pcap                        a hard link: a second name for the same file
```

The `same-file` crate asks the operating system instead. On Unix, each file
has a device number and an **inode** number, which identify the file itself,
whatever names point at it. On Windows, it compares the volume serial number
and file index. Two paths are the same file if those match.

**`is_same_file(...)`** returns a `Result`, because it has to open both files
to identify them, and that can fail. The normal reason is that the output
doesn't exist yet, in which case it certainly isn't the input.
**`unwrap_or(false)`** treats any failure as "not the same". If the output
path is unusable for some other reason, `savefile` reports it on the next
line, with a better message.

For a live capture, `source` is `None`, and there's nothing to protect.

### Flushing

Writing to a file one frame at a time would be slow, so the savefile is
**buffered**: written data collects in memory and goes to the file in larger
blocks. Until a block is written out, the last frames exist only in memory.
**Flushing** writes out whatever is buffered.

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/capture/mod.rs#L184-L194"><code>src/capture/mod.rs</code></a></p>

```rust
    /// Flushes the savefile, if any.
    ///
    /// # Errors
    ///
    /// A capture error if the flush fails.
    pub fn finish(&mut self) -> Result<(), YeyoError> {
        if let Some(save) = &mut self.save {
            save.flush()?;
        }
        Ok(())
    }
```

`if let Some(save) = &mut self.save` borrows the savefile **mutably**, since
flushing changes it, without taking it out of the `Capture`.

Chapter 5 showed that the capture thread calls `finish` after `pump`, even
when reading failed, and that `Feed::finish` makes the thread end even when
the user quits mid-burst. Together they mean every frame yeyo read is in the
file when yeyo exits, whether the capture ended with Ctrl+C, `q`, an
end-of-file, or a read error.

### Tests

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/tests/capture/capture.rs#L131-L233"><code>tests/capture/capture.rs</code></a></p>

```rust
#[test]
fn test_save_round_trip_ok() -> Result<(), Box<dyn Error>> {
    let mut bytes = common::pcap_header(1);
    bytes.extend(common::pcap_record(&[1, 2, 3], 3));
    bytes.extend(common::pcap_record(&[0; 64], 1500));
    let input = common::temp_file("save_in", &bytes)?;
    let output = std::env::temp_dir().join("yeyo-test-save_out.pcap");

    let mut cap = Capture::file(&input)?;
    cap.save_to(&output)?;
    let mut seen = Vec::new();
    while let Some(frame) = cap.next_frame()? {
        seen.push(frame);
    }
    cap.finish()?;
    let saved = common::read_all(&output)?;
    let link = Capture::file(&output)?.link_type();
    std::fs::remove_file(&input)?;
    std::fs::remove_file(&output)?;

    assert_eq!(saved.len(), 2);
    assert_eq!(saved, seen);
    assert_eq!(saved[1].len, 1500);
    assert_eq!(link, 1);
    Ok(())
}

#[test]
fn test_save_to_hard_link_err() -> Result<(), Box<dyn Error>> {
    let input = common::temp_file("hard_link", &common::two_frames())?;
    let link = std::env::temp_dir().join("yeyo-test-hard_link-alias.pcap");
    let _ = std::fs::remove_file(&link);
    std::fs::hard_link(&input, &link)?;

    let mut cap = Capture::file(&input)?;
    let result = cap.save_to(&link);
    let still_there = common::read_all(&input)?;
    std::fs::remove_file(&input)?;
    std::fs::remove_file(&link)?;

    assert!(matches!(result, Err(YeyoError::SameFile(_))));
    assert_eq!(still_there.len(), 2);
    Ok(())
}
```

The round trip copies a file through `-w` and reads the copy back. It checks
the frames are identical, *including* the second frame's original length of
1500 when only 64 bytes were captured, and that the link type was written.
`assert_eq!(saved, seen)` compares two `Vec<Frame>`s element by element,
which works because `Frame` derives `PartialEq` (chapter 1).

The hard-link test checks both halves of the promise: the error is
`SameFile`, *and* the input still has both its frames afterwards.
`let _ = std::fs::remove_file(&link);` removes a link left over from an
earlier, interrupted run; `let _ =` discards the result on purpose, because
"the file wasn't there" is fine. Sibling tests cover the same path written
twice and, on Unix, a symbolic link.

## Frames cut short

A frame in a file, like a live one, may have been cut by the snapshot length
when it was captured. The `Frame` keeps both lengths, and that's how the next
stage tells the difference between a header that was cut off and one that is
broken:

<p class="source">From <a href="https://github.com/dem0nk/yeyo/blob/v0.4.0/src/render/mod.rs#L41-L52"><code>src/render/mod.rs</code></a></p>

```rust
// A frame shorter than the packet on the wire was cut by the snaplen, so a header
// that runs off its end is shown as far as it goes rather than as an error.
fn parse(link_type: LinkType, frame: &Frame) -> Result<Packet<'_>, YeyoError> {
    let wire_len = usize::try_from(frame.len).unwrap_or(usize::MAX);
    if frame.data.len() < wire_len {
        let mut packet = Packet::parse_partial(link_type, &frame.data)?;
        packet.wire_len = wire_len;
        Ok(packet)
    } else {
        Packet::parse(link_type, &frame.data)
    }
}
```

The wire length is a `u32` and `data.len()` is a `usize`, so one has to be
converted before they can be compared. `usize::try_from` can fail only on a
machine whose `usize` is smaller than 32 bits, and `unwrap_or(usize::MAX)`
covers that without a panic. A frame shorter than it was on the wire goes to
`parse_partial`, which turns a `Truncated` error into a packet kept as far as
it goes. The parser only sees the captured bytes, so `parse` then writes the
real length into the packet's `wire_len`: a filter on `frame.len` should test
the size of the packet, not how much of it we kept. Every other frame goes to
the strict `Packet::parse`.

That's the hand-off to Part III, where those bytes become typed headers.

## What to take away

- A `.pcap` file is a file header (with the link type) followed by one
  record per frame: timestamp, `caplen`, `len`, bytes.
- `-r` needs no options and no privileges, which is why every capture test
  uses files.
- `-w` saves raw frames before parsing, and refuses to overwrite the file
  being read. "Same file" is asked of the operating system, not decided by
  comparing paths as text.
- The savefile is flushed on every way out: Ctrl+C, `q`, end of file or an
  error.
- A frame shorter than its wire length goes to `parse_partial`, so a cut
  header is shown as far as it goes.

## Try it

1. The first four bytes of a `.pcap` file are `a1 b2 c3 d4`. In what byte
   order are the record headers?
2. Write the 16-byte record header `pcap_record(&[0; 64], 1500)` produces,
   with `sec` 1 and `usec` 0, as little-endian bytes.
3. Why does `utf8` use `ok_or_else` rather than `ok_or`?
4. `yeyo -r a.pcap -w ./a.pcap`. What happens, and what would have happened
   without the check?
5. A frame has `data.len()` 64 and `len` 1500. Which parser does `parse` call?
   And for `data.len()` 1500 and `len` 1500?

<details>
<summary>Answers</summary>

1. Big-endian. The magic number reads in the order it was written.
2. `01 00 00 00` (seconds), `00 00 00 00` (microseconds), `40 00 00 00`
   (captured length, 64), `dc 05 00 00` (original length, 1500).
3. `ok_or` builds its argument every time, so it would copy the path into a
   `PathBuf` even when the conversion succeeds. `ok_or_else` only calls its
   closure on `None`.
4. `save_to` returns `SameFile`, and yeyo exits with
   `yeyo: refusing to overwrite the input file ./a.pcap` before reading
   anything. Without the check, opening the
   savefile would truncate `a.pcap` to just a file header, and the capture
   would be lost.
5. `parse_partial` for the cut frame, `parse` for the whole one.

</details>

<div class="next">

This is the end of Part II. Part III, Bytes into packets, starts with
[Reading bytes safely](../packets/reading-bytes.md).

</div>
