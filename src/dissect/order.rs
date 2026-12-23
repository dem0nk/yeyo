use std::borrow::Cow;
use std::collections::VecDeque;

// Segments held behind a gap, per direction, before the gap is given up on.
const MAX_HELD_BYTES: usize = 256 * 1024;
const MAX_HELD_SEGMENTS: usize = 1024;
// A jump further than any real window means the ports were reused without a SYN
// being captured, so the sequence numbers start over.
const MAX_JUMP: u32 = 1 << 26;
// Data this far before the first segment seen is late, not repeated.
const LATE_WINDOW: u32 = 64 * 1024;

/// What a direction's stream delivers next, with its sequence number.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Run<'a> {
    Data { seq: u32, bytes: Cow<'a, [u8]> },
    Gap(u32),
}

/// One segment: its data may hold fewer bytes than its length on the wire.
#[derive(Debug, Clone, Copy)]
pub(super) struct Segment<'a> {
    pub(super) seq: u32,
    pub(super) len: u32,
    pub(super) bytes: &'a [u8],
}

#[derive(Debug)]
struct Held {
    seq: u32,
    len: u32,
    bytes: Vec<u8>,
}

/// Puts one direction's segments in sequence order, dropping repeated bytes.
#[derive(Debug)]
pub(super) struct Order {
    /// Sequence number of the next byte to deliver.
    next: u32,
    /// The latest range skipped as missing; data that shows up for it is still delivered.
    hole: Option<(u32, u32)>,
    /// Segments ahead of `next`, nearest first.
    held: VecDeque<Held>,
    held_bytes: usize,
}

impl Order {
    /// A direction whose first byte, `start`, is known from its SYN.
    pub(super) fn from_syn(start: u32) -> Self {
        Order {
            next: start,
            hole: None,
            held: VecDeque::new(),
            held_bytes: 0,
        }
    }

    /// A direction first seen in the middle, at `start`.
    pub(super) fn midway(start: u32) -> Self {
        Order {
            hole: Some((start.wrapping_sub(LATE_WINDOW), start)),
            ..Order::from_syn(start)
        }
    }

    pub(super) fn next(&self) -> u32 {
        self.next
    }

    pub(super) fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Whether `seq` can't belong to this run of sequence numbers.
    pub(super) fn is_far(&self, seq: u32) -> bool {
        distance(self.next, seq).unsigned_abs() > MAX_JUMP
    }

    /// Adds a segment, appending whatever can now be delivered to `out`.
    pub(super) fn add<'a>(&mut self, segment: Segment<'a>, out: &mut Vec<Run<'a>>) {
        if segment.len == 0 {
            return;
        }
        if distance(self.next, segment.seq) > 0 {
            self.hold(segment);
            if self.held_bytes > MAX_HELD_BYTES || self.held.len() > MAX_HELD_SEGMENTS {
                self.flush(out);
            }
            return;
        }
        if distance(self.next, segment.seq.wrapping_add(segment.len)) > 0 {
            let bytes = Cow::Borrowed(segment.bytes);
            self.deliver(segment.seq, segment.len, bytes, out);
            self.release(out);
        } else {
            self.late(segment, out);
        }
    }

    /// Counts the sequence number a FIN takes, if everything before it was delivered.
    pub(super) fn fin(&mut self, seq: u32) {
        if self.next == seq {
            self.next = seq.wrapping_add(1);
        }
    }

    /// Notes that the receiver has everything before `ack`: what's missing from the
    /// capture up to there won't be sent again.
    pub(super) fn acked<'a>(&mut self, ack: u32, out: &mut Vec<Run<'a>>) {
        if self.is_far(ack) {
            return;
        }
        while distance(self.next, ack) > 0 {
            match self.held.front() {
                Some(first) if distance(first.seq, ack) >= 0 => {
                    self.skip_to(first.seq, out);
                    self.release(out);
                }
                Some(_) => return,
                None => {
                    // A lone extra byte is the FIN of a segment that was delivered late.
                    if distance(self.next, ack) == 1 {
                        self.hole = Some((self.next, ack));
                        self.next = ack;
                    } else {
                        self.skip_to(ack, out);
                    }
                }
            }
        }
    }

    /// Delivers everything held, marking the gaps.
    pub(super) fn flush<'a>(&mut self, out: &mut Vec<Run<'a>>) {
        while let Some(first) = self.held.front() {
            self.skip_to(first.seq, out);
            self.release(out);
        }
    }

    fn hold(&mut self, segment: Segment) {
        let at = self
            .held
            .partition_point(|held| distance(held.seq, segment.seq) > 0);
        // A repeat of a held segment would only use up the budget.
        if let Some(same) = self.held.get(at)
            && same.seq == segment.seq
            && same.len >= segment.len
        {
            return;
        }
        self.held_bytes += segment.bytes.len();
        self.held.insert(
            at,
            Held {
                seq: segment.seq,
                len: segment.len,
                bytes: segment.bytes.to_vec(),
            },
        );
    }

    fn release<'a>(&mut self, out: &mut Vec<Run<'a>>) {
        while let Some(held) = self
            .held
            .pop_front_if(|held| distance(self.next, held.seq) <= 0)
        {
            self.held_bytes -= held.bytes.len();
            if distance(self.next, held.seq.wrapping_add(held.len)) > 0 {
                self.deliver(held.seq, held.len, Cow::Owned(held.bytes), out);
            }
        }
    }

    /// Delivers the part of a segment from `next` on; it starts at or before `next`.
    fn deliver<'a>(&mut self, seq: u32, len: u32, bytes: Cow<'a, [u8]>, out: &mut Vec<Run<'a>>) {
        let skip = self.next.wrapping_sub(seq);
        let fresh = slice(bytes, skip as usize);
        let missing = (len - skip).saturating_sub(u32::try_from(fresh.len()).unwrap_or(u32::MAX));
        let end = seq.wrapping_add(len);
        if !fresh.is_empty() {
            out.push(Run::Data {
                seq: self.next,
                bytes: fresh,
            });
        }
        // The capture kept only the start of this segment.
        if missing > 0 {
            self.hole = Some((end.wrapping_sub(missing), end));
            out.push(Run::Gap(missing));
        }
        self.next = end;
    }

    fn skip_to<'a>(&mut self, seq: u32, out: &mut Vec<Run<'a>>) {
        self.hole = Some((self.next, seq));
        out.push(Run::Gap(seq.wrapping_sub(self.next)));
        self.next = seq;
    }

    /// Delivers the part of an old segment that fills the hole; the rest was seen before.
    fn late<'a>(&mut self, segment: Segment<'a>, out: &mut Vec<Run<'a>>) {
        let Some((start, end)) = self.hole else {
            return;
        };
        let segment_end = segment.seq.wrapping_add(segment.bytes.len() as u32);
        let from = later(start, segment.seq);
        let to = earlier(end, segment_end);
        if distance(from, to) <= 0 {
            return;
        }
        let offset = from.wrapping_sub(segment.seq) as usize;
        let len = to.wrapping_sub(from) as usize;
        out.push(Run::Data {
            seq: from,
            bytes: Cow::Borrowed(&segment.bytes[offset..offset + len]),
        });
        // One range is kept, so of a hole filled in the middle the longer rest stays open.
        let (before, after) = (from.wrapping_sub(start), end.wrapping_sub(to));
        self.hole = match (before, after) {
            (0, 0) => None,
            _ if after >= before => Some((to, end)),
            _ => Some((start, from)),
        };
    }
}

/// How far `to` is after `from`, negative if before; sequence numbers wrap around.
pub(super) fn distance(from: u32, to: u32) -> i32 {
    to.wrapping_sub(from) as i32
}

fn later(a: u32, b: u32) -> u32 {
    if distance(a, b) > 0 { b } else { a }
}

fn earlier(a: u32, b: u32) -> u32 {
    if distance(a, b) > 0 { a } else { b }
}

fn slice(bytes: Cow<'_, [u8]>, skip: usize) -> Cow<'_, [u8]> {
    let skip = skip.min(bytes.len());
    match bytes {
        Cow::Borrowed(bytes) => Cow::Borrowed(&bytes[skip..]),
        Cow::Owned(mut bytes) => {
            bytes.drain(..skip);
            Cow::Owned(bytes)
        }
    }
}
