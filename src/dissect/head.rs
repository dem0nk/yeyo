use super::order::distance;
use super::{Message, dns, http, tls};

/// What the bytes of a stream so far say about a message at its start.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scan<T> {
    /// The part yeyo reads is all there.
    Done(T),
    /// Such a message so far; the answer is in bytes not yet seen.
    More,
    /// Not such a message, or a malformed one.
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Http,
    Tls,
    Dns,
}

impl Kind {
    // Bounds how much of a stream that never completes a message is kept.
    fn max_len(self) -> usize {
        match self {
            // More than servers accept: nginx stops at 32 KiB, Apache lower.
            Kind::Http => 64 * 1024,
            // The largest hello plus room for its record headers.
            Kind::Tls => tls::MAX_HELLO_LEN + 2 * 1024,
            Kind::Dns => dns::MAX_TCP_LEN,
        }
    }

    // The message is scanned again for each segment, so tiny ones are limited too.
    fn max_segments(self) -> u16 {
        match self {
            Kind::Http | Kind::Dns => 256,
            // A hello takes two or three segments; many more means it isn't one.
            Kind::Tls => 16,
        }
    }

    fn scan(self, bytes: &[u8]) -> Scan<()> {
        match self {
            Kind::Http => http::scan(bytes),
            Kind::Dns => dns::scan_tcp(bytes),
            Kind::Tls => match tls::scan(bytes) {
                Scan::Done(_) => Scan::Done(()),
                Scan::More => Scan::More,
                Scan::Not => Scan::Not,
            },
        }
    }
}

/// The start of a message whose rest hasn't arrived yet.
#[derive(Debug)]
struct Partial {
    kind: Kind,
    bytes: Vec<u8>,
    /// Sequence number after the last byte held.
    next: u32,
    segments: u16,
    /// Bytes that came with packets before the current one.
    earlier: usize,
}

/// Finds messages at segment starts in one direction, joining those that are split.
#[derive(Debug, Default)]
pub(super) struct Head {
    partial: Option<Partial>,
    is_dns: bool,
}

impl Head {
    pub(super) fn new(is_dns: bool) -> Self {
        Head {
            partial: None,
            is_dns,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.partial.as_ref().map_or(0, |p| p.bytes.len())
    }

    /// Marks the start of a new packet, for [`Message::Joined`]'s `earlier`.
    pub(super) fn start_packet(&mut self) {
        if let Some(partial) = &mut self.partial {
            partial.earlier = partial.bytes.len();
        }
    }

    /// Sequence number a pending message waits for.
    pub(super) fn wanted(&self) -> Option<u32> {
        self.partial.as_ref().map(|p| p.next)
    }

    /// Reads delivered bytes; `whole` says they are exactly the current packet's payload.
    pub(super) fn data(&mut self, seq: u32, bytes: &[u8], whole: bool) -> Option<Message> {
        let Some(partial) = &mut self.partial else {
            return self.begin(seq, bytes, whole);
        };
        let at = distance(seq, partial.next);
        if at < 0 {
            // Bytes in between are missing, so the pending message can't be completed.
            let ended = self.give_up();
            return self.begin(seq, bytes, whole).or(ended);
        }
        let fresh = bytes.get(at as usize..).filter(|fresh| !fresh.is_empty())?;
        partial.bytes.extend_from_slice(fresh);
        partial.next = seq.wrapping_add(bytes.len() as u32);
        partial.segments += 1;
        match partial.kind.scan(&partial.bytes) {
            Scan::Done(()) => self.take(),
            Scan::More
                if partial.bytes.len() > partial.kind.max_len()
                    || partial.segments > partial.kind.max_segments() =>
            {
                self.give_up()
            }
            Scan::More => None,
            Scan::Not => {
                // What looked like a start wasn't one; this segment may be.
                self.partial = None;
                self.begin(seq, bytes, whole)
            }
        }
    }

    /// Ends the pending message because no more of it will come.
    ///
    /// An HTTP message is returned with the headers that did arrive; the start of a
    /// ClientHello or DNS message says nothing.
    pub(super) fn give_up(&mut self) -> Option<Message> {
        match self.partial.as_ref()?.kind {
            Kind::Http => self.take().filter(|message| message.is_http()),
            Kind::Tls | Kind::Dns => {
                self.partial = None;
                None
            }
        }
    }

    fn begin(&mut self, seq: u32, bytes: &[u8], whole: bool) -> Option<Message> {
        let kinds: &[Kind] = if self.is_dns {
            &[Kind::Http, Kind::Dns, Kind::Tls]
        } else {
            &[Kind::Http, Kind::Tls]
        };
        for &kind in kinds {
            match kind.scan(bytes) {
                Scan::Done(()) if whole => return Some(Message::Payload),
                Scan::Done(()) => {
                    return Some(Message::Joined {
                        bytes: bytes.into(),
                        earlier: 0,
                    });
                }
                Scan::More => {
                    self.partial = Some(Partial {
                        kind,
                        bytes: bytes.to_vec(),
                        next: seq.wrapping_add(bytes.len() as u32),
                        segments: 1,
                        earlier: 0,
                    });
                    return None;
                }
                Scan::Not => {}
            }
        }
        None
    }

    fn take(&mut self) -> Option<Message> {
        self.partial.take().map(|partial| Message::Joined {
            bytes: partial.bytes.into(),
            earlier: partial.earlier,
        })
    }
}
