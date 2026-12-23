use super::conversations::Key;
use crate::capture::Frame;
use crate::dissect::Message;
use std::collections::VecDeque;

/// Packets kept for browsing; past either limit the oldest are dropped.
pub(super) const MAX_PACKETS: usize = 50_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;

/// One packet as captured, with what was learned from the stream it's part of.
#[derive(Debug)]
pub(super) struct Entry {
    /// Position in the capture, counting from 1.
    pub(super) number: u64,
    pub(super) frame: Frame,
    pub(super) message: Message,
    /// The conversation it belongs to, for TCP and UDP.
    pub(super) key: Option<Key>,
    /// Whether it passes the display filter.
    pub(super) fits: bool,
}

/// The latest packets, each under an id that stays the same while older ones are dropped.
#[derive(Debug, Default)]
pub(super) struct History {
    entries: VecDeque<Entry>,
    first: u64,
    bytes: usize,
}

impl History {
    /// Adds a packet and returns its id.
    pub(super) fn push(&mut self, entry: Entry) -> u64 {
        self.bytes += entry.size();
        self.entries.push_back(entry);
        while self.entries.len() > MAX_PACKETS || self.bytes > MAX_BYTES {
            let Some(oldest) = self.entries.pop_front() else {
                break;
            };
            self.bytes -= oldest.size();
            self.first += 1;
        }
        self.first + self.entries.len() as u64 - 1
    }

    /// Id of the oldest packet kept.
    pub(super) fn first(&self) -> u64 {
        self.first
    }

    /// The packet with this id, if it is still kept.
    pub(super) fn get(&self, id: u64) -> Option<&Entry> {
        let index = usize::try_from(id.checked_sub(self.first)?).ok()?;
        self.entries.get(index)
    }

    /// Every packet with its id, oldest first.
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, &Entry)> {
        (self.first..).zip(&self.entries)
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Entry> {
        self.entries.iter_mut()
    }
}

impl Entry {
    fn size(&self) -> usize {
        let joined = match &self.message {
            Message::Joined { bytes, .. } => bytes.len(),
            Message::None | Message::Payload => 0,
        };
        size_of::<Entry>() + self.frame.data.len() + joined
    }
}
