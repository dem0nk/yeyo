//! Showing packets: a live full-screen view when stdout is a terminal
//! ([`show_tui`]), one line of text or JSON per packet otherwise ([`print_lines`]).
//!
//! Payload text goes through [`printable`] first, so captured bytes can't control
//! the terminal.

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

use crate::capture::Frame;
use crate::error::YeyoError;
use crate::packet::Packet;
use crate::packet::link::LinkType;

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
