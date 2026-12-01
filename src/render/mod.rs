//! Showing packets: a live full-screen view when stdout is a terminal
//! ([`show_tui`]), one line per packet otherwise ([`print_lines`]).
//!
//! Payload text goes through [`printable`] first, so captured bytes can't control
//! the terminal.

mod conversations;
mod highlight;
mod keywords;
mod lines;
mod picker;
mod stream;
mod summary;
mod text;
mod theme;
mod tui;
mod wordlist;

pub use conversations::{Conversation, Conversations, Key, Target};
pub use highlight::{Mark, marks};
pub use keywords::{
    BUILTIN_KEYWORDS, Keywords, MAX_KEYWORD_LEN, MAX_KEYWORDS, MAX_KEYWORDS_FILE_BYTES,
};
pub use lines::{Lines, print_lines};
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
    if (frame.data.len() as u64) < u64::from(frame.len) {
        Packet::parse_partial(link_type, &frame.data)
    } else {
        Packet::parse(link_type, &frame.data)
    }
}
