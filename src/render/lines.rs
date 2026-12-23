use super::summary::summary;
use crate::capture::Feed;
use crate::dissect::{App, Dissector, Message};
use crate::error::YeyoError;
use crate::filter::Filter;
use crate::packet::Packet;
use crate::packet::link::LinkType;
use std::io::{self, ErrorKind, Write};
use std::time::{Duration, SystemTime};

/// Writes one summary line per packet, timed in seconds since the first timed packet.
pub struct Lines<W> {
    out: W,
    start: Option<SystemTime>,
}

impl<W: Write> Lines<W> {
    /// Writes lines to `out`.
    pub fn new(out: W) -> Self {
        Lines { out, start: None }
    }

    /// Writes one packet's line: time, summary and wire length.
    ///
    /// `app` is what was dissected from the packet; a DNS or TLS name is added to
    /// the summary.
    ///
    /// # Errors
    ///
    /// Any write error from `out`.
    pub fn packet(
        &mut self,
        time: Option<SystemTime>,
        len: u32,
        packet: &Packet<'_>,
        app: Option<&App<'_>>,
    ) -> io::Result<()> {
        let time = self.elapsed(time);
        writeln!(self.out, "{time} {} len {len}", summary(packet, app))
    }

    /// Writes a line for a frame that couldn't be parsed.
    ///
    /// # Errors
    ///
    /// Any write error from `out`.
    pub fn bad(&mut self, time: Option<SystemTime>, len: u32, err: &YeyoError) -> io::Result<()> {
        let time = self.elapsed(time);
        writeln!(self.out, "{time} bad packet: {err}, len {len}")
    }

    fn elapsed(&mut self, time: Option<SystemTime>) -> String {
        let time = match time {
            Some(time) => time,
            None => return "?".to_string(),
        };
        let start = *self.start.get_or_insert(time);
        match time.duration_since(start) {
            Ok(ahead) => seconds(ahead),
            // Savefiles can hold out-of-order timestamps.
            Err(behind) => format!("-{}", seconds(behind.duration())),
        }
    }
}

/// Prints a line for each frame from `feed` to stdout until the capture ends.
///
/// With a filter, only matching packets are printed and unparseable frames are
/// skipped. A closed pipe (`yeyo | head`) ends it quietly.
///
/// # Errors
///
/// [`YeyoError::Output`] if stdout can't be written.
pub fn print_lines(
    feed: &Feed,
    link_type: LinkType,
    filter: Option<&Filter>,
) -> Result<(), YeyoError> {
    let mut lines = Lines::new(io::stdout().lock());
    let mut dissector = Dissector::new();
    while let Some(frame) = feed.recv() {
        let parsed = super::parse(link_type, &frame);
        // Every packet goes through the dissector, shown or not, so messages split
        // across segments are joined.
        let message = match &parsed {
            Ok(packet) => dissector.dissect(packet).message,
            Err(_) => Message::None,
        };
        let app = parsed.as_ref().ok().and_then(|packet| message.app(packet));
        let written = match (parsed, filter) {
            (Ok(packet), Some(filter)) if !filter.matches_app(&packet, app.as_ref()) => continue,
            (Ok(packet), _) => lines.packet(frame.time, frame.len, &packet, app.as_ref()),
            // A packet that couldn't be parsed can't match a filter.
            (Err(_), Some(_)) => continue,
            (Err(e), None) => lines.bad(frame.time, frame.len, &e),
        };
        match written {
            Ok(()) => {}
            // The reader went away (`yeyo | head`); stop quietly.
            Err(e) if e.kind() == ErrorKind::BrokenPipe => break,
            Err(e) => return Err(YeyoError::Output(e.to_string())),
        }
    }
    Ok(())
}

fn seconds(d: Duration) -> String {
    format!("{}.{:06}", d.as_secs(), d.subsec_micros())
}
