use super::clock::Clock;
use super::json::{Json, Meta};
use super::summary::summary;
use crate::capture::Feed;
use crate::dissect::{App, Dissector};
use crate::error::YeyoError;
use crate::filter::Filter;
use crate::packet::Packet;
use crate::packet::link::LinkType;
use std::io::{self, ErrorKind, Write};
use std::time::SystemTime;

/// Writes one summary line per packet, timed in seconds since the first timed packet.
pub struct Lines<W> {
    out: W,
    clock: Clock,
}

impl<W: Write> Lines<W> {
    /// Writes lines to `out`.
    pub fn new(out: W) -> Self {
        Lines {
            out,
            clock: Clock::default(),
        }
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
        self.clock.note(time);
        self.clock.since_start(time)
    }
}

/// How [`print_lines`] writes packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// A summary for people; see [`Lines`].
    Text,
    /// An object for programs; see [`Json`].
    Json,
}

enum Writer<W> {
    Text(Lines<W>),
    Json(Json<W>),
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
    format: Format,
) -> Result<(), YeyoError> {
    let out = io::stdout().lock();
    let mut writer = match format {
        Format::Text => Writer::Text(Lines::new(out)),
        Format::Json => Writer::Json(Json::new(out)),
    };
    let mut dissector = Dissector::new();
    let mut number = 0;
    while let Some(frame) = feed.recv() {
        number += 1;
        let meta = Meta {
            number,
            time: frame.time,
            len: frame.len,
            captured: frame.data.len(),
        };
        let written = match super::parse(link_type, &frame) {
            Ok(packet) => {
                // Every packet goes through the dissector, shown or not, so messages
                // split across segments are joined.
                let message = dissector.dissect(&packet).message;
                let app = message.app(&packet);
                if filter.is_some_and(|filter| !filter.matches_app(&packet, app.as_ref())) {
                    continue;
                }
                match &mut writer {
                    Writer::Text(lines) => {
                        lines.packet(frame.time, frame.len, &packet, app.as_ref())
                    }
                    Writer::Json(json) => json.packet(&meta, &packet, app.as_ref()),
                }
            }
            // A packet that couldn't be parsed can't match a filter.
            Err(_) if filter.is_some() => continue,
            Err(e) => match &mut writer {
                Writer::Text(lines) => lines.bad(frame.time, frame.len, &e),
                Writer::Json(json) => json.bad(&meta, &e),
            },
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
