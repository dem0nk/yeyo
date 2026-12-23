use std::time::{Duration, SystemTime};

/// Shows capture times as seconds since the first timed packet.
#[derive(Debug, Default)]
pub(super) struct Clock {
    start: Option<SystemTime>,
}

impl Clock {
    /// Starts the clock at the first packet that has a time.
    pub(super) fn note(&mut self, time: Option<SystemTime>) {
        self.start = self.start.or(time);
    }

    /// The time since the start, e.g. `0.000213`, or `?` if it isn't known.
    pub(super) fn since_start(&self, time: Option<SystemTime>) -> String {
        let (Some(start), Some(time)) = (self.start, time) else {
            return "?".to_string();
        };
        match time.duration_since(start) {
            Ok(ahead) => seconds(ahead),
            // Savefiles can hold out-of-order timestamps.
            Err(behind) => format!("-{}", seconds(behind.duration())),
        }
    }
}

fn seconds(d: Duration) -> String {
    format!("{}.{:06}", d.as_secs(), d.subsec_micros())
}
