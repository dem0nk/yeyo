//! Opening captures with libpcap: live interfaces, savefiles, BPF filters and saving.
//!
//! [`Capture`] reads frames one at a time; [`Capture::spawn`] moves it onto a
//! worker thread and returns a [`Feed`]. The link type is exposed as a plain
//! number, so [`packet`](crate::packet) never depends on libpcap.

mod device;
mod feed;
mod frame;
mod options;
mod stats;

pub use device::{Interface, describe, device, first_connected, interfaces};
pub use feed::Feed;
pub use frame::Frame;
pub use options::{MAX_SNAPLEN, Options};
pub use stats::{KernelStats, Stats};

use crate::error::YeyoError;
use pcap::{Activated, Device};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

// Wakes the read loop often enough to notice a stop request on a quiet interface.
const READ_TIMEOUT_MS: i32 = 100;
// Linux's pseudo-device for every interface at once.
const ANY_DEVICE: &str = "any";

/// An open libpcap handle on a live interface or a savefile.
pub struct Capture {
    handle: pcap::Capture<dyn Activated>,
    save: Option<pcap::Savefile>,
    source: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    captured: u64,
}

/// Stops a [`Capture`] from another thread, e.g. a Ctrl+C handler.
#[derive(Debug, Clone)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    /// Asks the capture to stop; it ends within one read timeout (100 ms).
    pub fn stop(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Capture {
    /// Opens a live capture on `device`.
    ///
    /// # Errors
    ///
    /// [`YeyoError::PermissionDenied`] without capture rights, [`YeyoError::Open`]
    /// for any other failure to open the device.
    pub fn live(device: Device, options: &Options) -> Result<Self, YeyoError> {
        let name = device.name.clone();
        let mut inactive = pcap::Capture::from_device(device)?
            .snaplen(options.snaplen_bytes())
            .promisc(options.promisc && !is_any(&name))
            .timeout(READ_TIMEOUT_MS)
            .immediate_mode(true);
        if let Some(bytes) = options.buffer_bytes() {
            inactive = inactive.buffer_size(bytes);
        }
        let handle = inactive.open().map_err(|e| open_error(&name, e))?;
        Ok(Self::from_handle(handle.into(), None))
    }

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

    fn from_handle(handle: pcap::Capture<dyn Activated>, source: Option<PathBuf>) -> Self {
        Capture {
            handle,
            save: None,
            source,
            stop: Arc::new(AtomicBool::new(false)),
            captured: 0,
        }
    }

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

    /// Returns a [`Stop`] handle for this capture.
    pub fn stopper(&self) -> Stop {
        Stop(Arc::clone(&self.stop))
    }

    /// The libpcap link-layer type (DLT) number; see [`LinkType`](crate::packet::link::LinkType).
    pub fn link_type(&self) -> i32 {
        self.handle.get_datalink().0
    }

    /// Reads the next frame, saving it first if [`save_to`](Self::save_to) was called.
    ///
    /// Returns `Ok(None)` at the end of a file or after a stop request.
    ///
    /// # Errors
    ///
    /// A capture error if libpcap fails to read.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, YeyoError> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            match self.handle.next_packet() {
                Ok(packet) => {
                    if let Some(save) = &mut self.save {
                        save.write(&packet);
                    }
                    self.captured += 1;
                    return Ok(Some(Frame::from_packet(&packet)));
                }
                // No packet within the timeout; loop to check the stop flag.
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(pcap::Error::NoMorePackets) => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Frames captured so far, plus kernel counters for live captures.
    ///
    /// # Errors
    ///
    /// A capture error if libpcap can't report kernel statistics.
    pub fn stats(&mut self) -> Result<Stats, YeyoError> {
        let kernel = match self.source {
            // Kernel counters only exist for live captures.
            Some(_) => None,
            None => Some(KernelStats::from_pcap(self.handle.stats()?)),
        };
        Ok(Stats {
            captured: self.captured,
            kernel,
        })
    }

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
}

// `any` has no promiscuous mode; asking for it is only a warning in libpcap, but the
// pcap crate reports it as a failure to open.
fn is_any(device: &str) -> bool {
    cfg!(target_os = "linux") && device == ANY_DEVICE
}

fn utf8(path: &Path) -> Result<&str, YeyoError> {
    path.to_str()
        .ok_or_else(|| YeyoError::InvalidPath(path.to_path_buf()))
}

fn open_error(device: &str, e: pcap::Error) -> YeyoError {
    let device = device.to_string();
    match e {
        pcap::Error::PcapError(reason) if is_permission(&reason) => {
            YeyoError::PermissionDenied { device, reason }
        }
        pcap::Error::PcapError(reason) => YeyoError::Open { device, reason },
        other => YeyoError::Open {
            device,
            reason: other.to_string(),
        },
    }
}

fn is_permission(msg: &str) -> bool {
    let msg = msg.to_lowercase();
    msg.contains("permission") || msg.contains("not permitted")
}
