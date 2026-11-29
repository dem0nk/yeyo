use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MICROS_PER_SEC: u64 = 1_000_000;

/// One captured packet as libpcap delivered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Captured bytes; shorter than `len` when the snaplen cut the packet.
    pub data: Vec<u8>,
    /// Length of the packet on the wire.
    pub len: u32,
    /// Capture time, or `None` if the timestamp was invalid.
    pub time: Option<SystemTime>,
}

impl Frame {
    pub(super) fn from_packet(packet: &pcap::Packet<'_>) -> Self {
        Frame {
            data: packet.data.to_vec(),
            len: packet.header.len,
            time: timestamp(packet.header.ts.tv_sec, packet.header.ts.tv_usec),
        }
    }
}

fn timestamp(sec: impl TryInto<u64>, usec: impl TryInto<u64>) -> Option<SystemTime> {
    let sec = sec.try_into().ok()?;
    // Corrupt savefiles can hold negative or out-of-range times; show them as unknown.
    let usec = usec.try_into().ok().filter(|&us| us < MICROS_PER_SEC)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(sec) + Duration::from_micros(usec))
}
